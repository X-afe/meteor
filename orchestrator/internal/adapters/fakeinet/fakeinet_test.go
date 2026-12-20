// SPDX-License-Identifier: MPL-2.0

package fakeinet

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/pki"
	"github.com/X-afe/meteor/orchestrator/internal/core/config"
)

func buildTestDNSQuery(id uint16, name string, qtype uint16) []byte {
	qname := encodeDNSName(name)
	buf := make([]byte, dnsHeaderSize+len(qname)+4)
	binary.BigEndian.PutUint16(buf[0:2], id)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100) // Standard query, RD=1
	binary.BigEndian.PutUint16(buf[4:6], 1)      // QDCOUNT=1
	copy(buf[dnsHeaderSize:], qname)
	off := dnsHeaderSize + len(qname)
	binary.BigEndian.PutUint16(buf[off:off+2], qtype)
	binary.BigEndian.PutUint16(buf[off+2:off+4], ClassIN)
	return buf
}

type parsedAnswer struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	RData []byte
}

func parseTestDNSResponse(t *testing.T, resp []byte) (id uint16, rcode uint16, answers []parsedAnswer) {
	t.Helper()
	if len(resp) < dnsHeaderSize {
		t.Fatalf("DNS response too short: %d bytes", len(resp))
	}
	id = binary.BigEndian.Uint16(resp[0:2])
	flags := binary.BigEndian.Uint16(resp[2:4])
	if (flags & 0x8000) == 0 {
		t.Fatalf("expected QR=1 on response, got flags=0x%04x", flags)
	}
	rcode = flags & 0x000F
	qdCount := int(binary.BigEndian.Uint16(resp[4:6]))
	anCount := int(binary.BigEndian.Uint16(resp[6:8]))

	offset := dnsHeaderSize
	for i := 0; i < qdCount; i++ {
		_, next, err := parseDNSQuestion(resp, offset)
		if err != nil {
			t.Fatalf("parse response question %d: %v", i, err)
		}
		offset = next
	}

	for i := 0; i < anCount; i++ {
		name, next, err := decodeDNSName(resp, offset)
		if err != nil {
			t.Fatalf("decode answer %d name: %v", i, err)
		}
		if next+10 > len(resp) {
			t.Fatalf("answer %d header truncated", i)
		}
		rrType := binary.BigEndian.Uint16(resp[next : next+2])
		rrClass := binary.BigEndian.Uint16(resp[next+2 : next+4])
		rrTTL := binary.BigEndian.Uint32(resp[next+4 : next+8])
		rdLen := int(binary.BigEndian.Uint16(resp[next+8 : next+10]))
		next += 10
		if next+rdLen > len(resp) {
			t.Fatalf("answer %d rdata truncated (need %d, have %d)", i, rdLen, len(resp)-next)
		}
		rdata := make([]byte, rdLen)
		copy(rdata, resp[next:next+rdLen])
		answers = append(answers, parsedAnswer{
			Name:  name,
			Type:  rrType,
			Class: rrClass,
			TTL:   rrTTL,
			RData: rdata,
		})
		offset = next + rdLen
	}
	return id, rcode, answers
}

func sendUDPQuery(t *testing.T, addr string, pkt []byte) []byte {
	t.Helper()
	conn, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial udp %s: %v", addr, err)
	}
	defer func() { _ = conn.Close() }()

	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set udp deadline: %v", err)
	}
	if _, err := conn.Write(pkt); err != nil {
		t.Fatalf("write udp query: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read udp response: %v", err)
	}
	return buf[:n]
}

func sendTCPQuery(t *testing.T, addr string, pkt []byte) []byte {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial tcp %s: %v", addr, err)
	}
	defer func() { _ = conn.Close() }()

	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set tcp deadline: %v", err)
	}
	frame := make([]byte, 2+len(pkt))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(pkt)))
	copy(frame[2:], pkt)
	if _, err := conn.Write(frame); err != nil {
		t.Fatalf("write tcp query: %v", err)
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		t.Fatalf("read tcp response length: %v", err)
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatalf("read tcp response body: %v", err)
	}
	return resp
}

func decodeTXTRData(t *testing.T, rdata []byte) string {
	t.Helper()
	var b strings.Builder
	i := 0
	for i < len(rdata) {
		n := int(rdata[i])
		i++
		if i+n > len(rdata) {
			t.Fatalf("truncated TXT chunk: need %d, have %d", n, len(rdata)-i)
		}
		b.Write(rdata[i : i+n])
		i += n
	}
	return b.String()
}

func TestWildcardBindRejectedByDefault(t *testing.T) {
	if _, err := NewDNSServer(DNSConfig{ListenAddr: "0.0.0.0:0", DefaultIPv4: "127.0.0.1"}); err == nil {
		t.Fatal("expected wildcard 0.0.0.0 DNS bind to be rejected by default")
	}
	if _, err := NewDNSServer(DNSConfig{ListenAddr: "[::]:0", DefaultIPv4: "127.0.0.1"}); err == nil {
		t.Fatal("expected wildcard :: DNS bind to be rejected by default")
	}
	if _, err := NewDNSServer(DNSConfig{ListenAddr: "[::ffff:0.0.0.0]:0", DefaultIPv4: "127.0.0.1"}); err == nil {
		t.Fatal("expected IPv4-mapped wildcard [::ffff:0.0.0.0] DNS bind to be rejected by default")
	}
	if _, err := NewHTTPServer(HTTPConfig{HTTPAddr: "0.0.0.0:0"}); err == nil {
		t.Fatal("expected wildcard 0.0.0.0 HTTP bind to be rejected by default")
	}
	if _, err := NewHTTPServer(HTTPConfig{HTTPSAddr: "[::ffff:0.0.0.0]:0"}); err == nil {
		t.Fatal("expected IPv4-mapped wildcard [::ffff:0.0.0.0] HTTPS bind to be rejected by default")
	}
	if _, err := New(Config{BindIP: "0.0.0.0", DNSPort: 0}); err == nil {
		t.Fatal("expected wildcard 0.0.0.0 FakeInternet bind to be rejected by default")
	}
	if _, err := New(Config{BindIP: "::ffff:0.0.0.0", DNSPort: 0}); err == nil {
		t.Fatal("expected IPv4-mapped wildcard ::ffff:0.0.0.0 FakeInternet bind to be rejected by default")
	}

	// Explicit opt-in allows wildcard validation.
	if _, err := NewDNSServer(DNSConfig{ListenAddr: "0.0.0.0:0", AllowWildcard: true, DefaultIPv4: "127.0.0.1"}); err != nil {
		t.Fatalf("expected wildcard DNS bind with AllowWildcard=true to pass validation: %v", err)
	}
}

func TestDNSResponderUDPTCPAndMalformedResilience(t *testing.T) {
	var liveMu sync.Mutex
	var liveEvents []Event

	longTXT := strings.Repeat("beacon-chunk-", 25) // > 255 bytes to verify multi-string TXT chunking
	srv, err := NewDNSServer(DNSConfig{
		ListenAddr:  "127.0.0.1:0",
		DefaultIPv4: "10.20.0.2",
		DefaultIPv6: "fd00:20::2",
		DefaultTTL:  120,
		Records: map[string]DNSRecord{
			"c2.evil.example": {
				A:    []string{"10.20.0.99"},
				AAAA: []string{"fd00:20::99"},
				TXT:  []string{"cmd=whoami", longTXT},
				MX:   []MXRecord{{Preference: 10, Exchange: "mail.evil.example"}},
				TTL:  300,
			},
			"alias.evil.example": {
				CNAME: "c2.evil.example",
				TTL:   180,
			},
			"*.evil.example": {
				A:   []string{"10.20.0.55"},
				TXT: []string{"wildcard-beacon-ack"},
			},
		},
		OnEvent: func(ev Event) {
			liveMu.Lock()
			liveEvents = append(liveEvents, ev)
			liveMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewDNSServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("DNSServer.Start: %v", err)
	}
	defer func() { _ = srv.Close() }()

	if srv.UDPAddr() == "" || srv.TCPAddr() == "" {
		t.Fatalf("expected non-empty UDP/TCP addrs, got udp=%q tcp=%q", srv.UDPAddr(), srv.TCPAddr())
	}

	// 1. Exact A record over UDP
	resp := sendUDPQuery(t, srv.UDPAddr(), buildTestDNSQuery(0x1001, "c2.evil.example", TypeA))
	id, rcode, answers := parseTestDNSResponse(t, resp)
	if id != 0x1001 || rcode != RCodeNoError || len(answers) != 1 {
		t.Fatalf("unexpected A response: id=0x%x rcode=%d answers=%d", id, rcode, len(answers))
	}
	if got := net.IP(answers[0].RData).String(); got != "10.20.0.99" || answers[0].TTL != 300 {
		t.Fatalf("unexpected A answer: ip=%s ttl=%d", got, answers[0].TTL)
	}

	// 2. Exact AAAA record over TCP
	resp = sendTCPQuery(t, srv.TCPAddr(), buildTestDNSQuery(0x1002, "c2.evil.example", TypeAAAA))
	id, rcode, answers = parseTestDNSResponse(t, resp)
	if id != 0x1002 || rcode != RCodeNoError || len(answers) != 1 {
		t.Fatalf("unexpected AAAA response: id=0x%x rcode=%d answers=%d", id, rcode, len(answers))
	}
	if got := net.IP(answers[0].RData).String(); got != "fd00:20::99" {
		t.Fatalf("unexpected AAAA IP: %s", got)
	}

	// 3. Multi-chunk TXT record over TCP (exceeds 512 UDP if large, tests RFC 1035 chunking)
	resp = sendTCPQuery(t, srv.TCPAddr(), buildTestDNSQuery(0x1003, "c2.evil.example", TypeTXT))
	_, rcode, answers = parseTestDNSResponse(t, resp)
	if rcode != RCodeNoError || len(answers) != 2 {
		t.Fatalf("unexpected TXT response: rcode=%d answers=%d", rcode, len(answers))
	}
	if got := decodeTXTRData(t, answers[0].RData); got != "cmd=whoami" {
		t.Fatalf("unexpected TXT[0]: %q", got)
	}
	if got := decodeTXTRData(t, answers[1].RData); got != longTXT {
		t.Fatalf("unexpected long TXT[1]: got len=%d want len=%d", len(got), len(longTXT))
	}

	// 4. Direct CNAME query + A query following CNAME chain
	resp = sendUDPQuery(t, srv.UDPAddr(), buildTestDNSQuery(0x1004, "alias.evil.example", TypeCNAME))
	_, rcode, answers = parseTestDNSResponse(t, resp)
	if rcode != RCodeNoError || len(answers) != 1 || answers[0].Type != TypeCNAME {
		t.Fatalf("unexpected CNAME response: rcode=%d answers=%+v", rcode, answers)
	}
	cnameTarget, _, err := decodeDNSName(answers[0].RData, 0)
	if err != nil || cnameTarget != "c2.evil.example" {
		t.Fatalf("unexpected CNAME target: %q err=%v", cnameTarget, err)
	}

	resp = sendUDPQuery(t, srv.UDPAddr(), buildTestDNSQuery(0x1005, "alias.evil.example", TypeA))
	_, rcode, answers = parseTestDNSResponse(t, resp)
	if rcode != RCodeNoError || len(answers) != 2 {
		t.Fatalf("expected CNAME+A chain (2 answers), got rcode=%d len=%d", rcode, len(answers))
	}
	if answers[0].Type != TypeCNAME || answers[1].Type != TypeA || net.IP(answers[1].RData).String() != "10.20.0.99" {
		t.Fatalf("unexpected CNAME chain resolution: %+v", answers)
	}

	// 5. MX query over UDP
	resp = sendUDPQuery(t, srv.UDPAddr(), buildTestDNSQuery(0x1006, "c2.evil.example", TypeMX))
	_, rcode, answers = parseTestDNSResponse(t, resp)
	if rcode != RCodeNoError || len(answers) != 1 || answers[0].Type != TypeMX {
		t.Fatalf("unexpected MX response: rcode=%d answers=%+v", rcode, answers)
	}
	pref := binary.BigEndian.Uint16(answers[0].RData[0:2])
	exch, _, err := decodeDNSName(answers[0].RData, 2)
	if err != nil || pref != 10 || exch != "mail.evil.example" {
		t.Fatalf("unexpected MX rdata: pref=%d exchange=%q err=%v", pref, exch, err)
	}

	// 6. Wildcard rule (*.evil.example) for arbitrary exfil subdomain
	resp = sendUDPQuery(t, srv.UDPAddr(), buildTestDNSQuery(0x1007, "deadbeef.exfil.evil.example", TypeA))
	_, rcode, answers = parseTestDNSResponse(t, resp)
	if rcode != RCodeNoError || len(answers) != 1 || net.IP(answers[0].RData).String() != "10.20.0.55" {
		t.Fatalf("expected wildcard A 10.20.0.55, got rcode=%d answers=%+v", rcode, answers)
	}

	// 7. Catch-all sinkhole IP for arbitrary external domain (A & AAAA)
	resp = sendUDPQuery(t, srv.UDPAddr(), buildTestDNSQuery(0x1008, "update.external-domain.org", TypeA))
	_, rcode, answers = parseTestDNSResponse(t, resp)
	if rcode != RCodeNoError || len(answers) != 1 || net.IP(answers[0].RData).String() != "10.20.0.2" {
		t.Fatalf("expected sinkhole A 10.20.0.2, got rcode=%d answers=%+v", rcode, answers)
	}
	resp = sendUDPQuery(t, srv.UDPAddr(), buildTestDNSQuery(0x1009, "update.external-domain.org", TypeAAAA))
	_, rcode, answers = parseTestDNSResponse(t, resp)
	if rcode != RCodeNoError || len(answers) != 1 || net.IP(answers[0].RData).String() != "fd00:20::2" {
		t.Fatalf("expected sinkhole AAAA fd00:20::2, got rcode=%d answers=%+v", rcode, answers)
	}

	// 8. Malformed packets resilience:
	// 8a. Truncated packet (< 12 bytes) sent over UDP should be ignored without crashing.
	udpConn, err := net.Dial("udp", srv.UDPAddr())
	if err != nil {
		t.Fatalf("dial udp for malformed test: %v", err)
	}
	_, _ = udpConn.Write([]byte{0x01, 0x02, 0x03})
	_ = udpConn.Close()

	// 8b. Pointer compression self-loop -> FormErr
	loopPkt := []byte{
		0xAB, 0xCD, // ID
		0x01, 0x00, // Standard query
		0x00, 0x01, // QDCOUNT=1
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xC0, 0x0C, // Pointer back to offset 12 (self-loop!)
		0x00, 0x01, 0x00, 0x01,
	}
	resp = sendUDPQuery(t, srv.UDPAddr(), loopPkt)
	id, rcode, _ = parseTestDNSResponse(t, resp)
	if id != 0xABCD || rcode != RCodeFormErr {
		t.Fatalf("expected FormErr on pointer loop, got id=0x%x rcode=%d", id, rcode)
	}

	// 8c. Server still answers cleanly after malformed input
	resp = sendUDPQuery(t, srv.UDPAddr(), buildTestDNSQuery(0x100A, "healthy.check.test", TypeA))
	_, rcode, answers = parseTestDNSResponse(t, resp)
	if rcode != RCodeNoError || len(answers) != 1 || net.IP(answers[0].RData).String() != "10.20.0.2" {
		t.Fatalf("server unhealthy after malformed packet: rcode=%d", rcode)
	}

	// Verify captured events, callbacks, and stats
	events := srv.Events()
	if len(events) != 10 {
		t.Fatalf("expected 10 valid DNS QueryEvents, got %d", len(events))
	}
	st := srv.Stats()
	if st.TotalQueries != 10 || st.UDPQueries != 8 || st.TCPQueries != 2 {
		t.Fatalf("unexpected DNS stats: %+v", st)
	}
	if st.MalformedPackets < 1 {
		t.Fatalf("expected MalformedPackets >= 1, got %d", st.MalformedPackets)
	}

	liveMu.Lock()
	liveCount := len(liveEvents)
	liveMu.Unlock()
	if liveCount != 10 {
		t.Fatalf("expected 10 live DNS callbacks, got %d", liveCount)
	}
}

func TestHTTPAndHTTPSResponderAndRangePKI(t *testing.T) {
	rangePKI, err := pki.NewRangePKI("test-fakeinet-range", time.Hour)
	if err != nil {
		t.Fatalf("NewRangePKI: %v", err)
	}

	var cbMu sync.Mutex
	var cbEvents []Event

	srv, err := NewHTTPServer(HTTPConfig{
		HTTPAddr:  "127.0.0.1:0",
		HTTPSAddr: "127.0.0.1:0",
		RangePKI:  rangePKI,
		Routes: []RouteRule{
			{
				Host:       "*.evil.example",
				Method:     "POST",
				Path:       "/api/v1/*",
				StatusCode: http.StatusAccepted,
				Headers:    map[string]string{"Content-Type": "application/json", "X-C2-Node": "fakeinet"},
				Body:       `{"ack":true,"sleep":30}`,
			},
		},
		OnEvent: func(ev Event) {
			cbMu.Lock()
			cbEvents = append(cbEvents, ev)
			cbMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewHTTPServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("HTTPServer.Start: %v", err)
	}
	defer func() { _ = srv.Close(context.Background()) }()

	// 1. Custom route with POST body SHA-256 capture
	postBody := []byte(`{"agent":"target-linux","hostname":"workstation-01"}`)
	wantSHA := sha256.Sum256(postBody)
	wantSHAHex := hex.EncodeToString(wantSHA[:])

	req, err := http.NewRequest(http.MethodPost, "http://"+srv.HTTPAddr()+"/api/v1/checkin?id=42", bytes.NewReader(postBody))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Host = "beacon.evil.example"
	req.Header.Set("User-Agent", "METEOR-Test-Beacon/1.0")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("HTTP POST custom route: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusAccepted || resp.Header.Get("X-C2-Node") != "fakeinet" {
		t.Fatalf("unexpected custom route response: status=%d hdr=%q", resp.StatusCode, resp.Header.Get("X-C2-Node"))
	}
	if string(body) != `{"ack":true,"sleep":30}` {
		t.Fatalf("unexpected custom route body: %q", string(body))
	}

	// 2. INetSim-style default extension responders
	extCases := []struct {
		path        string
		wantPrefix  string
		wantCT      string
		checkBinary bool
	}{
		{path: "/payload.exe", wantPrefix: "MZ", wantCT: "application/octet-stream", checkBinary: true},
		{path: "/stager.ps1", wantPrefix: "Write-Output", wantCT: "text/plain"},
		{path: "/stage.sh", wantPrefix: "#!/bin/sh", wantCT: "text/x-shellscript"},
		{path: "/config.json", wantPrefix: `{"status":"ok"`, wantCT: "application/json"},
		{path: "/feed.xml", wantPrefix: "<?xml", wantCT: "application/xml"},
		{path: "/index.html", wantPrefix: "<!DOCTYPE html>", wantCT: "text/html"},
		{path: "/notes.txt", wantPrefix: "METEOR FakeInet", wantCT: "text/plain"},
		{path: "/app.js", wantPrefix: "// METEOR FakeInet", wantCT: "application/javascript"},
		{path: "/favicon.ico", wantPrefix: "\x00\x00\x01\x00", wantCT: "image/x-icon", checkBinary: true},
	}

	for _, tc := range extCases {
		r, err := http.Get("http://" + srv.HTTPAddr() + tc.path)
		if err != nil {
			t.Fatalf("GET %s: %v", tc.path, err)
		}
		b, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: status=%d", tc.path, r.StatusCode)
		}
		if !strings.Contains(r.Header.Get("Content-Type"), tc.wantCT) {
			t.Fatalf("GET %s: content-type=%q want contains %q", tc.path, r.Header.Get("Content-Type"), tc.wantCT)
		}
		if !bytes.HasPrefix(b, []byte(tc.wantPrefix)) {
			t.Fatalf("GET %s: unexpected body prefix %q", tc.path, string(b[:min(len(b), 24)]))
		}
	}

	// 3. 1 MiB body capture cap verification
	oversized := bytes.Repeat([]byte("A"), maxBodyCaptureBytes+4096)
	capSHA := sha256.Sum256(oversized[:maxBodyCaptureBytes])
	capSHAHex := hex.EncodeToString(capSHA[:])
	rOver, err := http.Post("http://"+srv.HTTPAddr()+"/upload.json", "application/octet-stream", bytes.NewReader(oversized))
	if err != nil {
		t.Fatalf("POST oversized: %v", err)
	}
	_, _ = io.Copy(io.Discard, rOver.Body)
	_ = rOver.Body.Close()

	// 4. Real HTTPS TLS verification against Range CA (both TLS 1.2 and TLS 1.3 + dynamic SNI)
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(rangePKI.CAPEM()) {
		t.Fatal("failed to append Range CA PEM")
	}

	for _, tlsVer := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		httpsClient := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					RootCAs:    caPool,
					ServerName: "dynamic-c2.evil.example",
					MinVersion: tlsVer,
					MaxVersion: tlsVer,
				},
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, network, srv.HTTPSAddr())
				},
			},
		}
		rTLS, err := httpsClient.Get("https://dynamic-c2.evil.example/beacon.json")
		if err != nil {
			t.Fatalf("HTTPS GET (TLS 0x%x): %v", tlsVer, err)
		}
		if rTLS.TLS == nil || len(rTLS.TLS.PeerCertificates) == 0 {
			t.Fatalf("expected peer certificate on TLS 0x%x", tlsVer)
		}
		if rTLS.TLS.Version != tlsVer {
			t.Fatalf("expected negotiated TLS 0x%x, got 0x%x", tlsVer, rTLS.TLS.Version)
		}
		_, _ = io.Copy(io.Discard, rTLS.Body)
		_ = rTLS.Body.Close()
	}

	// Verify captured events & stats
	events := srv.Events()
	wantTotal := int64(1 + len(extCases) + 1 + 2)
	if int64(len(events)) != wantTotal {
		t.Fatalf("expected %d HTTPEvents, got %d", wantTotal, len(events))
	}

	first := events[0]
	if first.Scheme != "http" || first.Method != "POST" || first.Path != "/api/v1/checkin" ||
		first.UserAgent != "METEOR-Test-Beacon/1.0" || first.StatusCode != http.StatusAccepted ||
		first.BodySize != int64(len(postBody)) || first.BodySHA256 != wantSHAHex || first.BodyTruncated {
		t.Fatalf("unexpected first HTTPEvent: %+v", first)
	}

	overEv := events[1+len(extCases)]
	if overEv.BodySize != maxBodyCaptureBytes || !overEv.BodyTruncated || overEv.BodySHA256 != capSHAHex {
		t.Fatalf("unexpected oversized HTTPEvent: size=%d truncated=%v sha=%s", overEv.BodySize, overEv.BodyTruncated, overEv.BodySHA256)
	}

	st := srv.Stats()
	if st.TotalRequests != wantTotal || st.HTTPSRequests != 2 || st.HTTPRequests != wantTotal-2 {
		t.Fatalf("unexpected HTTPStats: %+v", st)
	}

	cbMu.Lock()
	cbCount := len(cbEvents)
	cbMu.Unlock()
	if int64(cbCount) != wantTotal {
		t.Fatalf("expected %d live HTTP callbacks, got %d", wantTotal, cbCount)
	}
}

func TestCombinedFakeInternetLifecycleAuditLogAndConfigLoader(t *testing.T) {
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "audit.jsonl")
	yamlCfgPath := filepath.Join(tmpDir, "fakeinet.yaml")
	jsonCfgPath := filepath.Join(tmpDir, "fakeinet.json")

	yamlData := `bind_ip: 127.0.0.1
dns_port: 0
http_port: 0
https_port: 0
sinkhole_ip: 10.20.0.2
dns:
  records:
    "beacon.c2.meteor.test":
      a: ["10.20.0.2"]
      txt: ["sleep=15"]
http:
  routes:
    - path: /healthz
      status_code: 200
      body: ok
`
	if err := os.WriteFile(yamlCfgPath, []byte(yamlData), 0o600); err != nil {
		t.Fatalf("write yaml config: %v", err)
	}
	cfg, err := LoadConfigFile(yamlCfgPath)
	if err != nil {
		t.Fatalf("LoadConfigFile YAML: %v", err)
	}
	cfg.LogFile = logPath

	if err := os.WriteFile(jsonCfgPath, []byte(`{"bind_ip":"127.0.0.1","dns_port":0,"http_port":0,"https_port":-1}`), 0o600); err != nil {
		t.Fatalf("write json config: %v", err)
	}
	jCfg, err := LoadConfigFile(jsonCfgPath)
	if err != nil {
		t.Fatalf("LoadConfigFile JSON: %v", err)
	}
	if jCfg.HTTPSPort != -1 || jCfg.BindIP != "127.0.0.1" {
		t.Fatalf("unexpected parsed JSON config: %+v", jCfg)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("fakeinet.New: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("fakeinet.Start: %v", err)
	}
	defer func() { _ = srv.Close() }()

	// Issue a DNS query and an HTTP request + HTTPS request against the combined server
	resp := sendUDPQuery(t, srv.DNSUDPAddr(), buildTestDNSQuery(0x2001, "beacon.c2.meteor.test", TypeTXT))
	_, rcode, answers := parseTestDNSResponse(t, resp)
	if rcode != RCodeNoError || len(answers) != 1 || decodeTXTRData(t, answers[0].RData) != "sleep=15" {
		t.Fatalf("unexpected combined DNS TXT response: rcode=%d answers=%+v", rcode, answers)
	}

	httpResp, err := http.Get("http://" + srv.HTTPAddr() + "/healthz")
	if err != nil {
		t.Fatalf("combined HTTP GET: %v", err)
	}
	_, _ = io.Copy(io.Discard, httpResp.Body)
	_ = httpResp.Body.Close()

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(srv.CAPEM()) {
		t.Fatal("failed to parse ephemeral FakeInternet CA PEM")
	}
	httpsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS12},
		},
	}
	httpsResp, err := httpsClient.Get("https://" + srv.HTTPSAddr() + "/stage.sh")
	if err != nil {
		t.Fatalf("combined HTTPS GET: %v", err)
	}
	_, _ = io.Copy(io.Discard, httpsResp.Body)
	_ = httpsResp.Body.Close()

	// SnapshotEvents & Stats check
	snap := srv.SnapshotEvents()
	if len(snap) != 3 {
		t.Fatalf("expected 3 snapshot events, got %d", len(snap))
	}
	st := srv.Stats()
	if st.TotalEvents != 3 || st.DNS.TotalQueries != 1 || st.HTTP.HTTPRequests != 1 || st.HTTP.HTTPSRequests != 1 {
		t.Fatalf("unexpected combined stats: %+v", st)
	}

	// Clean idempotent Close
	if err := srv.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("second idempotent Close: %v", err)
	}

	// Verify JSONL audit log contents
	f, err := os.Open(logPath)
	if err != nil {
		t.Fatalf("open audit log: %v", err)
	}
	defer func() { _ = f.Close() }()

	var logged []Event
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var ev Event
		if err := json.Unmarshal(scanner.Bytes(), &ev); err != nil {
			t.Fatalf("unmarshal audit log line %q: %v", scanner.Text(), err)
		}
		logged = append(logged, ev)
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan audit log: %v", err)
	}
	if len(logged) != 3 {
		t.Fatalf("expected 3 JSONL audit log records, got %d", len(logged))
	}
	if logged[0].Kind != EventKindDNS || logged[1].Kind != EventKindHTTP || logged[2].Kind != EventKindHTTP {
		t.Fatalf("unexpected audit log event kinds: %+v", logged)
	}
}

func TestAirgappedC2FakeInetTemplatesValid(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("failed to resolve caller path")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "..", ".."))

	topoPath := filepath.Join(repoRoot, "templates", "airgapped-c2-fakeinet", "topology.yaml")
	topo, err := config.LoadTopology(topoPath)
	if err != nil {
		t.Fatalf("LoadTopology(%q) failed: %v", topoPath, err)
	}
	if topo.Metadata.Name != "airgapped-c2-fakeinet" {
		t.Fatalf("unexpected topology name: %q", topo.Metadata.Name)
	}
	if len(topo.Nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d", len(topo.Nodes))
	}

	var foundVLAN20 bool
	for _, n := range topo.Networks {
		if n.Egress != "deny" {
			t.Fatalf("network %q must have egress=deny, got %q", n.Name, n.Egress)
		}
		if n.CIDR == "10.20.0.0/24" && n.VLANID == 20 {
			foundVLAN20 = true
		}
	}
	if !foundVLAN20 {
		t.Fatal("expected isolated 10.20.0.0/24 network with vlan_id=20")
	}

	nodeRoles := make(map[string][]string, len(topo.Nodes))
	for _, n := range topo.Nodes {
		nodeRoles[n.ID] = n.Roles
	}
	if !sliceContains(nodeRoles["siem-wazuh"], "siem-wazuh") {
		t.Fatalf("siem-wazuh node missing siem-wazuh role: %v", nodeRoles["siem-wazuh"])
	}
	if !sliceContains(nodeRoles["fake-inet"], "fake-internet") {
		t.Fatalf("fake-inet node missing fake-internet role: %v", nodeRoles["fake-inet"])
	}
	for _, wantRole := range []string{"target", "meteor-bot", "wazuh-agent"} {
		if !sliceContains(nodeRoles["target-linux"], wantRole) {
			t.Fatalf("target-linux node missing %q role: %v", wantRole, nodeRoles["target-linux"])
		}
	}

	scPath := filepath.Join(repoRoot, "templates", "airgapped-c2-fakeinet", "scenario.yaml")
	sc, err := config.LoadScenario(scPath)
	if err != nil {
		t.Fatalf("LoadScenario(%q) failed: %v", scPath, err)
	}
	if sc.Metadata.Name != "airgapped-c2-fakeinet" {
		t.Fatalf("unexpected scenario name: %q", sc.Metadata.Name)
	}
	if len(sc.Steps) < 2 {
		t.Fatalf("expected at least 2 C2 steps, got %d", len(sc.Steps))
	}

	var sawDNS, sawHTTP bool
	for _, step := range sc.Steps {
		switch step.TechniqueID {
		case "T1071.004":
			sawDNS = true
		case "T1071.001":
			sawHTTP = true
		}
	}
	if !sawDNS || !sawHTTP {
		t.Fatalf("expected both T1071.004 and T1071.001 steps, sawDNS=%v sawHTTP=%v", sawDNS, sawHTTP)
	}
}

func TestDNSRFC1035WireEdgeCases(t *testing.T) {
	// 1. Oversized TXT record (> 65535 wire bytes) rejected by NewDNSServer.
	oversizedTXT := strings.Repeat("X", 65536)
	if _, err := NewDNSServer(DNSConfig{
		ListenAddr: "127.0.0.1:0",
		Records: map[string]DNSRecord{
			"big.evil.example": {TXT: []string{oversizedTXT}},
		},
	}); err == nil {
		t.Fatal("expected oversized TXT record to be rejected by NewDNSServer")
	}
	if _, err := NewDNSServer(DNSConfig{
		ListenAddr: "127.0.0.1:0",
		DefaultTXT: oversizedTXT,
	}); err == nil {
		t.Fatal("expected oversized DefaultTXT to be rejected by NewDNSServer")
	}

	// 2. Negative start offset and RFC 1035 255-wire-octet domain limit.
	if _, _, err := decodeDNSName([]byte{0}, -1); err == nil {
		t.Fatal("expected error for negative start offset in decodeDNSName")
	}
	// 4 labels of 62 bytes = 4*(62+1) = 252 + 1 root = 253 <= 255 (valid).
	// 4 labels of 63 bytes = 4*(63+1) = 256 + 1 root = 257 > 255 (invalid).
	// Exact boundary: 3*64 + 62 + 1 root = 255 (valid), vs 3*64 + 63 + 1 root = 256 (invalid).
	validBoundary := encodeDNSNameRaw(strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61))
	if len(validBoundary) != 255 {
		t.Fatalf("expected 255-byte wire name, got %d", len(validBoundary))
	}
	if _, _, err := decodeDNSName(validBoundary, 0); err != nil {
		t.Fatalf("expected 255-wire-octet name to succeed, got %v", err)
	}
	tooLongBoundary := encodeDNSNameRaw(strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 62))
	if len(tooLongBoundary) != 256 {
		t.Fatalf("expected 256-byte wire name, got %d", len(tooLongBoundary))
	}
	if _, _, err := decodeDNSName(tooLongBoundary, 0); err == nil {
		t.Fatal("expected 256-wire-octet name to fail RFC 1035 max length check")
	}

	// 3. Live server checks: header pointer rejection, TypeANY CNAME deduplication,
	// DNS 0x20 case preservation, and TCP truncation (TC=1).
	chunk40k := strings.Repeat("Z", 35000) // ~35138 wire bytes each; 2 records > 65535 TCP limit
	srv, err := NewDNSServer(DNSConfig{
		ListenAddr:  "127.0.0.1:0",
		DefaultIPv4: "10.20.0.2",
		Records: map[string]DNSRecord{
			"c2.evil.example": {
				A: []string{"10.20.0.99"},
			},
			"alias.evil.example": {
				CNAME: "c2.evil.example",
			},
			"*.evil.example": {
				A: []string{"10.20.0.55"},
			},
			"huge.evil.example": {
				TXT: []string{chunk40k, chunk40k},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewDNSServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("DNSServer.Start: %v", err)
	}
	defer func() { _ = srv.Close() }()

	// 3a. Compression pointer targeting the 12-byte header (offset 4) -> FormErr.
	hdrPtrPkt := []byte{
		0x33, 0x44, 0x01, 0x00,
		0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xC0, 0x04, // pointer into header
		0x00, 0x01, 0x00, 0x01,
	}
	resp := sendUDPQuery(t, srv.UDPAddr(), hdrPtrPkt)
	_, rcode, _ := parseTestDNSResponse(t, resp)
	if rcode != RCodeFormErr {
		t.Fatalf("expected FormErr on header compression pointer, got rcode=%d", rcode)
	}

	// 3b. TypeANY on a CNAME-only record returns exactly 1 CNAME RR (not duplicated 3x).
	resp = sendUDPQuery(t, srv.UDPAddr(), buildTestDNSQuery(0x3001, "alias.evil.example", TypeANY))
	_, rcode, answers := parseTestDNSResponse(t, resp)
	if rcode != RCodeNoError || len(answers) != 1 || answers[0].Type != TypeCNAME {
		t.Fatalf("expected single CNAME RR for TypeANY on alias.evil.example, got rcode=%d answers=%+v", rcode, answers)
	}

	// 3c. Mixed-case QNAME (DNS 0x20) preserved verbatim in Question echo, lowercase in QueryEvent.
	qnameMixed := encodeDNSNameRaw("BeAcOn.EvIl.ExAmPlE")
	mixedPkt := make([]byte, dnsHeaderSize+len(qnameMixed)+4)
	binary.BigEndian.PutUint16(mixedPkt[0:2], 0x3002)
	binary.BigEndian.PutUint16(mixedPkt[2:4], 0x0100)
	binary.BigEndian.PutUint16(mixedPkt[4:6], 1)
	copy(mixedPkt[dnsHeaderSize:], qnameMixed)
	off := dnsHeaderSize + len(qnameMixed)
	binary.BigEndian.PutUint16(mixedPkt[off:off+2], TypeA)
	binary.BigEndian.PutUint16(mixedPkt[off+2:off+4], ClassIN)

	resp = sendUDPQuery(t, srv.UDPAddr(), mixedPkt)
	echoedName, _, err := decodeDNSName(resp, dnsHeaderSize)
	if err != nil {
		t.Fatalf("decode echoed QNAME: %v", err)
	}
	if echoedName != "BeAcOn.EvIl.ExAmPlE" {
		t.Fatalf("expected echoed Question QNAME case preserved as BeAcOn.EvIl.ExAmPlE, got %q", echoedName)
	}
	_, rcode, answers = parseTestDNSResponse(t, resp)
	if rcode != RCodeNoError || len(answers) != 1 || net.IP(answers[0].RData).String() != "10.20.0.55" {
		t.Fatalf("expected wildcard match 10.20.0.55 for mixed-case query, got rcode=%d answers=%+v", rcode, answers)
	}

	// 3d. TCP response exceeding 65535 bytes truncates cleanly with TC=1 instead of dropping.
	resp = sendTCPQuery(t, srv.TCPAddr(), buildTestDNSQuery(0x3003, "huge.evil.example", TypeTXT))
	if len(resp) > dnsMaxTCPMsgSize {
		t.Fatalf("TCP response exceeded max size: %d", len(resp))
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	if (flags & 0x0200) == 0 {
		t.Fatalf("expected TC bit set on truncated oversized TCP response, flags=0x%04x", flags)
	}
	_, rcode, answers = parseTestDNSResponse(t, resp)
	if rcode != RCodeNoError || len(answers) != 1 {
		t.Fatalf("expected 1 TXT RR before TCP truncation, got rcode=%d len=%d", rcode, len(answers))
	}
}

func TestFakeInternetConcurrentCancelAndClose(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "concurrent.jsonl")
	srv, err := New(Config{
		BindIP:     "127.0.0.1",
		DNSPort:    0,
		HTTPPort:   0,
		HTTPSPort:  0,
		SinkholeIP: "10.20.0.2",
		LogFile:    logPath,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	if err := srv.Start(ctx); err != nil {
		cancel()
		t.Fatalf("Start: %v", err)
	}

	// Open an idle TCP connection to DNS to verify Close() tears down without blocking for dnsTCPTimeout.
	idleTCP, err := net.DialTimeout("tcp", srv.DNSTCPAddr(), 2*time.Second)
	if err != nil {
		cancel()
		_ = srv.Close()
		t.Fatalf("dial idle DNS TCP: %v", err)
	}
	defer func() { _ = idleTCP.Close() }()

	startClose := time.Now()
	var wg sync.WaitGroup
	errs := make([]error, 6)
	cancel()
	for i := range errs {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = srv.Close()
		}(i)
	}
	wg.Wait()

	if elapsed := time.Since(startClose); elapsed > 2*time.Second {
		t.Fatalf("concurrent cancel+Close took too long (%v), possible TCP shutdown hang", elapsed)
	}
	for i, cerr := range errs {
		if cerr != nil {
			t.Fatalf("Close caller %d returned error: %v", i, cerr)
		}
	}
}

func sliceContains(items []string, target string) bool {
	for _, it := range items {
		if it == target {
			return true
		}
	}
	return false
}
