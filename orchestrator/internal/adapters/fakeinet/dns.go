// SPDX-License-Identifier: MPL-2.0

package fakeinet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// RFC 1035 DNS resource record types supported by the FakeInternet responder.
const (
	TypeA     uint16 = 1
	TypeCNAME uint16 = 5
	TypeMX    uint16 = 15
	TypeTXT   uint16 = 16
	TypeAAAA  uint16 = 28
	TypeANY   uint16 = 255
)

// RFC 1035 DNS classes and response codes.
const (
	ClassIN uint16 = 1

	RCodeNoError  uint16 = 0
	RCodeFormErr  uint16 = 1
	RCodeServFail uint16 = 2
	RCodeNXDomain uint16 = 3
	RCodeNotImp   uint16 = 4
	RCodeRefused  uint16 = 5
)

const (
	dnsHeaderSize    = 12
	dnsMaxUDPSize    = 512
	dnsMaxTCPMsgSize = 65535
	dnsMaxNameLen    = 255
	dnsMaxLabelLen   = 63
	dnsMaxJumps      = 16
	dnsMaxCNAMEHops  = 8
	dnsDefaultTTL    = 60
	dnsTCPTimeout    = 5 * time.Second
)

var (
	errDNSFormErr = errors.New("fakeinet: malformed DNS message")
)

// MXRecord represents a DNS Mail Exchange record entry.
type MXRecord struct {
	Preference uint16 `yaml:"preference" json:"preference"`
	Exchange   string `yaml:"exchange" json:"exchange"`
}

// DNSRecord defines static or wildcard resource records for a domain pattern.
type DNSRecord struct {
	A     []string   `yaml:"a,omitempty" json:"a,omitempty"`
	AAAA  []string   `yaml:"aaaa,omitempty" json:"aaaa,omitempty"`
	TXT   []string   `yaml:"txt,omitempty" json:"txt,omitempty"`
	CNAME string     `yaml:"cname,omitempty" json:"cname,omitempty"`
	MX    []MXRecord `yaml:"mx,omitempty" json:"mx,omitempty"`
	TTL   uint32     `yaml:"ttl,omitempty" json:"ttl,omitempty"`
}

// DNSConfig configures the pure-Go RFC 1035 UDP/TCP DNS responder.
type DNSConfig struct {
	// ListenAddr is the host:port address to bind both UDP and TCP listeners (e.g. "127.0.0.1:5353").
	ListenAddr string `yaml:"listen_addr" json:"listen_addr"`
	// AllowWildcard permits binding to unspecified addresses (0.0.0.0 or ::) when explicitly enabled.
	AllowWildcard bool `yaml:"allow_wildcard" json:"allow_wildcard"`
	// DefaultIPv4 is the catch-all sinkhole IPv4 address returned for unmatched A queries.
	DefaultIPv4 string `yaml:"default_ipv4" json:"default_ipv4"`
	// DefaultIPv6 is the optional catch-all sinkhole IPv6 address returned for unmatched AAAA queries.
	DefaultIPv6 string `yaml:"default_ipv6,omitempty" json:"default_ipv6,omitempty"`
	// DefaultTXT is an optional catch-all TXT payload returned for unmatched TXT queries.
	DefaultTXT string `yaml:"default_txt,omitempty" json:"default_txt,omitempty"`
	// DefaultTTL is the TTL in seconds for records that do not specify their own TTL.
	DefaultTTL uint32 `yaml:"default_ttl,omitempty" json:"default_ttl,omitempty"`
	// Records maps exact domain names (e.g. "c2.evil.example") or wildcards (e.g. "*.evil.example")
	// to their configured DNS answers.
	Records map[string]DNSRecord `yaml:"records,omitempty" json:"records,omitempty"`
	// OnEvent receives a live callback for every handled DNS query.
	OnEvent func(Event) `yaml:"-" json:"-"`
}

// QueryEvent captures structured telemetry for a single DNS query handled by DNSServer.
type QueryEvent struct {
	Timestamp time.Time `json:"timestamp"`
	Protocol  string    `json:"protocol"`
	ClientIP  string    `json:"client_ip"`
	Domain    string    `json:"domain"`
	QType     string    `json:"qtype"`
	Answer    string    `json:"answer"`
}

// DNSStats holds thread-safe counters for DNSServer.
type DNSStats struct {
	TotalQueries     int64            `json:"total_queries"`
	UDPQueries       int64            `json:"udp_queries"`
	TCPQueries       int64            `json:"tcp_queries"`
	MalformedPackets int64            `json:"malformed_packets"`
	ByQType          map[string]int64 `json:"by_qtype"`
}

type parsedDNSRecord struct {
	a     []net.IP
	aaaa  []net.IP
	txt   []string
	cname string
	mx    []MXRecord
	ttl   uint32
}

// DNSServer is a pure-Go RFC 1035 UDP and TCP DNS responder for air-gapped C2 simulations.
type DNSServer struct {
	cfg         DNSConfig
	defaultIPv4 net.IP
	defaultIPv6 net.IP
	defaultTTL  uint32
	records     map[string]parsedDNSRecord

	udpConn net.PacketConn
	tcpLn   net.Listener

	mu         sync.RWMutex
	events     []QueryEvent
	stats      DNSStats
	activeConn map[net.Conn]struct{}

	closing atomic.Bool
	wg      sync.WaitGroup
}

// NewDNSServer validates cfg and constructs a DNSServer ready to Start.
func NewDNSServer(cfg DNSConfig) (*DNSServer, error) {
	if _, _, err := validateBindListenAddr(cfg.ListenAddr, cfg.AllowWildcard); err != nil {
		return nil, fmt.Errorf("fakeinet dns: %w", err)
	}

	ttl := cfg.DefaultTTL
	if ttl == 0 {
		ttl = dnsDefaultTTL
	}

	var defV4 net.IP
	if strings.TrimSpace(cfg.DefaultIPv4) != "" {
		addr, err := netip.ParseAddr(strings.TrimSpace(cfg.DefaultIPv4))
		if err != nil || !addr.Is4() {
			return nil, fmt.Errorf("fakeinet dns: invalid default_ipv4 %q", cfg.DefaultIPv4)
		}
		defV4 = net.IP(addr.AsSlice())
	}

	var defV6 net.IP
	if strings.TrimSpace(cfg.DefaultIPv6) != "" {
		addr, err := netip.ParseAddr(strings.TrimSpace(cfg.DefaultIPv6))
		if err != nil || !addr.Is6() || addr.Is4In6() {
			return nil, fmt.Errorf("fakeinet dns: invalid default_ipv6 %q", cfg.DefaultIPv6)
		}
		defV6 = net.IP(addr.AsSlice())
	}

	if cfg.DefaultTXT != "" {
		if _, err := encodeTXTRData(cfg.DefaultTXT); err != nil {
			return nil, fmt.Errorf("fakeinet dns: default_txt: %w", err)
		}
	}

	parsed := make(map[string]parsedDNSRecord, len(cfg.Records))
	for rawDomain, rec := range cfg.Records {
		key := normalizeDomainPattern(rawDomain)
		if key == "" {
			return nil, fmt.Errorf("fakeinet dns: empty domain key in records")
		}
		pr, err := parseDNSRecord(rec, ttl)
		if err != nil {
			return nil, fmt.Errorf("fakeinet dns: record %q: %w", rawDomain, err)
		}
		parsed[key] = pr
	}

	return &DNSServer{
		cfg:         cfg,
		defaultIPv4: defV4,
		defaultIPv6: defV6,
		defaultTTL:  ttl,
		records:     parsed,
		stats: DNSStats{
			ByQType: make(map[string]int64),
		},
		activeConn: make(map[net.Conn]struct{}),
	}, nil
}

func parseDNSRecord(rec DNSRecord, defaultTTL uint32) (parsedDNSRecord, error) {
	out := parsedDNSRecord{
		txt:   append([]string(nil), rec.TXT...),
		cname: normalizeDomain(rec.CNAME),
		ttl:   rec.TTL,
	}
	if out.ttl == 0 {
		out.ttl = defaultTTL
	}
	for _, rawIP := range rec.A {
		addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
		if err != nil || !addr.Is4() {
			return parsedDNSRecord{}, fmt.Errorf("invalid A record IP %q", rawIP)
		}
		out.a = append(out.a, net.IP(addr.AsSlice()))
	}
	for _, rawIP := range rec.AAAA {
		addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
		if err != nil || !addr.Is6() || addr.Is4In6() {
			return parsedDNSRecord{}, fmt.Errorf("invalid AAAA record IP %q", rawIP)
		}
		out.aaaa = append(out.aaaa, net.IP(addr.AsSlice()))
	}
	for _, txt := range rec.TXT {
		if _, err := encodeTXTRData(txt); err != nil {
			return parsedDNSRecord{}, fmt.Errorf("invalid TXT record: %w", err)
		}
	}
	for _, mx := range rec.MX {
		ex := normalizeDomain(mx.Exchange)
		if ex == "" {
			return parsedDNSRecord{}, fmt.Errorf("MX record exchange must not be empty")
		}
		out.mx = append(out.mx, MXRecord{
			Preference: mx.Preference,
			Exchange:   ex,
		})
	}
	return out, nil
}

// Start binds the UDP and TCP listeners and starts serving DNS queries.
func (s *DNSServer) Start() error {
	host, portStr, err := validateBindListenAddr(s.cfg.ListenAddr, s.cfg.AllowWildcard)
	if err != nil {
		return fmt.Errorf("fakeinet dns: %w", err)
	}

	udpConn, tcpLn, err := bindDNSListeners(host, portStr)
	if err != nil {
		return fmt.Errorf("fakeinet dns: %w", err)
	}

	s.udpConn = udpConn
	s.tcpLn = tcpLn
	s.closing.Store(false)

	s.wg.Add(2)
	go s.serveUDP()
	go s.serveTCP()
	return nil
}

func bindDNSListeners(host, portStr string) (net.PacketConn, net.Listener, error) {
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, nil, fmt.Errorf("invalid port %q", portStr)
	}

	if port > 0 {
		addr := net.JoinHostPort(host, portStr)
		udpConn, err := net.ListenPacket("udp", addr)
		if err != nil {
			return nil, nil, fmt.Errorf("listen udp %s: %w", addr, err)
		}
		tcpLn, err := net.Listen("tcp", addr)
		if err != nil {
			_ = udpConn.Close()
			return nil, nil, fmt.Errorf("listen tcp %s: %w", addr, err)
		}
		return udpConn, tcpLn, nil
	}

	// Ephemeral port 0: try binding UDP and TCP onto the same dynamically allocated port.
	var lastErr error
	for range 8 {
		udpConn, err := net.ListenPacket("udp", net.JoinHostPort(host, "0"))
		if err != nil {
			return nil, nil, fmt.Errorf("listen udp %s:0: %w", host, err)
		}
		udpAddr, ok := udpConn.LocalAddr().(*net.UDPAddr)
		if !ok {
			_ = udpConn.Close()
			return nil, nil, fmt.Errorf("unexpected udp local addr %T", udpConn.LocalAddr())
		}
		tcpAddr := net.JoinHostPort(host, strconv.Itoa(udpAddr.Port))
		tcpLn, err := net.Listen("tcp", tcpAddr)
		if err == nil {
			return udpConn, tcpLn, nil
		}
		_ = udpConn.Close()
		lastErr = err
	}
	return nil, nil, fmt.Errorf("allocate matching ephemeral udp/tcp DNS port: %w", lastErr)
}

// Addr returns the bound UDP host:port address (matching TCPAddr when bound together).
func (s *DNSServer) Addr() string {
	return s.UDPAddr()
}

// UDPAddr returns the bound UDP host:port address.
func (s *DNSServer) UDPAddr() string {
	if s.udpConn == nil {
		return ""
	}
	return s.udpConn.LocalAddr().String()
}

// TCPAddr returns the bound TCP host:port address.
func (s *DNSServer) TCPAddr() string {
	if s.tcpLn == nil {
		return ""
	}
	return s.tcpLn.Addr().String()
}

// Close shuts down the UDP and TCP listeners and waits for active handlers to exit.
func (s *DNSServer) Close() error {
	if s == nil {
		return nil
	}
	s.closing.Store(true)

	var errs []error
	if s.udpConn != nil {
		if err := s.udpConn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	if s.tcpLn != nil {
		if err := s.tcpLn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}

	s.mu.Lock()
	for conn := range s.activeConn {
		_ = conn.Close()
	}
	s.mu.Unlock()

	s.wg.Wait()
	return errors.Join(errs...)
}

// Events returns a thread-safe copy of all captured DNS query events.
func (s *DNSServer) Events() []QueryEvent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]QueryEvent, len(s.events))
	copy(out, s.events)
	return out
}

// Stats returns a thread-safe snapshot of DNS query statistics.
func (s *DNSServer) Stats() DNSStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	byQType := make(map[string]int64, len(s.stats.ByQType))
	for k, v := range s.stats.ByQType {
		byQType[k] = v
	}
	return DNSStats{
		TotalQueries:     s.stats.TotalQueries,
		UDPQueries:       s.stats.UDPQueries,
		TCPQueries:       s.stats.TCPQueries,
		MalformedPackets: s.stats.MalformedPackets,
		ByQType:          byQType,
	}
}

func (s *DNSServer) serveUDP() {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, remoteAddr, err := s.udpConn.ReadFrom(buf)
		if err != nil {
			if s.closing.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		packet := make([]byte, n)
		copy(packet, buf[:n])

		resp := s.handlePacket("udp", extractIP(remoteAddr), packet, true)
		if len(resp) > 0 {
			_, _ = s.udpConn.WriteTo(resp, remoteAddr)
		}
	}
}

func (s *DNSServer) serveTCP() {
	defer s.wg.Done()
	for {
		conn, err := s.tcpLn.Accept()
		if err != nil {
			if s.closing.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		s.mu.Lock()
		if s.closing.Load() {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.activeConn[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()

		go s.handleTCPConn(conn)
	}
}

func (s *DNSServer) handleTCPConn(conn net.Conn) {
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		delete(s.activeConn, conn)
		s.mu.Unlock()
		_ = conn.Close()
	}()

	clientIP := extractIP(conn.RemoteAddr())
	var lenBuf [2]byte
	for {
		if err := conn.SetReadDeadline(time.Now().Add(dnsTCPTimeout)); err != nil {
			return
		}
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if msgLen == 0 || msgLen > dnsMaxTCPMsgSize {
			s.recordMalformed()
			return
		}
		packet := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, packet); err != nil {
			return
		}

		resp := s.handlePacket("tcp", clientIP, packet, false)
		if len(resp) == 0 || len(resp) > dnsMaxTCPMsgSize {
			continue
		}

		if err := conn.SetWriteDeadline(time.Now().Add(dnsTCPTimeout)); err != nil {
			return
		}
		frame := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(frame[:2], uint16(len(resp)))
		copy(frame[2:], resp)
		if _, err := conn.Write(frame); err != nil {
			return
		}
	}
}

type dnsHeader struct {
	ID      uint16
	Flags   uint16
	QDCount uint16
	ANCount uint16
	NSCount uint16
	ARCount uint16
}

type dnsQuestion struct {
	RawName string
	Name    string
	QType   uint16
	QClass  uint16
}

type dnsRR struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	RData []byte
	Text  string
}

func (s *DNSServer) handlePacket(protocol, clientIP string, packet []byte, isUDP bool) []byte {
	if len(packet) < dnsHeaderSize {
		s.recordMalformed()
		return nil
	}

	hdr := dnsHeader{
		ID:      binary.BigEndian.Uint16(packet[0:2]),
		Flags:   binary.BigEndian.Uint16(packet[2:4]),
		QDCount: binary.BigEndian.Uint16(packet[4:6]),
		ANCount: binary.BigEndian.Uint16(packet[6:8]),
		NSCount: binary.BigEndian.Uint16(packet[8:10]),
		ARCount: binary.BigEndian.Uint16(packet[10:12]),
	}

	// Ignore response packets (QR bit set) to prevent amplification loops.
	if (hdr.Flags & 0x8000) != 0 {
		return nil
	}

	rdFlag := hdr.Flags & 0x0100
	opcode := (hdr.Flags >> 11) & 0x000F
	if opcode != 0 {
		return buildDNSErrorResponse(hdr.ID, rdFlag, RCodeNotImp)
	}
	if hdr.QDCount == 0 {
		s.recordMalformed()
		return buildDNSErrorResponse(hdr.ID, rdFlag, RCodeFormErr)
	}

	q, _, err := parseDNSQuestion(packet, dnsHeaderSize)
	if err != nil {
		s.recordMalformed()
		return buildDNSErrorResponse(hdr.ID, rdFlag, RCodeFormErr)
	}

	answers, rcode := s.resolve(q)
	resp := buildDNSResponse(hdr.ID, rdFlag, rcode, q, answers, isUDP)

	answerSummary := make([]string, 0, len(answers))
	for _, rr := range answers {
		answerSummary = append(answerSummary, rr.Text)
	}

	now := time.Now().UTC()
	qTypeStr := qTypeName(q.QType)
	ev := QueryEvent{
		Timestamp: now,
		Protocol:  protocol,
		ClientIP:  clientIP,
		Domain:    q.Name,
		QType:     qTypeStr,
		Answer:    strings.Join(answerSummary, ", "),
	}
	s.recordEvent(ev)

	return resp
}

func (s *DNSServer) recordMalformed() {
	s.mu.Lock()
	s.stats.MalformedPackets++
	s.mu.Unlock()
}

func (s *DNSServer) recordEvent(ev QueryEvent) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.stats.TotalQueries++
	switch ev.Protocol {
	case "udp":
		s.stats.UDPQueries++
	case "tcp":
		s.stats.TCPQueries++
	}
	s.stats.ByQType[ev.QType]++
	cb := s.cfg.OnEvent
	s.mu.Unlock()

	if cb != nil {
		evCopy := ev
		cb(Event{
			Kind:      EventKindDNS,
			Timestamp: ev.Timestamp,
			DNS:       &evCopy,
		})
	}
}

func (s *DNSServer) resolve(q dnsQuestion) ([]dnsRR, uint16) {
	domain := normalizeDomain(q.Name)
	rec, matched := s.lookupRecord(domain)

	var answers []dnsRR
	switch q.QType {
	case TypeA:
		answers = s.resolveA(domain, rec, matched, 0)
	case TypeAAAA:
		answers = s.resolveAAAA(domain, rec, matched, 0)
	case TypeCNAME:
		if matched && rec.cname != "" {
			answers = append(answers, makeCNAMERR(domain, rec.cname, rec.ttl))
		}
	case TypeTXT:
		if matched && len(rec.txt) > 0 {
			for _, t := range rec.txt {
				answers = append(answers, makeTXTRR(domain, t, rec.ttl))
			}
		} else if s.cfg.DefaultTXT != "" {
			answers = append(answers, makeTXTRR(domain, s.cfg.DefaultTXT, s.defaultTTL))
		}
	case TypeMX:
		if matched && len(rec.mx) > 0 {
			for _, mx := range rec.mx {
				answers = append(answers, makeMXRR(domain, mx, rec.ttl))
			}
		}
	case TypeANY:
		if matched {
			for _, ip := range rec.a {
				answers = append(answers, makeARR(domain, ip, rec.ttl))
			}
			for _, ip := range rec.aaaa {
				answers = append(answers, makeAAAARR(domain, ip, rec.ttl))
			}
			if rec.cname != "" {
				answers = append(answers, makeCNAMERR(domain, rec.cname, rec.ttl))
			}
			for _, t := range rec.txt {
				answers = append(answers, makeTXTRR(domain, t, rec.ttl))
			}
			for _, mx := range rec.mx {
				answers = append(answers, makeMXRR(domain, mx, rec.ttl))
			}
		} else {
			if s.defaultIPv4 != nil {
				answers = append(answers, makeARR(domain, s.defaultIPv4, s.defaultTTL))
			}
			if s.defaultIPv6 != nil {
				answers = append(answers, makeAAAARR(domain, s.defaultIPv6, s.defaultTTL))
			}
			if s.cfg.DefaultTXT != "" {
				answers = append(answers, makeTXTRR(domain, s.cfg.DefaultTXT, s.defaultTTL))
			}
		}
	}

	return answers, RCodeNoError
}

func (s *DNSServer) resolveA(domain string, rec parsedDNSRecord, matched bool, depth int) []dnsRR {
	if depth >= dnsMaxCNAMEHops {
		return nil
	}
	if matched {
		if len(rec.a) > 0 {
			out := make([]dnsRR, 0, len(rec.a))
			for _, ip := range rec.a {
				out = append(out, makeARR(domain, ip, rec.ttl))
			}
			return out
		}
		if rec.cname != "" {
			out := []dnsRR{makeCNAMERR(domain, rec.cname, rec.ttl)}
			nextRec, nextMatched := s.lookupRecord(rec.cname)
			out = append(out, s.resolveA(rec.cname, nextRec, nextMatched, depth+1)...)
			return out
		}
	}
	if s.defaultIPv4 != nil {
		return []dnsRR{makeARR(domain, s.defaultIPv4, s.defaultTTL)}
	}
	return nil
}

func (s *DNSServer) resolveAAAA(domain string, rec parsedDNSRecord, matched bool, depth int) []dnsRR {
	if depth >= dnsMaxCNAMEHops {
		return nil
	}
	if matched {
		if len(rec.aaaa) > 0 {
			out := make([]dnsRR, 0, len(rec.aaaa))
			for _, ip := range rec.aaaa {
				out = append(out, makeAAAARR(domain, ip, rec.ttl))
			}
			return out
		}
		if rec.cname != "" {
			out := []dnsRR{makeCNAMERR(domain, rec.cname, rec.ttl)}
			nextRec, nextMatched := s.lookupRecord(rec.cname)
			out = append(out, s.resolveAAAA(rec.cname, nextRec, nextMatched, depth+1)...)
			return out
		}
	}
	if s.defaultIPv6 != nil {
		return []dnsRR{makeAAAARR(domain, s.defaultIPv6, s.defaultTTL)}
	}
	return nil
}

func (s *DNSServer) lookupRecord(domain string) (parsedDNSRecord, bool) {
	if rec, ok := s.records[domain]; ok {
		return rec, true
	}

	// Walk labels from most-specific wildcard to least-specific (e.g. *.sub.evil.example -> *.evil.example -> *).
	labels := strings.Split(domain, ".")
	for i := 1; i < len(labels); i++ {
		wildcard := "*." + strings.Join(labels[i:], ".")
		if rec, ok := s.records[wildcard]; ok {
			return rec, true
		}
	}
	if rec, ok := s.records["*"]; ok {
		return rec, true
	}
	return parsedDNSRecord{}, false
}

func makeARR(name string, ip net.IP, ttl uint32) dnsRR {
	v4 := ip.To4()
	rdata := make([]byte, 4)
	copy(rdata, v4)
	return dnsRR{
		Name:  name,
		Type:  TypeA,
		Class: ClassIN,
		TTL:   ttl,
		RData: rdata,
		Text:  v4.String(),
	}
}

func makeAAAARR(name string, ip net.IP, ttl uint32) dnsRR {
	v6 := ip.To16()
	rdata := make([]byte, 16)
	copy(rdata, v6)
	return dnsRR{
		Name:  name,
		Type:  TypeAAAA,
		Class: ClassIN,
		TTL:   ttl,
		RData: rdata,
		Text:  v6.String(),
	}
}

func makeCNAMERR(name, target string, ttl uint32) dnsRR {
	rdata := encodeDNSName(target)
	return dnsRR{
		Name:  name,
		Type:  TypeCNAME,
		Class: ClassIN,
		TTL:   ttl,
		RData: rdata,
		Text:  target,
	}
}

func encodeTXTRData(value string) ([]byte, error) {
	raw := []byte(value)
	var rdata []byte
	if len(raw) == 0 {
		rdata = []byte{0}
	} else {
		for len(raw) > 0 {
			chunkLen := len(raw)
			if chunkLen > 255 {
				chunkLen = 255
			}
			rdata = append(rdata, byte(chunkLen))
			rdata = append(rdata, raw[:chunkLen]...)
			raw = raw[chunkLen:]
		}
	}
	if len(rdata) > 65535 {
		return nil, fmt.Errorf("TXT RDATA length %d exceeds 65535-byte RFC 1035 limit", len(rdata))
	}
	return rdata, nil
}

func makeTXTRR(name, value string, ttl uint32) dnsRR {
	rdata, err := encodeTXTRData(value)
	if err != nil {
		// Defensive fallback if an unvalidated value somehow reached runtime.
		rdata = rdata[:0]
	}
	return dnsRR{
		Name:  name,
		Type:  TypeTXT,
		Class: ClassIN,
		TTL:   ttl,
		RData: rdata,
		Text:  value,
	}
}

func makeMXRR(name string, mx MXRecord, ttl uint32) dnsRR {
	encoded := encodeDNSName(mx.Exchange)
	rdata := make([]byte, 2+len(encoded))
	binary.BigEndian.PutUint16(rdata[0:2], mx.Preference)
	copy(rdata[2:], encoded)
	return dnsRR{
		Name:  name,
		Type:  TypeMX,
		Class: ClassIN,
		TTL:   ttl,
		RData: rdata,
		Text:  fmt.Sprintf("%d %s", mx.Preference, mx.Exchange),
	}
}

func parseDNSQuestion(packet []byte, offset int) (dnsQuestion, int, error) {
	name, nextOffset, err := decodeDNSName(packet, offset)
	if err != nil {
		return dnsQuestion{}, 0, err
	}
	if nextOffset+4 > len(packet) {
		return dnsQuestion{}, 0, errDNSFormErr
	}
	qtype := binary.BigEndian.Uint16(packet[nextOffset : nextOffset+2])
	qclass := binary.BigEndian.Uint16(packet[nextOffset+2 : nextOffset+4])
	return dnsQuestion{
		RawName: strings.TrimSuffix(name, "."),
		Name:    normalizeDomain(name),
		QType:   qtype,
		QClass:  qclass,
	}, nextOffset + 4, nil
}

func decodeDNSName(packet []byte, start int) (string, int, error) {
	if start < 0 || start >= len(packet) {
		return "", 0, errDNSFormErr
	}

	var labels []string
	offset := start
	endOffset := 0
	jumped := false
	jumps := 0
	// RFC 1035 section 2.3.4 limits wire domain names to 255 octets including the terminating root 0x00.
	totalLen := 1

	for {
		if offset >= len(packet) {
			return "", 0, errDNSFormErr
		}
		length := int(packet[offset])
		if length == 0 {
			if !jumped {
				endOffset = offset + 1
			}
			break
		}

		// Pointer compression (top two bits set: 11xxxxxx).
		if (length & 0xC0) == 0xC0 {
			if offset+1 >= len(packet) {
				return "", 0, errDNSFormErr
			}
			ptr := ((length & 0x3F) << 8) | int(packet[offset+1])
			if ptr < dnsHeaderSize || ptr >= len(packet) {
				return "", 0, errDNSFormErr
			}
			if !jumped {
				endOffset = offset + 2
				jumped = true
			}
			jumps++
			if jumps > dnsMaxJumps {
				return "", 0, errDNSFormErr
			}
			offset = ptr
			continue
		}

		// Reject reserved label types (01xxxxxx or 10xxxxxx).
		if (length & 0xC0) != 0 {
			return "", 0, errDNSFormErr
		}
		if length > dnsMaxLabelLen {
			return "", 0, errDNSFormErr
		}
		offset++
		if offset+length > len(packet) {
			return "", 0, errDNSFormErr
		}
		totalLen += length + 1
		if totalLen > dnsMaxNameLen {
			return "", 0, errDNSFormErr
		}
		labels = append(labels, string(packet[offset:offset+length]))
		offset += length
	}

	return strings.Join(labels, "."), endOffset, nil
}

func encodeDNSName(name string) []byte {
	return encodeDNSNameRaw(normalizeDomain(name))
}

func encodeDNSNameRaw(name string) []byte {
	clean := strings.TrimSuffix(strings.TrimSpace(name), ".")
	if clean == "" {
		return []byte{0}
	}
	parts := strings.Split(clean, ".")
	out := make([]byte, 0, len(clean)+2)
	for _, label := range parts {
		if label == "" {
			continue
		}
		if len(label) > dnsMaxLabelLen {
			label = label[:dnsMaxLabelLen]
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	return out
}

func buildDNSErrorResponse(id, rdFlag, rcode uint16) []byte {
	out := make([]byte, dnsHeaderSize)
	// QR=1 (0x8000), AA=1 (0x0400), RA=1 (0x0080), plus RD and RCODE.
	flags := uint16(0x8480) | rdFlag | (rcode & 0x000F)
	binary.BigEndian.PutUint16(out[0:2], id)
	binary.BigEndian.PutUint16(out[2:4], flags)
	return out
}

func buildDNSResponse(id, rdFlag, rcode uint16, q dnsQuestion, answers []dnsRR, isUDP bool) []byte {
	qNameForWire := q.RawName
	if qNameForWire == "" {
		qNameForWire = q.Name
	}
	qNameEncoded := encodeDNSNameRaw(qNameForWire)

	// Start with header + question.
	out := make([]byte, dnsHeaderSize, dnsHeaderSize+len(qNameEncoded)+4+len(answers)*32)
	out = append(out, qNameEncoded...)
	var qTail [4]byte
	binary.BigEndian.PutUint16(qTail[0:2], q.QType)
	binary.BigEndian.PutUint16(qTail[2:4], q.QClass)
	out = append(out, qTail[:]...)

	maxSize := dnsMaxTCPMsgSize
	if isUDP {
		maxSize = dnsMaxUDPSize
	}

	included := 0
	truncated := false
	for _, rr := range answers {
		if len(rr.RData) > 65535 {
			truncated = true
			break
		}
		var rrBuf []byte
		if normalizeDomain(rr.Name) == normalizeDomain(q.Name) {
			// Compression pointer to QNAME at byte offset 12 (0xC00C).
			rrBuf = append(rrBuf, 0xC0, 0x0C)
		} else {
			rrBuf = append(rrBuf, encodeDNSName(rr.Name)...)
		}
		var meta [10]byte
		binary.BigEndian.PutUint16(meta[0:2], rr.Type)
		binary.BigEndian.PutUint16(meta[2:4], rr.Class)
		binary.BigEndian.PutUint32(meta[4:8], rr.TTL)
		binary.BigEndian.PutUint16(meta[8:10], uint16(len(rr.RData)))
		rrBuf = append(rrBuf, meta[:]...)
		rrBuf = append(rrBuf, rr.RData...)

		if len(out)+len(rrBuf) > maxSize {
			truncated = true
			break
		}
		out = append(out, rrBuf...)
		included++
	}

	// QR=1 (0x8000), AA=1 (0x0400), RA=1 (0x0080)
	flags := uint16(0x8480) | rdFlag | (rcode & 0x000F)
	if truncated {
		flags |= 0x0200 // TC bit
	}

	binary.BigEndian.PutUint16(out[0:2], id)
	binary.BigEndian.PutUint16(out[2:4], flags)
	binary.BigEndian.PutUint16(out[4:6], 1)                // QDCOUNT
	binary.BigEndian.PutUint16(out[6:8], uint16(included)) // ANCOUNT
	binary.BigEndian.PutUint16(out[8:10], 0)               // NSCOUNT
	binary.BigEndian.PutUint16(out[10:12], 0)              // ARCOUNT
	return out
}

func normalizeDomain(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

func normalizeDomainPattern(pattern string) string {
	clean := normalizeDomain(pattern)
	if clean == "*" {
		return "*"
	}
	return clean
}

func qTypeName(qtype uint16) string {
	switch qtype {
	case TypeA:
		return "A"
	case TypeCNAME:
		return "CNAME"
	case TypeMX:
		return "MX"
	case TypeTXT:
		return "TXT"
	case TypeAAAA:
		return "AAAA"
	case TypeANY:
		return "ANY"
	default:
		return fmt.Sprintf("TYPE%d", qtype)
	}
}

func extractIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}
