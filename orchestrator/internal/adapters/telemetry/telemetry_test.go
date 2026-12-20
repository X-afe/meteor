// SPDX-License-Identifier: MPL-2.0

package telemetry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/pki"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(s)))
	return hex.EncodeToString(sum[:])
}

func TestWazuhNormalizerSysmonAndBatch(t *testing.T) {
	norm := WazuhNormalizer{}

	sysmonPayload := []byte(`{
		"id": "1733184000.1001",
		"timestamp": "2026-12-03T00:10:00.123+0000",
		"agent": {"id": "001", "name": "target-win01", "ip": "10.250.0.10"},
		"rule": {
			"id": "92052",
			"level": 10,
			"description": "Sysmon - Process Create: whoami /all",
			"mitre": {"id": ["t1033"]}
		},
		"data": {
			"win": {
				"eventdata": {
					"commandLine": "whoami /all",
					"image": "C:\\Windows\\System32\\whoami.exe"
				}
			}
		}
	}`)

	events, err := norm.Normalize(sysmonPayload)
	if err != nil {
		t.Fatalf("Normalize(sysmon): %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}

	evt := events[0]
	if evt.Provider != "wazuh" || evt.SourceIP != "10.250.0.10" || evt.AgentName != "target-win01" {
		t.Fatalf("unexpected agent/provider fields: %+v", evt)
	}
	if len(evt.MitreIDs) != 1 || evt.MitreIDs[0] != "T1033" {
		t.Fatalf("expected normalized MITRE ID T1033, got %v", evt.MitreIDs)
	}
	if evt.CommandHash != sha256Hex("whoami /all") {
		t.Fatalf("CommandHash mismatch: got %q want %q", evt.CommandHash, sha256Hex("whoami /all"))
	}

	batchPayload := []byte(`{"alerts":[
		{"id":"a1","timestamp":"2026-12-03T00:10:05Z","agent":{"name":"target-win01","ip":"10.250.0.10"},"rule":{"id":"92053","mitre":{"id":["T1087.002"]}},"data":{"command":"net user /domain"}},
		{"id":"a2","timestamp":"2026-12-03T00:10:06Z","agent":{"name":"target-win01","ip":"10.250.0.10"},"rule":{"id":"92054","mitre":{"id":["T1059.001"]}},"data":{"audit":{"execve":["powershell","-c","id"]}}}
	]}`)
	batch, err := norm.Normalize(batchPayload)
	if err != nil {
		t.Fatalf("Normalize(batch): %v", err)
	}
	if len(batch) != 2 {
		t.Fatalf("expected 2 batch events, got %d", len(batch))
	}
	if batch[1].CommandHash != sha256Hex("powershell -c id") {
		t.Fatalf("audit execve CommandHash mismatch: got %q", batch[1].CommandHash)
	}

	// full_log without structured command fields must NOT be hashed as CommandHash.
	fullLogOnly := []byte(`{"id":"a3","timestamp":"2026-12-03T00:10:07Z","full_log":"sshd: accepted publickey","agent":{"name":"attacker-bot","ip":"10.250.0.30"},"rule":{"id":"5715","mitre":{"id":["T1078"]}}}`)
	rawEvents, err := norm.Normalize(fullLogOnly)
	if err != nil {
		t.Fatalf("Normalize(fullLogOnly): %v", err)
	}
	if rawEvents[0].CommandHash != "" || rawEvents[0].CommandLine != "" {
		t.Fatalf("expected empty CommandLine/CommandHash for full_log-only alert, got %+v", rawEvents[0])
	}
}

func TestWebhookListenerIngestAuthAndErrors(t *testing.T) {
	listener := NewWebhookListener()
	listener.SetBearerToken("secret-hook-token")
	if err := listener.RegisterAdapter("wazuh", WazuhNormalizer{}); err != nil {
		t.Fatalf("RegisterAdapter: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		_ = listener.StartListener(ctx, "127.0.0.1:0")
	}()

	addr, err := listener.Addr(ctx)
	if err != nil {
		t.Fatalf("Addr: %v", err)
	}
	baseURL := "http://" + addr

	body := []byte(`{"id":"w1","timestamp":"2026-12-03T00:12:00Z","agent":{"name":"target-win01","ip":"10.250.0.10"},"rule":{"id":"92052","description":"whoami","mitre":{"id":["T1033"]}},"data":{"command":"whoami /all"}}`)

	// Missing bearer token -> 401
	resp, err := http.Post(baseURL+"/webhook/wazuh", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST unauthenticated: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}

	// Unknown provider -> 404
	req404, _ := http.NewRequest(http.MethodPost, baseURL+"/webhook/splunk", bytes.NewReader(body))
	req404.Header.Set("Authorization", "Bearer secret-hook-token")
	resp404, err := http.DefaultClient.Do(req404)
	if err != nil {
		t.Fatalf("POST unknown provider: %v", err)
	}
	_ = resp404.Body.Close()
	if resp404.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", resp404.StatusCode)
	}

	// Valid Wazuh webhook on canonical /api/v1/webhooks/wazuh route -> 202 and normalized AlertEvent
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/webhooks/wazuh", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer secret-hook-token")
	req.Header.Set("Content-Type", "application/json")
	okResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST valid webhook: %v", err)
	}
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", okResp.StatusCode)
	}

	select {
	case evt := <-listener.Alerts():
		if evt.AlertID != "w1" || evt.CommandHash != sha256Hex("whoami /all") {
			t.Fatalf("unexpected ingested AlertEvent: %+v", evt)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for normalized AlertEvent")
	}
}

func TestWebhookListenerTLSAndRequireAuth(t *testing.T) {
	rangePKI, err := pki.NewRangePKI("wh-tls", time.Hour)
	if err != nil {
		t.Fatalf("NewRangePKI: %v", err)
	}
	srvBundle, err := rangePKI.IssueServerCert("meteor-webhook", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("IssueServerCert: %v", err)
	}
	whTLS, err := rangePKI.WebhookTLSConfig(srvBundle)
	if err != nil {
		t.Fatalf("WebhookTLSConfig: %v", err)
	}

	listener := NewWebhookListener()
	if err := listener.SetTLSConfig(&tls.Config{MinVersion: tls.VersionTLS12}); err == nil {
		t.Fatalf("expected TLS 1.2 webhook config to be rejected")
	}
	if err := listener.SetTLSConfig(whTLS); err != nil {
		t.Fatalf("SetTLSConfig: %v", err)
	}
	listener.SetRequireAuth(true)
	if err := listener.RegisterAdapter("wazuh", WazuhNormalizer{}); err != nil {
		t.Fatalf("RegisterAdapter: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = listener.StartListener(ctx, "127.0.0.1:0")
	}()
	addr, err := listener.Addr(ctx)
	if err != nil {
		t.Fatalf("Addr: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(rangePKI.CAPEM())
	cli := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13,
				RootCAs:    pool,
			},
		},
	}

	body := []byte(`{"id":"w-tls","timestamp":"2026-12-03T00:12:00Z","agent":{"name":"target-win01","ip":"10.250.0.10"},"rule":{"id":"92052","description":"whoami","mitre":{"id":["T1033"]}},"data":{"command":"whoami /all"}}`)
	// Unconfigured token with SetRequireAuth(true) -> 401
	respNoTok, err := cli.Post("https://"+addr+"/api/v1/webhooks/wazuh", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("HTTPS POST without configured token failed: %v", err)
	}
	_ = respNoTok.Body.Close()
	if respNoTok.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when requireAuth=true and token empty, got %d", respNoTok.StatusCode)
	}

	listener.SetBearerToken("tls-hook-secret")
	req, _ := http.NewRequest(http.MethodPost, "https://"+addr+"/api/v1/webhooks/wazuh", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer tls-hook-secret")
	req.Header.Set("Content-Type", "application/json")
	respOK, err := cli.Do(req)
	if err != nil {
		t.Fatalf("HTTPS POST valid failed: %v", err)
	}
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 over TLS 1.3 webhook, got %d", respOK.StatusCode)
	}
}

func TestWebhookListenerBroadcastAndNormalizers(t *testing.T) {
	listener := NewWebhookListener()
	for _, provider := range []string{"wazuh", "elk", "custom"} {
		norm, err := NewNormalizer(provider)
		if err != nil {
			t.Fatalf("NewNormalizer(%q): %v", provider, err)
		}
		if err := listener.RegisterAdapter(provider, norm); err != nil {
			t.Fatalf("RegisterAdapter(%q): %v", provider, err)
		}
	}
	if _, err := NewNormalizer("unsupported"); err == nil {
		t.Fatalf("expected error for unsupported provider")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sub1, cancel1 := listener.SubscribeAlerts(ctx)
	defer cancel1()
	sub2, cancel2 := listener.SubscribeAlerts(ctx)
	defer cancel2()

	go func() {
		_ = listener.StartListener(ctx, "127.0.0.1:0")
	}()
	addr, err := listener.Addr(ctx)
	if err != nil {
		t.Fatalf("Addr: %v", err)
	}

	elkPayload := []byte(`{"_id":"e1","@timestamp":"2026-12-03T01:00:00Z","source":{"ip":"10.250.0.10"},"host":{"name":"target-win01"},"rule":{"id":"elk-1","name":"PowerShell Discovery"},"threat":{"technique":[{"id":"t1087.002"}]},"process":{"command_line":"net user /domain"}}`)
	resp, err := http.Post("http://"+addr+"/api/v1/webhooks/elk", "application/json", bytes.NewReader(elkPayload))
	if err != nil {
		t.Fatalf("POST elk: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for elk, got %d", resp.StatusCode)
	}

	customPayload := []byte(`{"alert_id":"c1","timestamp":"2026-12-03T01:00:01Z","source_ip":"10.250.0.10","agent_name":"target-win01","rule_id":"cust-1","description":"Custom alert","mitre_ids":["T1033"],"command_line":"whoami /all"}`)
	resp2, err := http.Post("http://"+addr+"/api/v1/webhooks/custom", "application/json", bytes.NewReader(customPayload))
	if err != nil {
		t.Fatalf("POST custom: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for custom, got %d", resp2.StatusCode)
	}

	// Both subscribers must receive both events (no competing consumer loss).
	for name, ch := range map[string]<-chan domain.AlertEvent{"sub1": sub1, "sub2": sub2} {
		var gotIDs []string
		for i := 0; i < 2; i++ {
			select {
			case evt := <-ch:
				gotIDs = append(gotIDs, evt.AlertID)
			case <-time.After(2 * time.Second):
				t.Fatalf("%s timed out waiting for event %d", name, i+1)
			}
		}
		if gotIDs[0] != "e1" || gotIDs[1] != "c1" {
			t.Fatalf("%s expected [e1, c1], got %v", name, gotIDs)
		}
	}
}

func TestWebhookListenerAddrReturnsBindErrorImmediately(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer func() { _ = occupied.Close() }()

	listener := NewWebhookListener()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	go func() {
		_ = listener.StartListener(ctx, occupied.Addr().String())
	}()

	start := time.Now()
	if _, err := listener.Addr(ctx); err == nil {
		t.Fatalf("expected Addr to return bind error")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("Addr waited too long on bind failure: %s", time.Since(start))
	}
}

func TestWebhookListenerPublishAlertsDoesNotHoldLockWhileBlocking(t *testing.T) {
	listener := NewWebhookListener()

	// Fill legacy w.alerts channel completely (capacity 256) with no active subscribers.
	for i := 0; i < cap(listener.alerts); i++ {
		listener.alerts <- domain.AlertEvent{AlertID: "fill"}
	}

	pubCtx, cancelPub := context.WithCancel(context.Background())
	defer cancelPub()

	pubDone := make(chan struct{})
	go func() {
		listener.publishAlerts(pubCtx, []domain.AlertEvent{{AlertID: "blocked-event"}})
		close(pubDone)
	}()

	// Give publishAlerts a moment to enter the blocking legacy send.
	time.Sleep(25 * time.Millisecond)

	// Operations requiring w.mu.Lock() must NOT block while publishAlerts is waiting on w.alerts.
	lockDone := make(chan struct{})
	go func() {
		listener.SetBearerToken("concurrent-token")
		_, unsub := listener.SubscribeAlerts(context.Background())
		unsub()
		close(lockDone)
	}()

	select {
	case <-lockDone:
	case <-time.After(1 * time.Second):
		t.Fatalf("w.mu.Lock() blocked while publishAlerts was waiting on legacy w.alerts channel")
	}

	cancelPub()
	select {
	case <-pubDone:
	case <-time.After(1 * time.Second):
		t.Fatalf("publishAlerts did not exit on context cancel")
	}
}
