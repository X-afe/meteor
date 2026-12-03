// SPDX-License-Identifier: MPL-2.0

package telemetry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"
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

	// Valid Wazuh webhook -> 202 and normalized AlertEvent on channel
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/webhook/wazuh", bytes.NewReader(body))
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
