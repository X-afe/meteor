// SPDX-License-Identifier: MPL-2.0

package telemetry

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/pki"
)

func TestELKNormalizerKibanaDetectionEngineAndECS(t *testing.T) {
	norm := ELKNormalizer{}

	// Real Kibana Detection Engine / Elastic Security webhook shape with context.alerts[],
	// kibana.alert.rule.threat, rule.threat, subtechnique, host.ip array with loopback, and process.args fallback.
	kibanaPayload := []byte(`{
		"date": "2026-12-20T10:00:05Z",
		"rule": {
			"id": "elastic-rule-parent",
			"name": "Elastic Account Discovery",
			"threat": [
				{
					"framework": "MITRE ATT&CK",
					"technique": [
						{
							"id": "T1087",
							"subtechnique": [{"id": "t1087.001"}]
						}
					]
				}
			]
		},
		"context": {
			"alerts": [
				{
					"kibana": {
						"alert": {
							"uuid": "kib-alert-001",
							"rule": {
								"rule_id": "elastic-rule-001",
								"name": "Local Account Discovery via Command Line",
								"threat": [
									{
										"framework": "MITRE ATT&CK",
										"technique": [
											{"id": "T1087", "subtechnique": [{"id": "T1087.001"}]}
										]
									}
								]
							}
						}
					},
					"event": {"ingested": "2026-12-20T10:00:04.500Z"},
					"host": {
						"hostname": "target-lin01",
						"ip": ["127.0.0.1", "10.250.0.21"]
					},
					"process": {
						"command_line": "cut -d: -f1 /etc/passwd"
					}
				},
				{
					"_id": "kib-alert-002",
					"@timestamp": "2026-12-20T10:00:06Z",
					"host": {
						"hostname": "target-win01",
						"ip": "10.250.0.10"
					},
					"process": {
						"args": ["whoami", "/all"]
					}
				}
			]
		}
	}`)

	events, err := norm.Normalize(kibanaPayload)
	if err != nil {
		t.Fatalf("Normalize(kibana): %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("expected 2 kibana alerts, got %d", len(events))
	}

	e0 := events[0]
	if e0.AlertID != "kib-alert-001" {
		t.Fatalf("alert[0] AlertID = %q, want kib-alert-001", e0.AlertID)
	}
	if e0.Provider != "elk" {
		t.Fatalf("alert[0] Provider = %q, want elk", e0.Provider)
	}
	if e0.SourceIP != "10.250.0.21" || e0.AgentName != "target-lin01" {
		t.Fatalf("alert[0] host mismatch: ip=%q name=%q", e0.SourceIP, e0.AgentName)
	}
	if e0.RuleID != "elastic-rule-001" {
		t.Fatalf("alert[0] RuleID = %q, want elastic-rule-001", e0.RuleID)
	}
	if e0.CommandHash != sha256Hex("cut -d: -f1 /etc/passwd") {
		t.Fatalf("alert[0] CommandHash = %q, want %q", e0.CommandHash, sha256Hex("cut -d: -f1 /etc/passwd"))
	}
	if !containsString(e0.MitreIDs, "T1087.001") || !containsString(e0.MitreIDs, "T1087") {
		t.Fatalf("alert[0] MitreIDs missing T1087.001/T1087: %v", e0.MitreIDs)
	}

	e1 := events[1]
	if e1.AlertID != "kib-alert-002" {
		t.Fatalf("alert[1] AlertID = %q, want kib-alert-002", e1.AlertID)
	}
	if e1.SourceIP != "10.250.0.10" || e1.AgentName != "target-win01" {
		t.Fatalf("alert[1] host mismatch: ip=%q name=%q", e1.SourceIP, e1.AgentName)
	}
	if e1.RuleID != "elastic-rule-parent" {
		t.Fatalf("alert[1] expected inherited envelope rule_id, got %q", e1.RuleID)
	}
	if e1.CommandLine != "whoami /all" || e1.CommandHash != sha256Hex("whoami /all") {
		t.Fatalf("alert[1] process.args hash mismatch: cmd=%q hash=%q", e1.CommandLine, e1.CommandHash)
	}
	if !containsString(e1.MitreIDs, "T1087.001") {
		t.Fatalf("alert[1] expected inherited envelope MitreID T1087.001, got %v", e1.MitreIDs)
	}
}

func TestELKNormalizerWatcherHitsAndNDJSON(t *testing.T) {
	norm := ELKNormalizer{}

	watcherPayload := []byte(`{
		"payload": {
			"hits": {
				"hits": [
					{
						"_id": "es-hit-1",
						"_source": {
							"@timestamp": "2026-12-20T11:00:00Z",
							"host": {"name": "dc01", "ip": ["10.250.0.15"]},
							"rule": {
								"id": "watch-kerb-01",
								"name": "Kerberoasting Detection",
								"threat": [{"technique": [{"id": "T1558.003"}]}]
							},
							"process": {"command_line": "Rubeus.exe kerberoast"}
						}
					},
					{
						"_id": "es-hit-2",
						"_source": {
							"@timestamp": "2026-12-20T11:00:05Z",
							"host": {"hostname": "win10-01", "ip": "10.250.0.16"},
							"rule": {"id": "watch-ps-02", "description": "Encoded PowerShell"},
							"threat": {"technique": [{"id": "t1059.001"}]},
							"process": {"command_line": "powershell -enc SQBFAFgA"}
						}
					}
				]
			}
		}
	}`)

	events, err := norm.Normalize(watcherPayload)
	if err != nil {
		t.Fatalf("Normalize(watcher): %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("expected 2 watcher alerts, got %d", len(events))
	}
	if events[0].AlertID != "es-hit-1" || events[0].SourceIP != "10.250.0.15" || events[0].CommandHash != sha256Hex("Rubeus.exe kerberoast") {
		t.Fatalf("unexpected watcher event[0]: %+v", events[0])
	}
	if events[1].AlertID != "es-hit-2" || events[1].MitreIDs[0] != "T1059.001" {
		t.Fatalf("unexpected watcher event[1]: %+v", events[1])
	}

	// NDJSON batch (Logstash / Elastic export)
	ndjson := []byte(
		`{"_id":"nd-1","@timestamp":"2026-12-20T12:00:00Z","host":{"name":"web-01","ip":"10.250.0.40"},"rule":{"id":"ls-1","name":"Shadow Read"},"threat":{"technique":[{"id":"T1003.008"}]},"process":{"command_line":"cat /etc/shadow"}}` + "\n" +
			`{"_id":"nd-2","_source":{"@timestamp":"2026-12-20T12:00:01Z","host":{"name":"web-02","ip":["10.250.0.41"]},"rule":{"id":"ls-2","name":"Whoami"},"threat":{"technique":[{"id":"T1033"}]},"process":{"args":["whoami"]}}}` + "\n",
	)
	ndEvents, err := norm.Normalize(ndjson)
	if err != nil {
		t.Fatalf("Normalize(ndjson): %v", err)
	}
	if len(ndEvents) != 2 {
		t.Fatalf("expected 2 NDJSON alerts, got %d", len(ndEvents))
	}
	if ndEvents[0].CommandHash != sha256Hex("cat /etc/shadow") || ndEvents[1].CommandHash != sha256Hex("whoami") {
		t.Fatalf("unexpected NDJSON hashes: %+v %+v", ndEvents[0], ndEvents[1])
	}
}

func TestCustomMappingNormalizerSplunkSentinelAndChronicle(t *testing.T) {
	// Empty mapping must fail validation.
	if _, err := NewCustomMappingNormalizer("bad", FieldMapping{}); err == nil {
		t.Fatalf("expected validation error for empty FieldMapping")
	}

	// 1. Splunk webhook alert payload (with Unix epoch timestamp + comma-separated MITRE IDs)
	splunkNorm, err := NewCustomMappingNormalizer("splunk", SplunkFieldMapping())
	if err != nil {
		t.Fatalf("NewCustomMappingNormalizer(splunk): %v", err)
	}
	splunkPayload := []byte(`{
		"sid": "scheduler__admin__search__1766224800",
		"search_name": "SPL-1001-Credential-Dump",
		"result": {
			"_time": "1766224800.5",
			"dest_ip": "10.250.0.10",
			"host": "target-win01",
			"signature": "LSASS memory dump detected",
			"mitre_technique_id": "t1003.001, T1003",
			"process": "procdump.exe -ma lsass.exe",
			"severity": "critical",
			"event_kind": "alert"
		}
	}`)
	splunkEvents, err := splunkNorm.Normalize(splunkPayload)
	if err != nil {
		t.Fatalf("Normalize(splunk): %v", err)
	}
	if len(splunkEvents) != 1 {
		t.Fatalf("expected 1 splunk event, got %d", len(splunkEvents))
	}
	se := splunkEvents[0]
	if se.Provider != "splunk" || se.AlertID != "scheduler__admin__search__1766224800" || se.RuleID != "SPL-1001-Credential-Dump" {
		t.Fatalf("unexpected splunk metadata: %+v", se)
	}
	if se.SourceIP != "10.250.0.10" || se.AgentName != "target-win01" {
		t.Fatalf("unexpected splunk target: %+v", se)
	}
	if se.CommandHash != sha256Hex("procdump.exe -ma lsass.exe") {
		t.Fatalf("splunk CommandHash mismatch: got %q", se.CommandHash)
	}
	if len(se.MitreIDs) != 2 || se.MitreIDs[0] != "T1003.001" || se.MitreIDs[1] != "T1003" {
		t.Fatalf("unexpected splunk MitreIDs: %v", se.MitreIDs)
	}
	if se.Timestamp.Unix() != 1766224800 {
		t.Fatalf("unexpected splunk epoch timestamp: %s", se.Timestamp)
	}
	sev, kind := splunkNorm.ExtractMetadata(se.RawPayloadJSON)
	if sev != "critical" || kind != "alert" {
		t.Fatalf("ExtractMetadata = (%q, %q), want (critical, alert)", sev, kind)
	}

	// 2. Microsoft Sentinel Logic App webhook with AlertArrayPath + entities[] fan-out
	sentinelNorm, err := NewCustomMappingNormalizer("sentinel", SentinelFieldMapping())
	if err != nil {
		t.Fatalf("NewCustomMappingNormalizer(sentinel): %v", err)
	}
	sentinelPayload := []byte(`{
		"alerts": [
			{
				"object": {
					"name": "sentinel-inc-42",
					"properties": {
						"timeGeneratedUtc": "2026-12-20T13:15:00Z",
						"alertRuleId": "SENT-RULE-77",
						"title": "Suspicious Domain Enumeration",
						"severity": "High",
						"status": "New",
						"techniques": ["T1087.002"],
						"entities": [
							{"kind": "Host", "properties": {"hostName": "dc01.corp.local"}},
							{"kind": "IP", "properties": {"address": "10.250.0.12"}},
							{"kind": "Process", "properties": {"commandLine": "net user /domain"}}
						]
					}
				}
			}
		]
	}`)
	sentEvents, err := sentinelNorm.Normalize(sentinelPayload)
	if err != nil {
		t.Fatalf("Normalize(sentinel): %v", err)
	}
	if len(sentEvents) != 1 {
		t.Fatalf("expected 1 sentinel event, got %d", len(sentEvents))
	}
	me := sentEvents[0]
	if me.Provider != "sentinel" || me.RuleID != "SENT-RULE-77" || me.SourceIP != "10.250.0.12" || me.AgentName != "dc01.corp.local" {
		t.Fatalf("unexpected sentinel event: %+v", me)
	}
	if me.CommandHash != sha256Hex("net user /domain") {
		t.Fatalf("sentinel CommandHash mismatch: got %q", me.CommandHash)
	}

	// 3. Google SecOps / Chronicle UDM custom mapping (nested array + index + metadata fallback description)
	chronicleNorm, err := NewCustomMappingNormalizer("chronicle", FieldMapping{
		AlertIDPath:     "detection.id",
		TimestampPath:   "detection.createdTime",
		TargetIPPath:    "udm.target.ip.0",
		TargetHostPath:  "udm.target.hostname",
		RuleIDPath:      "detection.ruleId",
		MitreIDPath:     "detection.mitre[].techniqueId",
		CommandLinePath: "udm.target.process.commandLine",
		SeverityPath:    "detection.severity",
		EventKindPath:   "detection.eventKind",
		AlertArrayPath:  "detections",
	})
	if err != nil {
		t.Fatalf("NewCustomMappingNormalizer(chronicle): %v", err)
	}
	chroniclePayload := []byte(`{
		"detections": [
			{
				"detection": {
					"id": "chr-det-9",
					"createdTime": "2026-12-20T14:00:00Z",
					"ruleId": "yara_l_sysinfo",
					"severity": "HIGH",
					"eventKind": "PROCESS_LAUNCH",
					"mitre": [{"techniqueId": "T1082"}]
				},
				"udm": {
					"target": {
						"hostname": "linux-app01",
						"ip": ["10.250.0.55"],
						"process": {"commandLine": "uname -a"}
					}
				}
			}
		]
	}`)
	chrEvents, err := chronicleNorm.Normalize(chroniclePayload)
	if err != nil {
		t.Fatalf("Normalize(chronicle): %v", err)
	}
	if len(chrEvents) != 1 || chrEvents[0].SourceIP != "10.250.0.55" || chrEvents[0].MitreIDs[0] != "T1082" {
		t.Fatalf("unexpected chronicle event: %+v", chrEvents)
	}
	if !strings.Contains(chrEvents[0].Description, "PROCESS_LAUNCH") || !strings.Contains(chrEvents[0].Description, "HIGH") {
		t.Fatalf("expected synthesized description from eventKind+severity, got %q", chrEvents[0].Description)
	}
}

func TestWebhookListenerDefaultsCustomMappingAndPurpleEndpointsTLS13(t *testing.T) {
	rangePKI, err := pki.NewRangePKI("purple-wh", time.Hour)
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
	if err := listener.SetTLSConfig(whTLS); err != nil {
		t.Fatalf("SetTLSConfig: %v", err)
	}
	listener.SetRequireAuth(true)
	listener.SetBearerToken("purple-webhook-secret")
	if err := listener.RegisterCustomMapping("splunk", SplunkFieldMapping()); err != nil {
		t.Fatalf("RegisterCustomMapping(splunk): %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	alertSub, unsubAlerts := listener.SubscribeAlerts(ctx)
	defer unsubAlerts()
	purpleSub1, unsubPurple1 := listener.SubscribePurpleEvents(ctx)
	defer unsubPurple1()
	purpleSub2, unsubPurple2 := listener.SubscribePurpleEvents(ctx)
	defer unsubPurple2()

	go func() {
		_ = listener.StartListener(ctx, "127.0.0.1:0")
	}()
	addr, err := listener.Addr(ctx)
	if err != nil {
		t.Fatalf("Addr: %v", err)
	}
	baseURL := "https://" + addr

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

	// Default "elastic" provider works without manual RegisterAdapter.
	elasticBody := []byte(`{"_id":"el-default","@timestamp":"2026-12-20T15:00:00Z","host":{"hostname":"win01","ip":["10.250.0.10"]},"rule":{"id":"el-r1","name":"Whoami"},"threat":{"technique":[{"id":"T1033"}]},"process":{"command_line":"whoami /all"}}`)
	reqEl, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/webhooks/elastic", bytes.NewReader(elasticBody))
	reqEl.Header.Set("Authorization", "Bearer purple-webhook-secret")
	respEl, err := cli.Do(reqEl)
	if err != nil {
		t.Fatalf("POST elastic: %v", err)
	}
	_ = respEl.Body.Close()
	if respEl.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for default elastic adapter, got %d", respEl.StatusCode)
	}

	// Registered custom mapping provider "splunk" works on /api/v1/webhooks/splunk.
	splunkBody := []byte(`{"sid":"sp-1","search_name":"sp-rule","result":{"_time":"2026-12-20T15:00:01Z","dest_ip":"10.250.0.10","host":"win01","mitre_technique_id":"T1087.002","process":"net user /domain"}}`)
	reqSp, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/webhooks/splunk", bytes.NewReader(splunkBody))
	reqSp.Header.Set("Authorization", "Bearer purple-webhook-secret")
	respSp, err := cli.Do(reqSp)
	if err != nil {
		t.Fatalf("POST splunk: %v", err)
	}
	_ = respSp.Body.Close()
	if respSp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for splunk custom mapping, got %d", respSp.StatusCode)
	}

	// Verify both alerts arrived.
	for i, wantProv := range []string{"elastic", "splunk"} {
		select {
		case evt := <-alertSub:
			if evt.Provider != wantProv {
				t.Fatalf("alert[%d] provider = %q, want %q", i, evt.Provider, wantProv)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for alert[%d]", i)
		}
	}

	// Purple triage endpoint: 401 when missing/invalid bearer token.
	triageBody := []byte(`{"range_id":"range-1","task_id":"task-1","analyst":"alice","notes":"Verified malicious whoami","timestamp":"2026-12-20T15:00:15Z"}`)
	respUnauth, err := cli.Post(baseURL+"/api/v1/webhooks/elk/triage", "application/json", bytes.NewReader(triageBody))
	if err != nil {
		t.Fatalf("POST unauth triage: %v", err)
	}
	_ = respUnauth.Body.Close()
	if respUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated triage webhook, got %d", respUnauth.StatusCode)
	}

	// Purple triage endpoint: 400 when missing both task_id and (target_ip + mitre_id).
	badPurpleBody := []byte(`{"range_id":"range-1","analyst":"alice"}`)
	reqBad, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/webhooks/elk/triage", bytes.NewReader(badPurpleBody))
	reqBad.Header.Set("Authorization", "Bearer purple-webhook-secret")
	respBad, err := cli.Do(reqBad)
	if err != nil {
		t.Fatalf("POST invalid triage: %v", err)
	}
	_ = respBad.Body.Close()
	if respBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for incomplete purple payload, got %d", respBad.StatusCode)
	}

	// Purple triage endpoint: 413 when exceeding 1 MiB cap.
	oversized := bytes.Repeat([]byte("a"), maxWebhookBodyBytes+64)
	reqBig, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/webhooks/elk/triage", bytes.NewReader(oversized))
	reqBig.Header.Set("Authorization", "Bearer purple-webhook-secret")
	respBig, err := cli.Do(reqBig)
	if err != nil {
		t.Fatalf("POST oversized triage: %v", err)
	}
	_ = respBig.Body.Close()
	if respBig.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >1 MiB purple webhook, got %d", respBig.StatusCode)
	}

	// Valid triage webhook over TLS 1.3 -> 202.
	reqTriage, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/webhooks/elk/triage", bytes.NewReader(triageBody))
	reqTriage.Header.Set("Authorization", "Bearer purple-webhook-secret")
	respTriage, err := cli.Do(reqTriage)
	if err != nil {
		t.Fatalf("POST valid triage: %v", err)
	}
	_ = respTriage.Body.Close()
	if respTriage.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for valid triage webhook, got %d", respTriage.StatusCode)
	}

	// Valid containment webhook using (target_ip + mitre_id) without task_id -> 202.
	containBody := []byte(`{"range_id":"range-1","target_ip":"10.250.0.10","mitre_id":"t1033","analyst":"bob","action":"host-isolated","timestamp":"2026-12-20T15:01:00Z"}`)
	reqContain, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/webhooks/soar/contain", bytes.NewReader(containBody))
	reqContain.Header.Set("Authorization", "Bearer purple-webhook-secret")
	respContain, err := cli.Do(reqContain)
	if err != nil {
		t.Fatalf("POST valid contain: %v", err)
	}
	_ = respContain.Body.Close()
	if respContain.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for valid contain webhook, got %d", respContain.StatusCode)
	}

	// Both purple subscribers must receive both triage and containment events.
	for name, ch := range map[string]<-chan PurpleWebhookEvent{"sub1": purpleSub1, "sub2": purpleSub2} {
		var got []PurpleWebhookEvent
		for i := 0; i < 2; i++ {
			select {
			case evt := <-ch:
				got = append(got, evt)
			case <-time.After(2 * time.Second):
				t.Fatalf("%s timed out waiting for purple event %d", name, i+1)
			}
		}
		if got[0].Kind != "triage" || got[0].TaskID != "task-1" || got[0].Analyst != "alice" || got[0].Notes != "Verified malicious whoami" || got[0].Provider != "elk" {
			t.Fatalf("%s unexpected triage event: %+v", name, got[0])
		}
		if got[1].Kind != "containment" || got[1].TargetIP != "10.250.0.10" || got[1].MitreID != "T1033" || got[1].Action != "host-isolated" || got[1].Provider != "soar" {
			t.Fatalf("%s unexpected containment event: %+v", name, got[1])
		}
	}
}

func TestELKNormalizerEmptyEnvelopesAndElasticProviderAndTimestampGuards(t *testing.T) {
	// Empty ELK/Kibana/Watcher envelopes with top-level rule metadata must NOT emit phantom alerts.
	norm := ELKNormalizer{}
	emptyPayloads := []string{
		`{"rule":{"id":"r1","name":"Kibana Rule"},"context":{"alerts":[]}}`,
		`{"rule":{"id":"r1"},"context":{"hits":[]}}`,
		`{"rule":{"id":"r1"},"hits":{"hits":[]}}`,
		`{"rule":{"id":"r1"},"payload":{"hits":{"hits":[]}}}`,
		`{"rule":{"id":"r1"},"alerts":[]}`,
	}
	for i, raw := range emptyPayloads {
		events, err := norm.Normalize([]byte(raw))
		if err == nil || len(events) != 0 {
			t.Fatalf("empty envelope[%d] expected zero-alert error, got events=%d err=%v", i, len(events), err)
		}
	}

	// NewNormalizer("elastic") must emit Provider: "elastic", consistent with WebhookListener defaults.
	elNorm, err := NewNormalizer("elastic")
	if err != nil {
		t.Fatalf("NewNormalizer(elastic): %v", err)
	}
	elEvents, err := elNorm.Normalize([]byte(`{"_id":"el-1","@timestamp":"2026-12-20T10:00:00Z","host":{"name":"h1"},"rule":{"id":"r1"}}`))
	if err != nil || len(elEvents) != 1 || elEvents[0].Provider != "elastic" {
		t.Fatalf("NewNormalizer(elastic) mismatch: events=%+v err=%v", elEvents, err)
	}

	// parseFlexibleTimestamp must reject +Inf, -Inf, NaN, and overflowing numeric strings.
	for _, badTS := range []string{"+Inf", "-Inf", "Inf", "NaN", "1e30", "1e16", "-5"} {
		if ts, err := parseFlexibleTimestamp(badTS); err == nil {
			t.Fatalf("parseFlexibleTimestamp(%q) unexpectedly succeeded with %s", badTS, ts)
		}
	}
}

func TestCustomMappingJSONPathBracketAndNestedArrayEdgeCases(t *testing.T) {
	norm, err := NewCustomMappingNormalizer("qradar", FieldMapping{
		AlertIDPath:     "event.id",
		TimestampPath:   "event.ts",
		TargetIPPath:    "udm.target.ip[0]",
		TargetHostPath:  "entities[*].properties.hostName",
		RuleIDPath:      "event.ruleId",
		MitreIDPath:     "matrix[][]",
		CommandLinePath: "cmds.0[]",
		SeverityPath:    "missing.path[0]",
	})
	if err != nil {
		t.Fatalf("NewCustomMappingNormalizer(qradar): %v", err)
	}

	payload := []byte(`{
		"event": {"id": "qr-1", "ts": "2026-12-20T16:00:00Z", "ruleId": "QR-900"},
		"udm": {"target": {"ip": ["10.250.0.77", "10.250.0.78"]}},
		"entities": [
			{"properties": {"kind": "IP"}},
			{"properties": {"hostName": "app-prod-01"}}
		],
		"matrix": [["T1033", "t1082"], ["T1087.001"]],
		"cmds": [["bash", "-c", "id"], ["ignored"]]
	}`)

	events, err := norm.Normalize(payload)
	if err != nil {
		t.Fatalf("Normalize(qradar): %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	evt := events[0]
	if evt.SourceIP != "10.250.0.77" {
		t.Fatalf("ip[0] = %q, want 10.250.0.77", evt.SourceIP)
	}
	if evt.AgentName != "app-prod-01" {
		t.Fatalf("entities[*].properties.hostName = %q, want app-prod-01", evt.AgentName)
	}
	if len(evt.MitreIDs) != 3 || !containsString(evt.MitreIDs, "T1033") || !containsString(evt.MitreIDs, "T1082") || !containsString(evt.MitreIDs, "T1087.001") {
		t.Fatalf("matrix[][] MitreIDs = %v, want [T1033 T1082 T1087.001]", evt.MitreIDs)
	}
	if evt.CommandLine != "bash -c id" || evt.CommandHash != sha256Hex("bash -c id") {
		t.Fatalf("cmds.0[] command = %q hash = %q", evt.CommandLine, evt.CommandHash)
	}
	if sev, _ := norm.ExtractMetadata(evt.RawPayloadJSON); sev != "" {
		t.Fatalf("missing.path[0] should resolve empty, got %q", sev)
	}
	if got := resolveJSONPath(map[string]any{"a": []any{"x"}}, "a[5]"); len(got) != 0 {
		t.Fatalf("out-of-bounds bracket index expected nil, got %v", got)
	}
	if got := resolveJSONPath(map[string]any{"a": []any{"x"}}, "a[unclosed"); len(got) != 0 {
		t.Fatalf("malformed bracket path expected nil, got %v", got)
	}
}

func TestWebhookListenerAuthBeforeProviderLookupAndTLSConfigClone(t *testing.T) {
	rangePKI, err := pki.NewRangePKI("wh-sec", time.Hour)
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
	listener.SetRequireAuth(true)
	listener.SetBearerToken("strict-secret")
	if err := listener.SetTLSConfig(whTLS); err != nil {
		t.Fatalf("SetTLSConfig: %v", err)
	}
	// Mutating the caller's tls.Config after SetTLSConfig must NOT downgrade the listener.
	whTLS.MinVersion = tls.VersionTLS12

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

	// TLS 1.2 client must be rejected because listener cloned TLS 1.3 config.
	tls12Cli := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				MaxVersion: tls.VersionTLS12,
				RootCAs:    pool,
			},
		},
	}
	if resp, err := tls12Cli.Get("https://" + addr + "/healthz"); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("expected TLS 1.2 handshake to fail after caller mutated MinVersion")
	}

	// Unauthenticated request to an unregistered provider must fail closed with 401 (no provider enumeration).
	tls13Cli := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13,
				RootCAs:    pool,
			},
		},
	}
	resp, err := tls13Cli.Post("https://"+addr+"/api/v1/webhooks/nonexistent-siem", "application/json", bytes.NewReader([]byte(`{}`)))
	if err != nil {
		t.Fatalf("POST unauthenticated unknown provider: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 (not 404) for unauthenticated unknown provider, got %d", resp.StatusCode)
	}
}

func containsString(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}
