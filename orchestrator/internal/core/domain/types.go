// SPDX-License-Identifier: MPL-2.0

package domain

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"time"
)

// Topology defines the infrastructure, network isolation, and telemetry targets for a range.
type Topology struct {
	APIVersion string        `yaml:"apiVersion" json:"apiVersion"`
	Kind       string        `yaml:"kind" json:"kind"`
	Metadata   Metadata      `yaml:"metadata" json:"metadata"`
	Networks   []Network     `yaml:"networks" json:"networks"`
	Nodes      []Node        `yaml:"nodes" json:"nodes"`
	Telemetry  TelemetrySpec `yaml:"telemetry" json:"telemetry"`
}

// Metadata holds descriptive information for a topology template.
type Metadata struct {
	Name        string `yaml:"name" json:"name"`
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
	Author      string `yaml:"author,omitempty" json:"author,omitempty"`
	License     string `yaml:"license" json:"license"`
}

// ScenarioMetadata holds descriptive information for a scenario template, including MITRE tactics.
type ScenarioMetadata struct {
	Name        string   `yaml:"name" json:"name"`
	Description string   `yaml:"description,omitempty" json:"description,omitempty"`
	Author      string   `yaml:"author,omitempty" json:"author,omitempty"`
	License     string   `yaml:"license" json:"license"`
	MitreTactic []string `yaml:"mitre_tactics,omitempty" json:"mitre_tactics,omitempty"`
}

// Network describes an isolated virtual bridge or VLAN segment.
type Network struct {
	Name       string `yaml:"name" json:"name"`
	CIDR       string `yaml:"cidr" json:"cidr"`
	VLANID     int    `yaml:"vlan_id,omitempty" json:"vlan_id,omitempty"`
	Management bool   `yaml:"management,omitempty" json:"management,omitempty"`
	Egress     string `yaml:"egress" json:"egress"`
}

// Node describes a virtual machine inside a topology.
type Node struct {
	ID         string          `yaml:"id" json:"id"`
	Image      string          `yaml:"image" json:"image"`
	VCPU       int             `yaml:"vcpu" json:"vcpu"`
	RAMMB      int             `yaml:"ram_mb" json:"ram_mb"`
	TPM        bool            `yaml:"tpm,omitempty" json:"tpm,omitempty"`
	ADDomain   string          `yaml:"ad_domain,omitempty" json:"ad_domain,omitempty"`
	Interfaces []NodeInterface `yaml:"interfaces" json:"interfaces"`
	Roles      []string        `yaml:"roles" json:"roles"`
}

// NodeInterface binds a node NIC to a named Network.
type NodeInterface struct {
	Network string `yaml:"network" json:"network"`
	IP      string `yaml:"ip" json:"ip"`
}

// TelemetrySpec configures external SIEM webhook ingestion.
type TelemetrySpec struct {
	Provider    string `yaml:"provider" json:"provider"`
	WebhookPort int    `yaml:"webhook_port" json:"webhook_port"`
	WebhookTLS  *bool  `yaml:"webhook_tls,omitempty" json:"webhook_tls,omitempty"`
}

// Scenario defines offensive actions and detection expectations decoupled from topology IPs.
type Scenario struct {
	APIVersion   string                  `yaml:"apiVersion" json:"apiVersion"`
	Kind         string                  `yaml:"kind" json:"kind"`
	Metadata     ScenarioMetadata        `yaml:"metadata" json:"metadata"`
	Selectors    map[string]NodeSelector `yaml:"selectors" json:"selectors"`
	Steps        []ScenarioStep          `yaml:"steps" json:"steps"`
	Expectations Expectations            `yaml:"expectations" json:"expectations"`
}

// NodeSelector matches nodes in the active topology by role or OS.
type NodeSelector struct {
	Role string `yaml:"role" json:"role"`
	OS   string `yaml:"os,omitempty" json:"os,omitempty"`
}

// ScenarioStep maps an Atomic Red Team or custom step to a target selector.
type ScenarioStep struct {
	ID          string   `yaml:"id" json:"id"`
	TechniqueID string   `yaml:"technique_id" json:"technique_id"`
	ArtTest     string   `yaml:"art_test,omitempty" json:"art_test,omitempty"`
	TargetRef   string   `yaml:"target_ref" json:"target_ref"`
	Executor    string   `yaml:"executor" json:"executor"`
	Command     string   `yaml:"command" json:"command"`
	DelaySec    int      `yaml:"delay_sec,omitempty" json:"delay_sec,omitempty"`
	TimeoutSec  int      `yaml:"timeout_sec,omitempty" json:"timeout_sec,omitempty"`
	Priority    int      `yaml:"priority,omitempty" json:"priority,omitempty"`
	DependsOn   []string `yaml:"depends_on,omitempty" json:"depends_on,omitempty"`
}

// Expectations configures multi-key MTTD correlation windows.
type Expectations struct {
	MTTDWindowSec    int      `yaml:"mttd_window_sec" json:"mttd_window_sec"`
	MatchKeys        []string `yaml:"match_keys" json:"match_keys"`
	ExpectedRuleIDs  []string `yaml:"expected_rule_ids,omitempty" json:"expected_rule_ids,omitempty"`
	ExpectedMitreIDs []string `yaml:"expected_mitre_ids,omitempty" json:"expected_mitre_ids,omitempty"`
}

// VMHandle uniquely identifies a VM managed by HypervisorPort.
type VMHandle struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	NodeID string `json:"node_id"`
}

// VMMetrics captures runtime hypervisor telemetry for a VM.
type VMMetrics struct {
	VMID      string
	State     string
	CPUPct    float64
	MemoryMB  uint64
	UptimeSec uint64
}

// ExecResult captures remote command execution output from ProvisionerPort.
type ExecResult struct {
	ExitCode int
	Stdout   string
	Stderr   string
}

// AlertEvent represents a normalized SIEM webhook alert.
type AlertEvent struct {
	AlertID        string
	Provider       string
	Timestamp      time.Time
	SourceIP       string
	AgentName      string
	RuleID         string
	Description    string
	MitreIDs       []string
	CommandLine    string
	CommandHash    string
	RawPayloadJSON []byte
}

// MTTDRecord stores correlated attack-to-alert, triage, and containment timing.
type MTTDRecord struct {
	RangeID            string     `json:"range_id"`
	TaskID             string     `json:"task_id"`
	TargetHost         string     `json:"target_host"`
	MitreTechniqueID   string     `json:"mitre_technique_id"`
	CommandHash        string     `json:"command_hash,omitempty"`
	StartedAt          time.Time  `json:"started_at"`
	AlertedAt          *time.Time `json:"alerted_at,omitempty"`
	TriagedAt          *time.Time `json:"triaged_at,omitempty"`
	MTTTSec            float64    `json:"mttt_sec,omitempty"`
	TriageAnalyst      string     `json:"triage_analyst,omitempty"`
	TriageNotes        string     `json:"triage_notes,omitempty"`
	ContainedAt        *time.Time `json:"contained_at,omitempty"`
	MTTCSec            float64    `json:"mttc_sec,omitempty"`
	ContainmentAnalyst string     `json:"containment_analyst,omitempty"`
	ContainmentAction  string     `json:"containment_action,omitempty"`
	SIEMProvider       string     `json:"siem_provider,omitempty"`
}

// TimeToAlert returns the duration between attack execution start and SIEM alert.
func (r MTTDRecord) TimeToAlert() (time.Duration, bool) {
	if r.AlertedAt == nil {
		return 0, false
	}
	d := r.AlertedAt.Sub(r.StartedAt)
	if d < 0 {
		return 0, false
	}
	return d, true
}

// TimeToTriage returns the duration between detection (or start if unalerted) and analyst triage.
func (r MTTDRecord) TimeToTriage() (time.Duration, bool) {
	if r.TriagedAt == nil {
		return 0, false
	}
	if r.MTTTSec > 0 {
		return time.Duration(r.MTTTSec * float64(time.Second)), true
	}
	base := r.StartedAt
	if r.AlertedAt != nil {
		base = *r.AlertedAt
	}
	d := r.TriagedAt.Sub(base)
	if d < 0 {
		return 0, true
	}
	return d, true
}

// TimeToContain returns the duration between detection (or start if unalerted) and containment.
func (r MTTDRecord) TimeToContain() (time.Duration, bool) {
	if r.ContainedAt == nil {
		return 0, false
	}
	if r.MTTCSec > 0 {
		return time.Duration(r.MTTCSec * float64(time.Second)), true
	}
	base := r.StartedAt
	if r.AlertedAt != nil {
		base = *r.AlertedAt
	}
	d := r.ContainedAt.Sub(base)
	if d < 0 {
		return 0, true
	}
	return d, true
}

// UserRole defines RBAC privilege levels for multi-user server mode.
type UserRole string

const (
	RoleAdmin    UserRole = "admin"
	RoleOperator UserRole = "operator"
	RoleViewer   UserRole = "viewer"
)

// Valid reports whether r is a supported RBAC role.
func (r UserRole) Valid() bool {
	switch r {
	case RoleAdmin, RoleOperator, RoleViewer:
		return true
	default:
		return false
	}
}

// UserRecord stores a multi-user METEOR account persisted in StatePort.
type UserRecord struct {
	ID        string    `json:"id"`
	Username  string    `json:"username"`
	Role      UserRole  `json:"role"`
	Disabled  bool      `json:"disabled,omitempty"`
	CreatedAt time.Time `json:"created_at,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`
}

// APITokenRecord stores a SHA-256 hashed bearer token bound to a UserRecord.
// TokenHash must only ever hold a hex-encoded SHA-256 digest, never a plaintext secret.
type APITokenRecord struct {
	ID         string     `json:"id"`
	UserID     string     `json:"user_id"`
	Label      string     `json:"label,omitempty"`
	TokenHash  string     `json:"-"`
	Role       UserRole   `json:"role"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at,omitempty"`
}

// RangeRecord captures persisted metadata and ownership for a deployed simulation range.
type RangeRecord struct {
	RangeID          string     `json:"range_id"`
	Name             string     `json:"name"`
	Status           string     `json:"status"`
	OwnerID          string     `json:"owner_id,omitempty"`
	OrchestratorAddr string     `json:"orchestrator_addr,omitempty"`
	OrchestratorBind string     `json:"orchestrator_bind,omitempty"`
	Topology         Topology   `json:"topology"`
	Handles          []VMHandle `json:"handles"`
	CreatedAt        time.Time  `json:"created_at,omitempty"`
	UpdatedAt        time.Time  `json:"updated_at,omitempty"`
}

// ExecutionLog records a streamed stdout/stderr or lifecycle log line from a range attack step.
type ExecutionLog struct {
	RangeID   string    `json:"range_id"`
	TaskID    string    `json:"task_id"`
	AgentID   string    `json:"agent_id"`
	Stream    string    `json:"stream"`
	Chunk     string    `json:"chunk"`
	Timestamp time.Time `json:"timestamp"`
}

// AgentHeartbeat records a periodic health and resource sample reported by meteor-bot.
type AgentHeartbeat struct {
	RangeID       string    `json:"range_id"`
	AgentID       string    `json:"agent_id"`
	CPUPct        float64   `json:"cpu_pct"`
	MemoryMB      uint64    `json:"memory_mb"`
	ActiveWorkers uint32    `json:"active_workers"`
	QueueDepth    uint32    `json:"queue_depth"`
	Timestamp     time.Time `json:"timestamp"`
}

// RangeSecrets stores per-range ephemeral PKI material, webhook auth tokens, and provisioning credentials.
type RangeSecrets struct {
	RangeID              string
	CACertPEM            []byte
	CAKeyPEM             []byte
	ServerCertPEM        []byte
	ServerKeyPEM         []byte
	WebhookToken         string
	SSHPrivateKeyPEM     []byte
	SSHPublicKey         string
	WindowsAdminPassword string
}

// DeterministicMAC computes a stable QEMU/KVM locally-administered unicast MAC address (52:54:00:xx:yy:zz)
// from rangeID, nodeID, and interface index so libvirt XML and guest network configs match deterministically.
func DeterministicMAC(rangeID, nodeID string, ifaceIdx int) string {
	seed := fmt.Sprintf("%s/%s/%d", strings.TrimSpace(rangeID), strings.TrimSpace(nodeID), ifaceIdx)
	sum := sha256.Sum256([]byte(seed))
	return fmt.Sprintf("52:54:00:%02x:%02x:%02x", sum[0], sum[1], sum[2])
}
