// SPDX-License-Identifier: MPL-2.0

package hypervisor

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/engine"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

const (
	CloudProviderAWS   = "aws"
	CloudProviderGCP   = "gcp"
	CloudProviderAzure = "azure"

	defaultOpenTofuVPCCIDR = "10.0.0.0/16"
	workspaceManifestFile  = "meteor-workspace.json"
)

var (
	_ ports.HypervisorPort       = (*OpenTofuAdapter)(nil)
	_ engine.HypervisorInspector = (*OpenTofuAdapter)(nil)
)

// CommandRunner executes external CLI commands in a target directory.
// Production uses execCommandRunner; unit tests inject a deterministic runner.
type CommandRunner interface {
	Run(ctx context.Context, dir string, env []string, name string, args ...string) (stdout []byte, stderr []byte, err error)
}

type execCommandRunner struct{}

func (execCommandRunner) Run(ctx context.Context, dir string, env []string, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

// OpenTofuConfig configures the OpenTofu/Terraform cloud provider HypervisorPort adapter.
type OpenTofuConfig struct {
	CloudProvider  string            `yaml:"cloud_provider" json:"cloud_provider"`
	Binary         string            `yaml:"binary" json:"binary"`
	WorkDir        string            `yaml:"work_dir" json:"work_dir"`
	Region         string            `yaml:"region" json:"region"`
	ProjectID      string            `yaml:"project_id" json:"project_id"`
	Zone           string            `yaml:"zone" json:"zone"`
	SubscriptionID string            `yaml:"subscription_id" json:"subscription_id"`
	ResourceGroup  string            `yaml:"resource_group" json:"resource_group"`
	VPCCIDR        string            `yaml:"vpc_cidr" json:"vpc_cidr"`
	DefaultImage   string            `yaml:"default_image" json:"default_image"`
	ImageMap       map[string]string `yaml:"image_map" json:"image_map"`
	Env            []string          `yaml:"env" json:"env"`
	Runner         CommandRunner     `yaml:"-" json:"-"`
}

type tofuWorkspaceState struct {
	RangeID       string                      `json:"range_id"`
	CloudProvider string                      `json:"cloud_provider"`
	Initialized   bool                        `json:"initialized"`
	Networks      map[string]domain.Network   `json:"networks"`
	VMs           map[string]tofuVMRecord     `json:"vms"`
	Snapshots     map[string][]tofuSnapRecord `json:"snapshots"`
}

type tofuVMRecord struct {
	Handle       domain.VMHandle `json:"handle"`
	Spec         ports.VMSpec    `json:"spec"`
	PowerState   string          `json:"power_state"`
	RevertedSnap string          `json:"reverted_snap,omitempty"`
}

type tofuSnapRecord struct {
	Name       string `json:"name"`
	SafeID     string `json:"safe_id"`
	ProviderID string `json:"provider_id,omitempty"`
}

type tofuShowState struct {
	Values struct {
		RootModule struct {
			Resources []tofuStateResource `json:"resources"`
		} `json:"root_module"`
	} `json:"values"`
}

type tofuStateResource struct {
	Address string         `json:"address"`
	Type    string         `json:"type"`
	Name    string         `json:"name"`
	Values  map[string]any `json:"values"`
}

type tofuOutputValue struct {
	Value any `json:"value"`
}

// OpenTofuAdapter implements ports.HypervisorPort and engine.HypervisorInspector using
// deterministic pure-Go HCL generation and the tofu/terraform CLI.
type OpenTofuAdapter struct {
	cloudProvider  string
	binary         string
	workDir        string
	region         string
	projectID      string
	zone           string
	subscriptionID string
	resourceGroup  string
	vpcCIDR        string
	defaultImage   string
	imageMap       map[string]string
	env            []string
	runner         CommandRunner

	mu sync.Mutex
}

// NewOpenTofuAdapter validates cfg and constructs an OpenTofu/Terraform cloud adapter.
func NewOpenTofuAdapter(cfg OpenTofuConfig) (*OpenTofuAdapter, error) {
	cloud := strings.ToLower(strings.TrimSpace(cfg.CloudProvider))
	switch cloud {
	case CloudProviderAWS, CloudProviderGCP, CloudProviderAzure:
	default:
		return nil, fmt.Errorf("hypervisor/opentofu: unsupported cloud_provider %q (expected aws, gcp, or azure)", cfg.CloudProvider)
	}

	region := strings.TrimSpace(cfg.Region)
	if region == "" {
		switch cloud {
		case CloudProviderAWS:
			region = "us-east-1"
		case CloudProviderGCP:
			region = "us-central1"
		case CloudProviderAzure:
			region = "eastus"
		}
	}

	if cloud == CloudProviderGCP && strings.TrimSpace(cfg.ProjectID) == "" {
		return nil, fmt.Errorf("hypervisor/opentofu: project_id is required for gcp cloud provider")
	}

	zone := strings.TrimSpace(cfg.Zone)
	if cloud == CloudProviderGCP && zone == "" {
		zone = region + "-a"
	}

	workDir := strings.TrimSpace(cfg.WorkDir)
	if workDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("hypervisor/opentofu: resolve user home dir: %w", err)
		}
		workDir = filepath.Join(home, ".meteor", "opentofu")
	}

	binary := strings.TrimSpace(cfg.Binary)
	if binary == "" {
		if _, err := exec.LookPath("tofu"); err == nil {
			binary = "tofu"
		} else if _, err := exec.LookPath("terraform"); err == nil {
			binary = "terraform"
		} else {
			binary = "tofu"
		}
	}

	vpcCIDR := strings.TrimSpace(cfg.VPCCIDR)
	if vpcCIDR == "" {
		vpcCIDR = defaultOpenTofuVPCCIDR
	}
	if _, err := netip.ParsePrefix(vpcCIDR); err != nil {
		return nil, fmt.Errorf("hypervisor/opentofu: invalid vpc_cidr %q: %w", vpcCIDR, err)
	}

	runner := cfg.Runner
	if runner == nil {
		runner = execCommandRunner{}
	}

	imgMap := make(map[string]string, len(cfg.ImageMap))
	for k, v := range cfg.ImageMap {
		imgMap[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}

	return &OpenTofuAdapter{
		cloudProvider:  cloud,
		binary:         binary,
		workDir:        workDir,
		region:         region,
		projectID:      strings.TrimSpace(cfg.ProjectID),
		zone:           zone,
		subscriptionID: strings.TrimSpace(cfg.SubscriptionID),
		resourceGroup:  strings.TrimSpace(cfg.ResourceGroup),
		vpcCIDR:        vpcCIDR,
		defaultImage:   strings.TrimSpace(cfg.DefaultImage),
		imageMap:       imgMap,
		env:            append([]string(nil), cfg.Env...),
		runner:         runner,
	}, nil
}

// CreateNetwork adds an isolated subnet and default-deny egress rules to the range OpenTofu workspace
// and applies the generated HCL.
func (a *OpenTofuAdapter) CreateNetwork(ctx context.Context, rangeID string, net domain.Network) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(rangeID) == "" {
		return fmt.Errorf("hypervisor/opentofu: rangeID must not be empty")
	}
	if strings.TrimSpace(net.Name) == "" {
		return fmt.Errorf("hypervisor/opentofu: network name must not be empty")
	}
	prefix, err := netip.ParsePrefix(net.CIDR)
	if err != nil || !prefix.Addr().Is4() {
		return fmt.Errorf("hypervisor/opentofu: invalid IPv4 CIDR %q for network %q", net.CIDR, net.Name)
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	ws, wsDir, err := a.loadOrCreateWorkspace(rangeID)
	if err != nil {
		return err
	}
	ws.Networks[net.Name] = net

	return a.syncAndApply(ctx, ws, wsDir)
}

// DestroyNetwork removes a network from the range OpenTofu workspace, running apply if other resources
// remain or destroy when the workspace becomes empty.
func (a *OpenTofuAdapter) DestroyNetwork(ctx context.Context, rangeID string, networkName string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(rangeID) == "" || strings.TrimSpace(networkName) == "" {
		return fmt.Errorf("hypervisor/opentofu: rangeID and networkName must not be empty")
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	ws, wsDir, exists, err := a.loadExistingWorkspace(rangeID)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	delete(ws.Networks, networkName)

	if len(ws.Networks) == 0 && len(ws.VMs) == 0 {
		return a.destroyWorkspace(ctx, ws, wsDir)
	}
	return a.syncAndApply(ctx, ws, wsDir)
}

// DestroyNetworkByName removes an orphaned METEOR-managed network by its full managed name
// (e.g. "meteor-<range>-<network>") across OpenTofu workspaces.
func (a *OpenTofuAdapter) DestroyNetworkByName(ctx context.Context, fullName string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	trimmed := strings.TrimSpace(fullName)
	if trimmed == "" {
		return fmt.Errorf("hypervisor/opentofu: network full name must not be empty")
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	dirs, err := a.listWorkspaceDirs()
	if err != nil {
		return err
	}

	for _, wsDir := range dirs {
		manifestPath := filepath.Join(wsDir, workspaceManifestFile)
		raw, readErr := os.ReadFile(manifestPath)
		if readErr != nil {
			continue
		}
		var ws tofuWorkspaceState
		if unmarshalErr := json.Unmarshal(raw, &ws); unmarshalErr != nil {
			continue
		}
		for netName := range ws.Networks {
			if NetworkName(ws.RangeID, netName) == trimmed {
				delete(ws.Networks, netName)
				if len(ws.Networks) == 0 && len(ws.VMs) == 0 {
					return a.destroyWorkspace(ctx, &ws, wsDir)
				}
				return a.syncAndApply(ctx, &ws, wsDir)
			}
		}
	}

	return nil
}

// CreateVM adds a cloud VM instance to the range OpenTofu workspace, applies the HCL, and returns its handle.
func (a *OpenTofuAdapter) CreateVM(ctx context.Context, spec ports.VMSpec) (domain.VMHandle, error) {
	if err := ctx.Err(); err != nil {
		return domain.VMHandle{}, err
	}
	if strings.TrimSpace(spec.RangeID) == "" {
		return domain.VMHandle{}, fmt.Errorf("hypervisor/opentofu: VMSpec.RangeID must not be empty")
	}
	if strings.TrimSpace(spec.Node.ID) == "" {
		return domain.VMHandle{}, fmt.Errorf("hypervisor/opentofu: VMSpec.Node.ID must not be empty")
	}
	if spec.Node.VCPU < 1 {
		return domain.VMHandle{}, fmt.Errorf("hypervisor/opentofu: node %q vcpu must be >= 1", spec.Node.ID)
	}
	if spec.Node.RAMMB < 256 {
		return domain.VMHandle{}, fmt.Errorf("hypervisor/opentofu: node %q ram_mb must be >= 256", spec.Node.ID)
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	ws, wsDir, err := a.loadOrCreateWorkspace(spec.RangeID)
	if err != nil {
		return domain.VMHandle{}, err
	}

	domName := DomainName(spec.RangeID, spec.Node.ID)
	handle := domain.VMHandle{
		ID:     domName,
		Name:   domName,
		NodeID: spec.Node.ID,
	}
	ws.VMs[domName] = tofuVMRecord{
		Handle:     handle,
		Spec:       spec,
		PowerState: "stopped",
	}

	if err := a.syncAndApply(ctx, ws, wsDir); err != nil {
		return domain.VMHandle{}, err
	}

	if cloudID := a.readVMOutputID(ctx, wsDir, domName); cloudID != "" {
		handle.ID = cloudID
		rec := ws.VMs[domName]
		rec.Handle = handle
		ws.VMs[domName] = rec
		_ = a.saveWorkspaceManifest(ws, wsDir)
	}

	return handle, nil
}

// StartVM updates the VM desired power state to running in HCL and applies the OpenTofu workspace.
func (a *OpenTofuAdapter) StartVM(ctx context.Context, vmID string) error {
	return a.setVMPowerState(ctx, vmID, "running")
}

// StopVM updates the VM desired power state to stopped in HCL and applies the OpenTofu workspace.
func (a *OpenTofuAdapter) StopVM(ctx context.Context, vmID string) error {
	return a.setVMPowerState(ctx, vmID, "stopped")
}

func (a *OpenTofuAdapter) setVMPowerState(ctx context.Context, vmID string, state string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	ws, wsDir, domName, err := a.findVMWorkspace(vmID)
	if err != nil {
		return err
	}
	rec := ws.VMs[domName]
	if rec.PowerState == state {
		return nil
	}
	rec.PowerState = state
	ws.VMs[domName] = rec

	return a.syncAndApply(ctx, ws, wsDir)
}

// DestroyVM removes a VM and its snapshots from the OpenTofu workspace and applies or destroys the workspace.
func (a *OpenTofuAdapter) DestroyVM(ctx context.Context, vmID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	ws, wsDir, domName, err := a.findVMWorkspace(vmID)
	if err != nil {
		return err
	}
	delete(ws.VMs, domName)
	delete(ws.Snapshots, domName)

	if len(ws.Networks) == 0 && len(ws.VMs) == 0 {
		return a.destroyWorkspace(ctx, ws, wsDir)
	}
	return a.syncAndApply(ctx, ws, wsDir)
}

// SnapshotCreate declares a provider-native cloud snapshot resource in HCL and applies the workspace.
func (a *OpenTofuAdapter) SnapshotCreate(ctx context.Context, vmID string, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	snapName := strings.TrimSpace(name)
	if snapName == "" {
		return fmt.Errorf("hypervisor/opentofu: snapshot name must not be empty")
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	ws, wsDir, domName, err := a.findVMWorkspace(vmID)
	if err != nil {
		return err
	}

	for _, existing := range ws.Snapshots[domName] {
		if existing.Name == snapName {
			return fmt.Errorf("hypervisor/opentofu: snapshot %q already exists for %q", snapName, domName)
		}
	}
	snapSafeID := sanitizeHCLIdent(domName + "_" + snapName)
	ws.Snapshots[domName] = append(ws.Snapshots[domName], tofuSnapRecord{
		Name:   snapName,
		SafeID: snapSafeID,
	})

	if err := a.syncAndApply(ctx, ws, wsDir); err != nil {
		return err
	}

	if snapID := a.readSnapshotStateID(ctx, wsDir, "snap_"+snapSafeID); snapID != "" {
		snaps := ws.Snapshots[domName]
		for i := range snaps {
			if snaps[i].Name == snapName {
				snaps[i].ProviderID = snapID
				break
			}
		}
		ws.Snapshots[domName] = snaps
		_ = a.saveWorkspaceManifest(ws, wsDir)
	}
	return nil
}

// SnapshotRevert updates the VM boot disk/AMI reference in HCL to point to the named cloud snapshot
// and applies the OpenTofu workspace.
func (a *OpenTofuAdapter) SnapshotRevert(ctx context.Context, vmID string, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	snapName := strings.TrimSpace(name)
	if snapName == "" {
		return fmt.Errorf("hypervisor/opentofu: snapshot name must not be empty")
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	ws, wsDir, domName, err := a.findVMWorkspace(vmID)
	if err != nil {
		return err
	}

	found := false
	for _, s := range ws.Snapshots[domName] {
		if s.Name == snapName {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("hypervisor/opentofu: snapshot %q not found for %q", snapName, domName)
	}

	rec := ws.VMs[domName]
	rec.RevertedSnap = snapName
	ws.VMs[domName] = rec

	return a.syncAndApply(ctx, ws, wsDir)
}

// GetMetrics inspects OpenTofu JSON state via `show -json` to return live VM state and memory sizing.
func (a *OpenTofuAdapter) GetMetrics(ctx context.Context, vmID string) (domain.VMMetrics, error) {
	if err := ctx.Err(); err != nil {
		return domain.VMMetrics{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	ws, wsDir, domName, err := a.findVMWorkspace(vmID)
	if err != nil {
		return domain.VMMetrics{}, err
	}

	rec := ws.VMs[domName]
	stateStr := rec.PowerState
	resolvedID := rec.Handle.ID
	memMB := uint64(rec.Spec.Node.RAMMB)

	showState, err := a.runShowJSON(ctx, wsDir)
	if err != nil {
		return domain.VMMetrics{}, fmt.Errorf("hypervisor/opentofu: inspect state for %q: %w", domName, err)
	}

	for _, res := range showState.Values.RootModule.Resources {
		if !isCloudVMResourceType(res.Type) {
			continue
		}
		resName := extractTofuResourceName(res.Values)
		resID := extractStringField(res.Values, "id")
		if resName != domName && resID != rec.Handle.ID && res.Name != "vm_"+sanitizeHCLIdent(rec.Spec.Node.ID) {
			continue
		}
		if resID != "" {
			resolvedID = resID
		}
		if liveState := extractTofuVMState(res.Type, res.Values); liveState != "" {
			stateStr = liveState
		}
	}
	if stateStr == "" {
		stateStr = "unknown"
	}

	return domain.VMMetrics{
		VMID:     resolvedID,
		State:    stateStr,
		CPUPct:   0,
		MemoryMB: memMB,
	}, nil
}

// ListManagedDomains inspects all OpenTofu range workspaces under WorkDir via `show -json`
// and returns all METEOR-managed VM handles.
func (a *OpenTofuAdapter) ListManagedDomains(ctx context.Context) ([]domain.VMHandle, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	dirs, err := a.listWorkspaceDirs()
	if err != nil {
		return nil, err
	}

	seen := make(map[string]domain.VMHandle)
	for _, wsDir := range dirs {
		st, err := a.runShowJSON(ctx, wsDir)
		if err != nil {
			return nil, fmt.Errorf("hypervisor/opentofu: list managed domains in %q: %w", wsDir, err)
		}
		for _, res := range st.Values.RootModule.Resources {
			if !isCloudVMResourceType(res.Type) {
				continue
			}
			name := extractTofuResourceName(res.Values)
			if !strings.HasPrefix(name, "meteor-") {
				continue
			}
			id := extractStringField(res.Values, "id")
			if id == "" {
				id = name
			}
			nodeID := extractTofuTag(res.Values, "MeteorNode")
			if nodeID == "" {
				nodeID = extractTofuTag(res.Values, "meteor_node")
			}
			seen[name] = domain.VMHandle{
				ID:     id,
				Name:   name,
				NodeID: nodeID,
			}
		}
	}

	out := make([]domain.VMHandle, 0, len(seen))
	for _, h := range seen {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ListManagedNetworks inspects all OpenTofu range workspaces under WorkDir via `show -json`
// and returns all METEOR-managed network names.
func (a *OpenTofuAdapter) ListManagedNetworks(ctx context.Context) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	dirs, err := a.listWorkspaceDirs()
	if err != nil {
		return nil, err
	}

	seen := make(map[string]struct{})
	for _, wsDir := range dirs {
		st, err := a.runShowJSON(ctx, wsDir)
		if err != nil {
			return nil, fmt.Errorf("hypervisor/opentofu: list managed networks in %q: %w", wsDir, err)
		}
		for _, res := range st.Values.RootModule.Resources {
			if !isCloudNetworkResourceType(res.Type) {
				continue
			}
			name := extractTofuResourceName(res.Values)
			if strings.HasPrefix(name, "meteor-") {
				seen[name] = struct{}{}
			}
		}
	}

	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}

// RenderWorkspaceHCL returns the deterministic HCL configuration for a workspace (exported for inspection/testing).
func (a *OpenTofuAdapter) RenderWorkspaceHCL(rangeID string, networks []domain.Network, vms []ports.VMSpec) (string, error) {
	ws := &tofuWorkspaceState{
		RangeID:       rangeID,
		CloudProvider: a.cloudProvider,
		Networks:      make(map[string]domain.Network, len(networks)),
		VMs:           make(map[string]tofuVMRecord, len(vms)),
		Snapshots:     make(map[string][]tofuSnapRecord),
	}
	for _, n := range networks {
		ws.Networks[n.Name] = n
	}
	for _, spec := range vms {
		domName := DomainName(spec.RangeID, spec.Node.ID)
		ws.VMs[domName] = tofuVMRecord{
			Handle: domain.VMHandle{
				ID:     domName,
				Name:   domName,
				NodeID: spec.Node.ID,
			},
			Spec:       spec,
			PowerState: "running",
		}
	}
	return a.renderHCL(ws)
}

func (a *OpenTofuAdapter) workspaceDir(rangeID string) string {
	return filepath.Join(a.workDir, sanitizeHCLIdent(rangeID))
}

func (a *OpenTofuAdapter) loadOrCreateWorkspace(rangeID string) (*tofuWorkspaceState, string, error) {
	wsDir := a.workspaceDir(rangeID)
	if err := os.MkdirAll(wsDir, 0o750); err != nil {
		return nil, "", fmt.Errorf("hypervisor/opentofu: create workspace dir %q: %w", wsDir, err)
	}
	manifestPath := filepath.Join(wsDir, workspaceManifestFile)
	raw, err := os.ReadFile(manifestPath)
	if err == nil {
		var ws tofuWorkspaceState
		if err := json.Unmarshal(raw, &ws); err != nil {
			return nil, "", fmt.Errorf("hypervisor/opentofu: parse workspace manifest %q: %w", manifestPath, err)
		}
		if ws.Networks == nil {
			ws.Networks = make(map[string]domain.Network)
		}
		if ws.VMs == nil {
			ws.VMs = make(map[string]tofuVMRecord)
		}
		if ws.Snapshots == nil {
			ws.Snapshots = make(map[string][]tofuSnapRecord)
		}
		return &ws, wsDir, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, "", fmt.Errorf("hypervisor/opentofu: read workspace manifest %q: %w", manifestPath, err)
	}
	return &tofuWorkspaceState{
		RangeID:       rangeID,
		CloudProvider: a.cloudProvider,
		Networks:      make(map[string]domain.Network),
		VMs:           make(map[string]tofuVMRecord),
		Snapshots:     make(map[string][]tofuSnapRecord),
	}, wsDir, nil
}

func (a *OpenTofuAdapter) saveWorkspaceManifest(ws *tofuWorkspaceState, wsDir string) error {
	raw, err := json.MarshalIndent(ws, "", "  ")
	if err != nil {
		return fmt.Errorf("hypervisor/opentofu: marshal workspace manifest: %w", err)
	}
	manifestPath := filepath.Join(wsDir, workspaceManifestFile)
	if err := os.WriteFile(manifestPath, raw, 0o600); err != nil {
		return fmt.Errorf("hypervisor/opentofu: write workspace manifest %q: %w", manifestPath, err)
	}
	return nil
}

func (a *OpenTofuAdapter) findVMWorkspace(vmID string) (*tofuWorkspaceState, string, string, error) {
	trimmed := strings.TrimSpace(vmID)
	if trimmed == "" {
		return nil, "", "", fmt.Errorf("hypervisor/opentofu: vmID must not be empty")
	}
	dirs, err := a.listWorkspaceDirs()
	if err != nil {
		return nil, "", "", err
	}
	for _, wsDir := range dirs {
		manifestPath := filepath.Join(wsDir, workspaceManifestFile)
		raw, readErr := os.ReadFile(manifestPath)
		if readErr != nil {
			continue
		}
		var ws tofuWorkspaceState
		if json.Unmarshal(raw, &ws) != nil {
			continue
		}
		if ws.Networks == nil {
			ws.Networks = make(map[string]domain.Network)
		}
		if ws.VMs == nil {
			ws.VMs = make(map[string]tofuVMRecord)
		}
		if ws.Snapshots == nil {
			ws.Snapshots = make(map[string][]tofuSnapRecord)
		}
		for domName, rec := range ws.VMs {
			if domName == trimmed || rec.Handle.ID == trimmed || rec.Handle.Name == trimmed {
				return &ws, wsDir, domName, nil
			}
		}
	}
	return nil, "", "", fmt.Errorf("hypervisor/opentofu: VM %q not found in workspaces under %q", trimmed, a.workDir)
}

func (a *OpenTofuAdapter) listWorkspaceDirs() ([]string, error) {
	entries, err := os.ReadDir(a.workDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("hypervisor/opentofu: read workdir %q: %w", a.workDir, err)
	}
	var dirs []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(a.workDir, e.Name())
		if _, statErr := os.Stat(filepath.Join(dir, "main.tf")); statErr == nil {
			dirs = append(dirs, dir)
		}
	}
	sort.Strings(dirs)
	return dirs, nil
}

func (a *OpenTofuAdapter) loadExistingWorkspace(rangeID string) (*tofuWorkspaceState, string, bool, error) {
	wsDir := a.workspaceDir(rangeID)
	manifestPath := filepath.Join(wsDir, workspaceManifestFile)
	raw, err := os.ReadFile(manifestPath)
	if err == nil {
		var ws tofuWorkspaceState
		if unmarshalErr := json.Unmarshal(raw, &ws); unmarshalErr != nil {
			return nil, "", false, fmt.Errorf("hypervisor/opentofu: parse workspace manifest %q: %w", manifestPath, unmarshalErr)
		}
		if ws.Networks == nil {
			ws.Networks = make(map[string]domain.Network)
		}
		if ws.VMs == nil {
			ws.VMs = make(map[string]tofuVMRecord)
		}
		if ws.Snapshots == nil {
			ws.Snapshots = make(map[string][]tofuSnapRecord)
		}
		return &ws, wsDir, true, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, "", false, fmt.Errorf("hypervisor/opentofu: read workspace manifest %q: %w", manifestPath, err)
	}
	if _, statErr := os.Stat(filepath.Join(wsDir, "main.tf")); statErr == nil {
		return &tofuWorkspaceState{
			RangeID:       rangeID,
			CloudProvider: a.cloudProvider,
			Networks:      make(map[string]domain.Network),
			VMs:           make(map[string]tofuVMRecord),
			Snapshots:     make(map[string][]tofuSnapRecord),
		}, wsDir, true, nil
	}
	return nil, wsDir, false, nil
}

func (a *OpenTofuAdapter) syncAndApply(ctx context.Context, ws *tofuWorkspaceState, wsDir string) error {
	hcl, err := a.renderHCL(ws)
	if err != nil {
		return err
	}
	tfPath := filepath.Join(wsDir, "main.tf")
	prevTF, prevErr := os.ReadFile(tfPath)
	hadPrevTF := prevErr == nil
	restoreMainTF := func() {
		if hadPrevTF {
			_ = os.WriteFile(tfPath, prevTF, 0o600)
		} else {
			_ = os.Remove(tfPath)
		}
	}

	if err := os.WriteFile(tfPath, []byte(hcl), 0o600); err != nil {
		return fmt.Errorf("hypervisor/opentofu: write %q: %w", tfPath, err)
	}

	if !ws.Initialized {
		if _, stderr, err := a.runner.Run(ctx, wsDir, a.env, a.binary, "init", "-input=false", "-no-color"); err != nil {
			restoreMainTF()
			return fmt.Errorf("hypervisor/opentofu: init in %q failed: %w (stderr: %s)", wsDir, err, strings.TrimSpace(string(stderr)))
		}
		ws.Initialized = true
		// If an existing manifest already exists on disk, persist Initialized=true without
		// committing unapplied mutations from ws.
		manifestPath := filepath.Join(wsDir, workspaceManifestFile)
		if raw, readErr := os.ReadFile(manifestPath); readErr == nil {
			var existing tofuWorkspaceState
			if json.Unmarshal(raw, &existing) == nil && !existing.Initialized {
				existing.Initialized = true
				_ = a.saveWorkspaceManifest(&existing, wsDir)
			}
		}
	}

	if _, stderr, err := a.runner.Run(ctx, wsDir, a.env, a.binary, "apply", "-auto-approve", "-input=false", "-no-color"); err != nil {
		restoreMainTF()
		return fmt.Errorf("hypervisor/opentofu: apply in %q failed: %w (stderr: %s)", wsDir, err, strings.TrimSpace(string(stderr)))
	}

	return a.saveWorkspaceManifest(ws, wsDir)
}

func (a *OpenTofuAdapter) destroyWorkspace(ctx context.Context, ws *tofuWorkspaceState, wsDir string) error {
	if !ws.Initialized {
		if _, stderr, err := a.runner.Run(ctx, wsDir, a.env, a.binary, "init", "-input=false", "-no-color"); err != nil {
			return fmt.Errorf("hypervisor/opentofu: init before destroy in %q failed: %w (stderr: %s)", wsDir, err, strings.TrimSpace(string(stderr)))
		}
		ws.Initialized = true
	}
	if _, stderr, err := a.runner.Run(ctx, wsDir, a.env, a.binary, "destroy", "-auto-approve", "-input=false", "-no-color"); err != nil {
		return fmt.Errorf("hypervisor/opentofu: destroy in %q failed: %w (stderr: %s)", wsDir, err, strings.TrimSpace(string(stderr)))
	}
	_ = os.Remove(filepath.Join(wsDir, workspaceManifestFile))
	_ = os.Remove(filepath.Join(wsDir, "main.tf"))
	return nil
}

func (a *OpenTofuAdapter) runShowJSON(ctx context.Context, wsDir string) (tofuShowState, error) {
	stdout, stderr, err := a.runner.Run(ctx, wsDir, a.env, a.binary, "show", "-json")
	if err != nil {
		return tofuShowState{}, fmt.Errorf("%w (stderr: %s)", err, strings.TrimSpace(string(stderr)))
	}
	var st tofuShowState
	if len(bytes.TrimSpace(stdout)) == 0 {
		return st, nil
	}
	if err := json.Unmarshal(stdout, &st); err != nil {
		return tofuShowState{}, fmt.Errorf("parse show -json output: %w", err)
	}
	return st, nil
}

func (a *OpenTofuAdapter) readVMOutputID(ctx context.Context, wsDir, domName string) string {
	stdout, _, err := a.runner.Run(ctx, wsDir, a.env, a.binary, "output", "-json")
	if err != nil || len(bytes.TrimSpace(stdout)) == 0 {
		return ""
	}
	var outputs map[string]tofuOutputValue
	if err := json.Unmarshal(stdout, &outputs); err != nil {
		return ""
	}
	vmsOut, ok := outputs["meteor_vms"]
	if !ok {
		return ""
	}
	m, ok := vmsOut.Value.(map[string]any)
	if !ok {
		return ""
	}
	if v, exists := m[domName]; exists {
		if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func (a *OpenTofuAdapter) readSnapshotStateID(ctx context.Context, wsDir, resourceName string) string {
	st, err := a.runShowJSON(ctx, wsDir)
	if err != nil {
		return ""
	}
	for _, res := range st.Values.RootModule.Resources {
		if res.Name == resourceName {
			if id := extractStringField(res.Values, "id"); id != "" {
				return id
			}
		}
	}
	return ""
}

func (a *OpenTofuAdapter) renderHCL(ws *tofuWorkspaceState) (string, error) {
	switch a.cloudProvider {
	case CloudProviderAWS:
		return a.renderAWSHCL(ws), nil
	case CloudProviderGCP:
		return a.renderGCPHCL(ws), nil
	case CloudProviderAzure:
		return a.renderAzureHCL(ws)
	default:
		return "", fmt.Errorf("hypervisor/opentofu: unsupported cloud provider %q", a.cloudProvider)
	}
}

func (a *OpenTofuAdapter) renderAWSHCL(ws *tofuWorkspaceState) string {
	var b strings.Builder
	fmt.Fprintf(&b, `# Managed by METEOR OpenTofu Adapter (range=%s, provider=aws)
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = %q
}

resource "aws_vpc" "meteor_vpc" {
  cidr_block           = %q
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name        = %q
    Project     = "Meteor"
    MeteorRange = %q
  }
}
`, ws.RangeID, a.region, a.vpcCIDR, fmt.Sprintf("meteor-%s-vpc", ws.RangeID), ws.RangeID)

	netNames := sortedNetworkKeys(ws.Networks)
	for _, netKey := range netNames {
		net := ws.Networks[netKey]
		safeNet := sanitizeHCLIdent(net.Name)
		fullNet := NetworkName(ws.RangeID, net.Name)
		egressDeny := net.Egress == "" || strings.EqualFold(strings.TrimSpace(net.Egress), "deny")

		fmt.Fprintf(&b, `
resource "aws_subnet" "net_%s" {
  vpc_id                  = aws_vpc.meteor_vpc.id
  cidr_block              = %s
  map_public_ip_on_launch = false

  tags = {
    Name        = %s
    Project     = "Meteor"
    MeteorRange = %s
    MeteorVLAN  = "%d"
  }
}

resource "aws_security_group" "sg_%s" {
  name        = %s
  description = %s
  vpc_id      = aws_vpc.meteor_vpc.id

  ingress {
    description = "Allow intra-segment traffic"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = [%s]
  }
`, safeNet, hclQuote(net.CIDR), hclQuote(fullNet), hclQuote(ws.RangeID), net.VLANID, safeNet, hclQuote(fullNet+"-sg"), hclQuote(fmt.Sprintf("METEOR isolated segment %s (egress=%s)", net.Name, defaultEgressLabel(net.Egress))), hclQuote(net.CIDR))

		if net.Management {
			fmt.Fprintf(&b, `
  ingress {
    description = "Allow SSH management"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [%q]
  }

  ingress {
    description = "Allow WinRM management"
    from_port   = 5985
    to_port     = 5986
    protocol    = "tcp"
    cidr_blocks = [%q]
  }
`, a.vpcCIDR, a.vpcCIDR)
		}

		if egressDeny {
			fmt.Fprintf(&b, `
  # Default-deny outbound egress: permit intra-segment traffic only (no 0.0.0.0/0 egress rule).
  egress {
    description = "Allow intra-segment egress only"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = [%q]
  }
`, net.CIDR)
		} else {
			b.WriteString(`
  egress {
    description = "Allow outbound egress"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
`)
		}

		fmt.Fprintf(&b, `
  tags = {
    Name        = %q
    Project     = "Meteor"
    MeteorRange = %q
  }
}
`, fullNet+"-sg", ws.RangeID)
	}

	vmKeys := sortedVMKeys(ws.VMs)
	for _, domName := range vmKeys {
		rec := ws.VMs[domName]
		safeNode := sanitizeHCLIdent(rec.Spec.Node.ID)
		amiExpr := fmt.Sprintf("%q", a.resolveCloudImage(rec.Spec.Node.Image, "ami-00000000000000000"))
		if rec.RevertedSnap != "" {
			if snap, ok := findSnapRecord(ws.Snapshots[domName], rec.RevertedSnap); ok {
				if snap.ProviderID != "" {
					amiExpr = fmt.Sprintf("%q", snap.ProviderID)
				} else {
					amiExpr = fmt.Sprintf("%q", fmt.Sprintf("ami-snap-%s", snap.SafeID))
				}
			}
		}

		subnetExpr := ""
		sgList := make([]string, 0, len(rec.Spec.Node.Interfaces))
		privateIP := ""
		for idx, nic := range rec.Spec.Node.Interfaces {
			safeNet := sanitizeHCLIdent(nic.Network)
			if idx == 0 {
				subnetExpr = fmt.Sprintf("aws_subnet.net_%s.id", safeNet)
				privateIP = strings.TrimSpace(nic.IP)
			}
			sgList = append(sgList, fmt.Sprintf("aws_security_group.sg_%s.id", safeNet))
		}
		if subnetExpr == "" && len(netNames) > 0 {
			safeNet := sanitizeHCLIdent(netNames[0])
			subnetExpr = fmt.Sprintf("aws_subnet.net_%s.id", safeNet)
			sgList = append(sgList, fmt.Sprintf("aws_security_group.sg_%s.id", safeNet))
		}

		fmt.Fprintf(&b, `
resource "aws_instance" "vm_%s" {
  ami                         = %s
  instance_type               = %q
  associate_public_ip_address = false
`, safeNode, amiExpr, mapAWSInstanceType(rec.Spec.Node.VCPU, rec.Spec.Node.RAMMB))
		if subnetExpr != "" {
			fmt.Fprintf(&b, "  subnet_id                   = %s\n", subnetExpr)
		}
		if len(sgList) > 0 {
			fmt.Fprintf(&b, "  vpc_security_group_ids      = [%s]\n", strings.Join(sgList, ", "))
		}
		if privateIP != "" {
			fmt.Fprintf(&b, "  private_ip                  = %q\n", privateIP)
		}
		fmt.Fprintf(&b, "  user_data_base64            = %q\n", buildCloudInitBase64(rec.Spec))
		fmt.Fprintf(&b, `
  tags = {
    Name        = %q
    Project     = "Meteor"
    MeteorRange = %q
    MeteorNode  = %q
  }
}

resource "aws_ec2_instance_state" "state_%s" {
  instance_id = aws_instance.vm_%s.id
  state       = %q
}
`, domName, ws.RangeID, rec.Spec.Node.ID, safeNode, safeNode, normalizeAWSState(rec.PowerState))

		for _, snap := range ws.Snapshots[domName] {
			fmt.Fprintf(&b, `
resource "aws_ami_from_instance" "snap_%s" {
  name               = %q
  source_instance_id = aws_instance.vm_%s.id

  tags = {
    Name           = %q
    Project        = "Meteor"
    MeteorRange    = %q
    MeteorSnapshot = %q
  }
}
`, snap.SafeID, fmt.Sprintf("%s-%s", domName, snap.Name), safeNode, fmt.Sprintf("%s-%s", domName, snap.Name), ws.RangeID, snap.Name)
		}
	}

	b.WriteString("\noutput \"meteor_vms\" {\n  value = {\n")
	for _, domName := range vmKeys {
		rec := ws.VMs[domName]
		fmt.Fprintf(&b, "    %q = aws_instance.vm_%s.id\n", domName, sanitizeHCLIdent(rec.Spec.Node.ID))
	}
	b.WriteString("  }\n}\n\noutput \"meteor_networks\" {\n  value = {\n")
	for _, netKey := range netNames {
		fullNet := NetworkName(ws.RangeID, netKey)
		fmt.Fprintf(&b, "    %q = aws_subnet.net_%s.id\n", fullNet, sanitizeHCLIdent(netKey))
	}
	b.WriteString("  }\n}\n")

	return b.String()
}

func (a *OpenTofuAdapter) renderGCPHCL(ws *tofuWorkspaceState) string {
	var b strings.Builder
	rangeLabel := sanitizeGCPLabel(ws.RangeID)
	fmt.Fprintf(&b, `# Managed by METEOR OpenTofu Adapter (range=%s, provider=gcp)
terraform {
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = %q
  region  = %q
  zone    = %q
}

resource "google_compute_network" "meteor_vpc" {
  name                    = %q
  auto_create_subnetworks = false
}
`, ws.RangeID, a.projectID, a.region, a.zone, sanitizeGCPName(fmt.Sprintf("meteor-%s-vpc", ws.RangeID)))

	netNames := sortedNetworkKeys(ws.Networks)
	for _, netKey := range netNames {
		net := ws.Networks[netKey]
		safeNet := sanitizeHCLIdent(net.Name)
		fullNet := NetworkName(ws.RangeID, net.Name)
		gcpNetName := sanitizeGCPName(fullNet)
		egressDeny := net.Egress == "" || strings.EqualFold(strings.TrimSpace(net.Egress), "deny")

		fmt.Fprintf(&b, `
resource "google_compute_subnetwork" "net_%s" {
  name                     = %q
  ip_cidr_range            = %q
  region                   = %q
  network                  = google_compute_network.meteor_vpc.id
  private_ip_google_access = false
}

resource "google_compute_firewall" "fw_intra_%s" {
  name          = %q
  network       = google_compute_network.meteor_vpc.name
  direction     = "INGRESS"
  priority      = 1000
  source_ranges = [%q]
  target_tags   = [%q]

  allow {
    protocol = "all"
  }
}
`, safeNet, gcpNetName, net.CIDR, a.region, safeNet, sanitizeGCPName(fullNet+"-intra"), net.CIDR, gcpNetName)

		if egressDeny {
			fmt.Fprintf(&b, `
resource "google_compute_firewall" "fw_egress_intra_%s" {
  name               = %q
  network            = google_compute_network.meteor_vpc.name
  direction          = "EGRESS"
  priority           = 1000
  destination_ranges = [%q]
  target_tags        = [%q]

  allow {
    protocol = "all"
  }
}

resource "google_compute_firewall" "fw_egress_deny_%s" {
  name               = %q
  network            = google_compute_network.meteor_vpc.name
  direction          = "EGRESS"
  priority           = 65534
  destination_ranges = ["0.0.0.0/0"]
  target_tags        = [%q]

  deny {
    protocol = "all"
  }
}
`, safeNet, sanitizeGCPName(fullNet+"-egress-intra"), net.CIDR, gcpNetName, safeNet, sanitizeGCPName(fullNet+"-egress-deny"), gcpNetName)
		}
	}

	vmKeys := sortedVMKeys(ws.VMs)
	for _, domName := range vmKeys {
		rec := ws.VMs[domName]
		safeNode := sanitizeHCLIdent(rec.Spec.Node.ID)
		gcpVMName := sanitizeGCPName(domName)
		desiredStatus := "RUNNING"
		if strings.EqualFold(rec.PowerState, "stopped") {
			desiredStatus = "TERMINATED"
		}

		for _, snap := range ws.Snapshots[domName] {
			fmt.Fprintf(&b, `
resource "google_compute_snapshot" "snap_%s" {
  name        = %q
  source_disk = %q
  zone        = %q

  labels = {
    project      = "meteor"
    meteor_range = %q
  }
}
`, snap.SafeID, sanitizeGCPName(domName+"-"+snap.Name), gcpVMName, a.zone, rangeLabel)
		}

		bootDiskBlock := fmt.Sprintf(`  boot_disk {
    initialize_params {
      image = %q
    }
  }`, a.resolveCloudImage(rec.Spec.Node.Image, "ubuntu-os-cloud/ubuntu-2404-lts"))

		if rec.RevertedSnap != "" {
			if snap, ok := findSnapRecord(ws.Snapshots[domName], rec.RevertedSnap); ok {
				fmt.Fprintf(&b, `
resource "google_compute_disk" "revert_%s" {
  name     = %q
  zone     = %q
  snapshot = google_compute_snapshot.snap_%s.id
}
`, snap.SafeID, sanitizeGCPName(domName+"-revert-"+snap.Name), a.zone, snap.SafeID)
				bootDiskBlock = fmt.Sprintf(`  boot_disk {
    source = google_compute_disk.revert_%s.id
  }`, snap.SafeID)
			}
		}

		var netTags []string
		var nicBlocks strings.Builder
		for _, nic := range rec.Spec.Node.Interfaces {
			safeNet := sanitizeHCLIdent(nic.Network)
			netTags = append(netTags, fmt.Sprintf("%q", sanitizeGCPName(NetworkName(ws.RangeID, nic.Network))))
			fmt.Fprintf(&nicBlocks, "  network_interface {\n    subnetwork = google_compute_subnetwork.net_%s.id\n", safeNet)
			if ip := strings.TrimSpace(nic.IP); ip != "" {
				fmt.Fprintf(&nicBlocks, "    network_ip = %q\n", ip)
			}
			nicBlocks.WriteString("  }\n")
		}
		if nicBlocks.Len() == 0 && len(netNames) > 0 {
			safeNet := sanitizeHCLIdent(netNames[0])
			netTags = append(netTags, fmt.Sprintf("%q", sanitizeGCPName(NetworkName(ws.RangeID, netNames[0]))))
			fmt.Fprintf(&nicBlocks, "  network_interface {\n    subnetwork = google_compute_subnetwork.net_%s.id\n  }\n", safeNet)
		}

		fmt.Fprintf(&b, `
resource "google_compute_instance" "vm_%s" {
  name           = %q
  machine_type   = "e2-custom-%d-%d"
  zone           = %q
  desired_status = %q
  tags           = [%s]

%s

%s
  metadata = {
    user-data = %q
  }

  labels = {
    project      = "meteor"
    meteor_range = %q
    meteor_node  = %q
  }
}
`, safeNode, gcpVMName, rec.Spec.Node.VCPU, rec.Spec.Node.RAMMB, a.zone, desiredStatus, strings.Join(netTags, ", "), bootDiskBlock, nicBlocks.String(), buildCloudInitYAML(rec.Spec), rangeLabel, sanitizeGCPLabel(rec.Spec.Node.ID))
	}

	b.WriteString("\noutput \"meteor_vms\" {\n  value = {\n")
	for _, domName := range vmKeys {
		rec := ws.VMs[domName]
		fmt.Fprintf(&b, "    %q = google_compute_instance.vm_%s.id\n", domName, sanitizeHCLIdent(rec.Spec.Node.ID))
	}
	b.WriteString("  }\n}\n\noutput \"meteor_networks\" {\n  value = {\n")
	for _, netKey := range netNames {
		fullNet := NetworkName(ws.RangeID, netKey)
		fmt.Fprintf(&b, "    %q = google_compute_subnetwork.net_%s.id\n", fullNet, sanitizeHCLIdent(netKey))
	}
	b.WriteString("  }\n}\n")

	return b.String()
}

func (a *OpenTofuAdapter) renderAzureHCL(ws *tofuWorkspaceState) (string, error) {
	var b strings.Builder
	rgName := a.resourceGroup
	if rgName == "" {
		rgName = fmt.Sprintf("meteor-%s-rg", ws.RangeID)
	}

	subBlock := ""
	if a.subscriptionID != "" {
		subBlock = fmt.Sprintf("  subscription_id = %q\n", a.subscriptionID)
	}

	fmt.Fprintf(&b, `# Managed by METEOR OpenTofu Adapter (range=%s, provider=azure)
terraform {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

provider "azurerm" {
  features {}
%s}

resource "azurerm_resource_group" "meteor_rg" {
  name     = %q
  location = %q

  tags = {
    Project     = "Meteor"
    MeteorRange = %q
  }
}

resource "azurerm_virtual_network" "meteor_vnet" {
  name                = %q
  address_space       = [%q]
  location            = azurerm_resource_group.meteor_rg.location
  resource_group_name = azurerm_resource_group.meteor_rg.name

  tags = {
    Project     = "Meteor"
    MeteorRange = %q
  }
}
`, ws.RangeID, subBlock, rgName, a.region, ws.RangeID, fmt.Sprintf("meteor-%s-vnet", ws.RangeID), a.vpcCIDR, ws.RangeID)

	netNames := sortedNetworkKeys(ws.Networks)
	for _, netKey := range netNames {
		net := ws.Networks[netKey]
		safeNet := sanitizeHCLIdent(net.Name)
		fullNet := NetworkName(ws.RangeID, net.Name)
		egressDeny := net.Egress == "" || strings.EqualFold(strings.TrimSpace(net.Egress), "deny")

		fmt.Fprintf(&b, `
resource "azurerm_subnet" "net_%s" {
  name                 = %q
  resource_group_name  = azurerm_resource_group.meteor_rg.name
  virtual_network_name = azurerm_virtual_network.meteor_vnet.name
  address_prefixes     = [%q]
}

resource "azurerm_network_security_group" "nsg_%s" {
  name                = %q
  location            = azurerm_resource_group.meteor_rg.location
  resource_group_name = azurerm_resource_group.meteor_rg.name

  security_rule {
    name                       = "AllowIntraSegment"
    priority                   = 200
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = %q
    destination_address_prefix = %q
  }
`, safeNet, fullNet, net.CIDR, safeNet, fullNet+"-nsg", net.CIDR, net.CIDR)

		if egressDeny {
			b.WriteString(`
  security_rule {
    name                       = "DenyAllOutbound"
    priority                   = 4096
    direction                  = "Outbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
`)
		}

		fmt.Fprintf(&b, `
  tags = {
    Project     = "Meteor"
    MeteorRange = %q
  }
}

resource "azurerm_subnet_network_security_group_association" "assoc_%s" {
  subnet_id                 = azurerm_subnet.net_%s.id
  network_security_group_id = azurerm_network_security_group.nsg_%s.id
}
`, ws.RangeID, safeNet, safeNet, safeNet)
	}

	vmKeys := sortedVMKeys(ws.VMs)
	for _, domName := range vmKeys {
		rec := ws.VMs[domName]
		safeNode := sanitizeHCLIdent(rec.Spec.Node.ID)
		subnetRef := ""
		privateIP := ""
		if len(rec.Spec.Node.Interfaces) > 0 {
			subnetRef = fmt.Sprintf("azurerm_subnet.net_%s.id", sanitizeHCLIdent(rec.Spec.Node.Interfaces[0].Network))
			privateIP = strings.TrimSpace(rec.Spec.Node.Interfaces[0].IP)
		} else if len(netNames) > 0 {
			subnetRef = fmt.Sprintf("azurerm_subnet.net_%s.id", sanitizeHCLIdent(netNames[0]))
		}
		if subnetRef == "" {
			return "", fmt.Errorf("hypervisor/opentofu: azure VM %q requires at least one configured network/subnet", domName)
		}

		ipAlloc := `    private_ip_address_allocation = "Dynamic"`
		if privateIP != "" {
			ipAlloc = fmt.Sprintf("    private_ip_address_allocation = \"Static\"\n    private_ip_address            = %q", privateIP)
		}

		fmt.Fprintf(&b, `
resource "azurerm_network_interface" "nic_%s" {
  name                = %q
  location            = azurerm_resource_group.meteor_rg.location
  resource_group_name = azurerm_resource_group.meteor_rg.name

  ip_configuration {
    name                          = "internal"
    subnet_id                     = %s
%s
  }

  tags = {
    Project     = "Meteor"
    MeteorRange = %q
  }
}
`, safeNode, domName+"-nic", subnetRef, ipAlloc, ws.RangeID)

		vmType := "azurerm_linux_virtual_machine"
		if isWindowsSpec(rec.Spec) {
			vmType = "azurerm_windows_virtual_machine"
		}

		osDiskExtra := ""
		if rec.RevertedSnap != "" {
			if snap, ok := findSnapRecord(ws.Snapshots[domName], rec.RevertedSnap); ok {
				snapRef := fmt.Sprintf("azurerm_snapshot.snap_%s.id", snap.SafeID)
				if snap.ProviderID != "" {
					snapRef = fmt.Sprintf("%q", snap.ProviderID)
				}
				fmt.Fprintf(&b, `
resource "azurerm_managed_disk" "revert_%s" {
  name                 = %q
  location             = azurerm_resource_group.meteor_rg.location
  resource_group_name  = azurerm_resource_group.meteor_rg.name
  storage_account_type = "Standard_LRS"
  create_option        = "Copy"
  source_resource_id   = %s
}
`, snap.SafeID, fmt.Sprintf("%s-revert-%s", domName, snap.Name), snapRef)
				osDiskExtra = fmt.Sprintf("\n    MeteorRevertedSnapshot = %q", snap.Name)
			}
		}

		fmt.Fprintf(&b, `
resource "%s" "vm_%s" {
  name                = %q
  resource_group_name = azurerm_resource_group.meteor_rg.name
  location            = azurerm_resource_group.meteor_rg.location
  size                = %q
  admin_username      = "meteor"
  network_interface_ids = [
    azurerm_network_interface.nic_%s.id,
  ]
  custom_data = %q

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Standard_LRS"
  }

  source_image_id = %q

  tags = {
    Project          = "Meteor"
    MeteorRange      = %q
    MeteorNode       = %q
    MeteorPowerState = %q%s
  }
}
`, vmType, safeNode, domName, mapAzureVMSize(rec.Spec.Node.VCPU, rec.Spec.Node.RAMMB), safeNode, buildCloudInitBase64(rec.Spec), a.resolveCloudImage(rec.Spec.Node.Image, "/subscriptions/00000000/providers/Microsoft.Compute/images/ubuntu-2404"), ws.RangeID, rec.Spec.Node.ID, rec.PowerState, osDiskExtra)

		for _, snap := range ws.Snapshots[domName] {
			fmt.Fprintf(&b, `
resource "azurerm_snapshot" "snap_%s" {
  name                = %q
  location            = azurerm_resource_group.meteor_rg.location
  resource_group_name = azurerm_resource_group.meteor_rg.name
  create_option       = "Copy"
  source_resource_id  = %s.vm_%s.id

  tags = {
    Project        = "Meteor"
    MeteorRange    = %q
    MeteorSnapshot = %q
  }
}
`, snap.SafeID, fmt.Sprintf("%s-%s", domName, snap.Name), vmType, safeNode, ws.RangeID, snap.Name)
		}
	}

	b.WriteString("\noutput \"meteor_vms\" {\n  value = {\n")
	for _, domName := range vmKeys {
		rec := ws.VMs[domName]
		vmType := "azurerm_linux_virtual_machine"
		if isWindowsSpec(rec.Spec) {
			vmType = "azurerm_windows_virtual_machine"
		}
		fmt.Fprintf(&b, "    %q = %s.vm_%s.id\n", domName, vmType, sanitizeHCLIdent(rec.Spec.Node.ID))
	}
	b.WriteString("  }\n}\n\noutput \"meteor_networks\" {\n  value = {\n")
	for _, netKey := range netNames {
		fullNet := NetworkName(ws.RangeID, netKey)
		fmt.Fprintf(&b, "    %q = azurerm_subnet.net_%s.id\n", fullNet, sanitizeHCLIdent(netKey))
	}
	b.WriteString("  }\n}\n")

	return b.String(), nil
}

// hclQuote quotes a string literal for HCL and escapes ${ and %{ template interpolation sequences.
func hclQuote(s string) string {
	escaped := strings.NewReplacer(
		"${", "$${",
		"%{", "%%{",
	).Replace(s)
	return strconv.Quote(escaped)
}

func (a *OpenTofuAdapter) resolveCloudImage(image, fallback string) string {
	key := strings.TrimSpace(image)
	if mapped, ok := a.imageMap[key]; ok && mapped != "" {
		return mapped
	}
	if a.defaultImage != "" {
		return a.defaultImage
	}
	if key != "" {
		return key
	}
	return fallback
}

func buildCloudInitYAML(spec ports.VMSpec) string {
	return fmt.Sprintf("#cloud-config\nhostname: %s\nmanage_etc_hosts: true\n", spec.Node.ID)
}

func buildCloudInitBase64(spec ports.VMSpec) string {
	return base64.StdEncoding.EncodeToString([]byte(buildCloudInitYAML(spec)))
}

func mapAWSInstanceType(vcpu, ramMB int) string {
	switch {
	case vcpu <= 2 && ramMB <= 2048:
		return "t3.small"
	case vcpu <= 2 && ramMB <= 4096:
		return "t3.medium"
	case vcpu <= 2 && ramMB <= 8192:
		return "t3.large"
	case vcpu <= 4 && ramMB <= 16384:
		return "t3.xlarge"
	default:
		return "t3.2xlarge"
	}
}

func mapAzureVMSize(vcpu, ramMB int) string {
	switch {
	case vcpu <= 2 && ramMB <= 4096:
		return "Standard_B2s"
	case vcpu <= 2 && ramMB <= 8192:
		return "Standard_B2ms"
	case vcpu <= 4 && ramMB <= 16384:
		return "Standard_D4s_v5"
	default:
		return "Standard_D8s_v5"
	}
}

func normalizeAWSState(powerState string) string {
	if strings.EqualFold(powerState, "stopped") {
		return "stopped"
	}
	return "running"
}

func defaultEgressLabel(egress string) string {
	if strings.TrimSpace(egress) == "" {
		return "deny"
	}
	return strings.TrimSpace(egress)
}

func sortedNetworkKeys(m map[string]domain.Network) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedVMKeys(m map[string]tofuVMRecord) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func findSnapRecord(snaps []tofuSnapRecord, name string) (tofuSnapRecord, bool) {
	for _, s := range snaps {
		if s.Name == name {
			return s, true
		}
	}
	return tofuSnapRecord{}, false
}

func sanitizeHCLIdent(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "res"
	}
	if out[0] >= '0' && out[0] <= '9' {
		return "r_" + out
	}
	return out
}

func sanitizeGCPName(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 62 {
		out = strings.TrimRight(out[:62], "-")
	}
	if out == "" {
		return "meteor-res"
	}
	return out
}

func sanitizeGCPLabel(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "-_")
	if len(out) > 63 {
		out = out[:63]
	}
	if out == "" {
		return "meteor"
	}
	return out
}

func isCloudVMResourceType(t string) bool {
	switch t {
	case "aws_instance", "google_compute_instance", "azurerm_linux_virtual_machine", "azurerm_windows_virtual_machine":
		return true
	default:
		return false
	}
}

func isCloudNetworkResourceType(t string) bool {
	switch t {
	case "aws_subnet", "google_compute_subnetwork", "azurerm_subnet":
		return true
	default:
		return false
	}
}

func extractTofuResourceName(values map[string]any) string {
	if name := extractStringField(values, "name"); name != "" {
		return name
	}
	if name := extractTofuTag(values, "Name"); name != "" {
		return name
	}
	return ""
}

func extractTofuTag(values map[string]any, key string) string {
	for _, mapField := range []string{"tags", "tags_all", "labels"} {
		if raw, ok := values[mapField]; ok {
			if m, ok := raw.(map[string]any); ok {
				if v, exists := m[key]; exists {
					if s, ok := v.(string); ok {
						return strings.TrimSpace(s)
					}
				}
			}
		}
	}
	return ""
}

func extractStringField(values map[string]any, key string) string {
	if raw, ok := values[key]; ok {
		if s, ok := raw.(string); ok {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func extractTofuVMState(resType string, values map[string]any) string {
	switch resType {
	case "aws_instance":
		if st := extractStringField(values, "instance_state"); st != "" {
			return strings.ToLower(st)
		}
	case "google_compute_instance":
		st := strings.ToUpper(extractStringField(values, "current_status"))
		if st == "" {
			st = strings.ToUpper(extractStringField(values, "desired_status"))
		}
		switch st {
		case "RUNNING":
			return "running"
		case "TERMINATED", "STOPPED":
			return "stopped"
		}
	case "azurerm_linux_virtual_machine", "azurerm_windows_virtual_machine":
		if st := extractTofuTag(values, "MeteorPowerState"); st != "" {
			return strings.ToLower(st)
		}
	}
	return ""
}
