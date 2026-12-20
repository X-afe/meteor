// SPDX-License-Identifier: MPL-2.0

package hypervisor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/engine"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

const (
	defaultVMwareRequestTimeout   = 30 * time.Second
	defaultVMwareStopPollInterval = 500 * time.Millisecond
	defaultVMwareStopTimeout      = 2 * time.Minute
	vmwareSessionHeader           = "vmware-api-session-id"
)

var (
	_ ports.HypervisorPort       = (*VMwareAdapter)(nil)
	_ engine.HypervisorInspector = (*VMwareAdapter)(nil)
)

// VMwareConfig configures the VMware vSphere/ESXi Automation REST API adapter.
type VMwareConfig struct {
	Endpoint           string        `yaml:"endpoint" json:"endpoint"`
	Username           string        `yaml:"username" json:"username"`
	Password           string        `yaml:"password" json:"password"`
	Datacenter         string        `yaml:"datacenter" json:"datacenter"`
	Cluster            string        `yaml:"cluster" json:"cluster"`
	ResourcePool       string        `yaml:"resource_pool" json:"resource_pool"`
	Folder             string        `yaml:"folder" json:"folder"`
	Datastore          string        `yaml:"datastore" json:"datastore"`
	DistributedSwitch  string        `yaml:"distributed_switch" json:"distributed_switch"`
	CACertPEM          []byte        `yaml:"-" json:"-"`
	CACertPath         string        `yaml:"ca_cert_path" json:"ca_cert_path"`
	InsecureSkipVerify bool          `yaml:"insecure_skip_verify" json:"insecure_skip_verify"`
	RequestTimeout     time.Duration `yaml:"request_timeout" json:"request_timeout"`
	StopPollInterval   time.Duration `yaml:"stop_poll_interval" json:"stop_poll_interval"`
	StopTimeout        time.Duration `yaml:"stop_timeout" json:"stop_timeout"`
	HTTPClient         *http.Client  `yaml:"-" json:"-"`
}

// VMwareAdapter implements ports.HypervisorPort and engine.HypervisorInspector over the vSphere REST API.
type VMwareAdapter struct {
	endpoint          string
	username          string
	password          string
	datacenter        string
	cluster           string
	resourcePool      string
	folder            string
	datastore         string
	distributedSwitch string
	stopPollInterval  time.Duration
	stopTimeout       time.Duration
	httpClient        *http.Client

	mu        sync.Mutex
	sessionID string
	netIDs    map[string]string
}

type vmwareAPIError struct {
	StatusCode int
	Method     string
	Path       string
	Body       string
}

func (e *vmwareAPIError) Error() string {
	return fmt.Sprintf("vmware API %s %s returned HTTP %d: %s", e.Method, e.Path, e.StatusCode, e.Body)
}

type vmwareNetworkSummary struct {
	Network string `json:"network"`
	Name    string `json:"name"`
	Type    string `json:"type"`
}

type vmwareNetworkCreateRequest struct {
	Name              string `json:"name"`
	Type              string `json:"type"`
	Datacenter        string `json:"datacenter,omitempty"`
	DistributedSwitch string `json:"distributed_switch,omitempty"`
	VLANID            int    `json:"vlan_id,omitempty"`
	CIDR              string `json:"cidr,omitempty"`
	Egress            string `json:"egress,omitempty"`
	Management        bool   `json:"management,omitempty"`
	Description       string `json:"description,omitempty"`
}

type vmwareVMSummary struct {
	VM           string `json:"vm"`
	Name         string `json:"name"`
	PowerState   string `json:"power_state"`
	CPUCount     int    `json:"cpu_count"`
	MemorySizeMB uint64 `json:"memory_size_MiB"`
}

type vmwareVMCreateSpec struct {
	Name      string               `json:"name"`
	GuestOS   string               `json:"guest_OS"`
	Placement vmwareVMPlacement    `json:"placement"`
	CPU       vmwareVMCPUConfig    `json:"cpu"`
	Memory    vmwareVMMemoryConfig `json:"memory"`
	Boot      *vmwareVMBootConfig  `json:"boot,omitempty"`
	Disks     []vmwareVMDiskSpec   `json:"disks,omitempty"`
	CDROMs    []vmwareVMCDROMSpec  `json:"cdroms,omitempty"`
	NICs      []vmwareVMNICSpec    `json:"nics,omitempty"`
	TPM       *vmwareVMTPMConfig   `json:"tpm,omitempty"`
	Metadata  map[string]string    `json:"metadata,omitempty"`
}

type vmwareVMPlacement struct {
	Folder       string `json:"folder,omitempty"`
	Datastore    string `json:"datastore,omitempty"`
	Cluster      string `json:"cluster,omitempty"`
	ResourcePool string `json:"resource_pool,omitempty"`
}

type vmwareVMCPUConfig struct {
	Count int `json:"count"`
}

type vmwareVMMemoryConfig struct {
	SizeMiB int `json:"size_MiB"`
}

type vmwareVMBootConfig struct {
	Type string `json:"type"`
}

type vmwareVMDiskSpec struct {
	Type    string              `json:"type"`
	NewVMDK *vmwareVMNewVMDK    `json:"new_vmdk,omitempty"`
	Backing *vmwareVMDiskSource `json:"backing,omitempty"`
}

type vmwareVMNewVMDK struct {
	Name     string `json:"name,omitempty"`
	Capacity int64  `json:"capacity,omitempty"`
}

type vmwareVMDiskSource struct {
	Type     string `json:"type"`
	VMDKFile string `json:"vmdk_file,omitempty"`
}

type vmwareVMCDROMSpec struct {
	Type           string               `json:"type"`
	StartConnected bool                 `json:"start_connected"`
	AllowGuestCtrl bool                 `json:"allow_guest_control"`
	Backing        vmwareVMCDROMBacking `json:"backing"`
}

type vmwareVMCDROMBacking struct {
	Type    string `json:"type"`
	ISOFile string `json:"iso_file"`
}

type vmwareVMNICSpec struct {
	Type           string             `json:"type"`
	MACType        string             `json:"mac_type"`
	MACAddress     string             `json:"mac_address"`
	StartConnected bool               `json:"start_connected"`
	Backing        vmwareVMNICBacking `json:"backing"`
}

type vmwareVMNICBacking struct {
	Type    string `json:"type"`
	Network string `json:"network"`
}

type vmwareVMTPMConfig struct {
	Enabled bool `json:"enabled"`
}

type vmwarePowerInfo struct {
	State string `json:"state"`
}

type vmwareCPUInfo struct {
	Count        int     `json:"count"`
	CoresPerSock int     `json:"cores_per_socket"`
	UsagePct     float64 `json:"usage_pct"`
	UptimeSec    uint64  `json:"uptime_sec"`
}

type vmwareMemoryInfo struct {
	SizeMiB     uint64 `json:"size_MiB"`
	ConsumedMiB uint64 `json:"consumed_MiB"`
}

type vmwareSnapshotCreateRequest struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Memory      bool   `json:"memory"`
	Quiesce     bool   `json:"quiesce"`
}

type vmwareSnapshotSummary struct {
	Snapshot    string `json:"snapshot"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

// NewVMwareAdapter validates cfg and constructs a VMware vSphere Automation REST API adapter.
func NewVMwareAdapter(cfg VMwareConfig) (*VMwareAdapter, error) {
	endpoint := strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	if endpoint == "" {
		return nil, fmt.Errorf("hypervisor/vmware: endpoint must not be empty")
	}
	parsedURL, err := url.Parse(endpoint)
	if err != nil || parsedURL.Scheme == "" || parsedURL.Host == "" {
		return nil, fmt.Errorf("hypervisor/vmware: invalid endpoint %q", cfg.Endpoint)
	}
	if strings.TrimSpace(cfg.Username) == "" {
		return nil, fmt.Errorf("hypervisor/vmware: username must not be empty")
	}
	if cfg.Password == "" {
		return nil, fmt.Errorf("hypervisor/vmware: password must not be empty")
	}

	reqTimeout := cfg.RequestTimeout
	if reqTimeout <= 0 {
		reqTimeout = defaultVMwareRequestTimeout
	}
	pollInterval := cfg.StopPollInterval
	if pollInterval <= 0 {
		pollInterval = defaultVMwareStopPollInterval
	}
	stopTimeout := cfg.StopTimeout
	if stopTimeout <= 0 {
		stopTimeout = defaultVMwareStopTimeout
	}

	client := cfg.HTTPClient
	if client == nil {
		tlsCfg, tlsErr := buildTLSConfig(cfg.CACertPEM, cfg.CACertPath, cfg.InsecureSkipVerify)
		if tlsErr != nil {
			return nil, fmt.Errorf("hypervisor/vmware: %w", tlsErr)
		}
		client = &http.Client{
			Timeout: reqTimeout,
			Transport: &http.Transport{
				TLSClientConfig: tlsCfg,
			},
		}
	}

	return &VMwareAdapter{
		endpoint:          endpoint,
		username:          strings.TrimSpace(cfg.Username),
		password:          cfg.Password,
		datacenter:        strings.TrimSpace(cfg.Datacenter),
		cluster:           strings.TrimSpace(cfg.Cluster),
		resourcePool:      strings.TrimSpace(cfg.ResourcePool),
		folder:            strings.TrimSpace(cfg.Folder),
		datastore:         strings.TrimSpace(cfg.Datastore),
		distributedSwitch: strings.TrimSpace(cfg.DistributedSwitch),
		stopPollInterval:  pollInterval,
		stopTimeout:       stopTimeout,
		httpClient:        client,
		netIDs:            make(map[string]string),
	}, nil
}

// Authenticate explicitly acquires a vSphere REST API session via POST /api/session.
func (a *VMwareAdapter) Authenticate(ctx context.Context) error {
	a.mu.Lock()
	a.sessionID = ""
	a.mu.Unlock()
	_, err := a.ensureSession(ctx, "")
	return err
}

// Close terminates any active vSphere API session (DELETE /api/session) and releases HTTP connections.
func (a *VMwareAdapter) Close() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	sid := a.sessionID
	a.sessionID = ""
	a.mu.Unlock()

	var closeErr error
	if sid != "" && a.httpClient != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodDelete, a.endpoint+"/api/session", nil)
		if err != nil {
			closeErr = fmt.Errorf("hypervisor/vmware: build session delete request: %w", err)
		} else {
			req.Header.Set(vmwareSessionHeader, sid)
			resp, doErr := a.httpClient.Do(req)
			if doErr != nil {
				closeErr = fmt.Errorf("hypervisor/vmware: delete session: %w", doErr)
			} else {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode < 200 || resp.StatusCode >= 300 {
					closeErr = fmt.Errorf("hypervisor/vmware: delete session returned HTTP %d", resp.StatusCode)
				}
			}
		}
	}

	if a.httpClient != nil {
		a.httpClient.CloseIdleConnections()
	}
	return closeErr
}

func (a *VMwareAdapter) ensureSession(ctx context.Context, failedSessionID string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.sessionID != "" && (failedSessionID == "" || a.sessionID != failedSessionID) {
		return a.sessionID, nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.endpoint+"/api/session", nil)
	if err != nil {
		return "", fmt.Errorf("hypervisor/vmware: build session request: %w", err)
	}
	req.SetBasicAuth(a.username, a.password)
	req.Header.Set("Accept", "application/json")

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("hypervisor/vmware: acquire session: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("hypervisor/vmware: read session response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", &vmwareAPIError{
			StatusCode: resp.StatusCode,
			Method:     http.MethodPost,
			Path:       "/api/session",
			Body:       strings.TrimSpace(string(raw)),
		}
	}

	token, err := decodeVMwareString(raw)
	if err != nil || token == "" {
		return "", fmt.Errorf("hypervisor/vmware: invalid session token response")
	}
	a.sessionID = token
	return token, nil
}

// CreateNetwork creates an isolated vCenter distributed portgroup with VLAN and egress metadata.
func (a *VMwareAdapter) CreateNetwork(ctx context.Context, rangeID string, net domain.Network) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(rangeID) == "" {
		return fmt.Errorf("hypervisor/vmware: rangeID must not be empty")
	}
	if strings.TrimSpace(net.Name) == "" {
		return fmt.Errorf("hypervisor/vmware: network name must not be empty")
	}
	prefix, err := netip.ParsePrefix(net.CIDR)
	if err != nil {
		return fmt.Errorf("hypervisor/vmware: invalid CIDR %q for network %q: %w", net.CIDR, net.Name, err)
	}
	if !prefix.Addr().Is4() {
		return fmt.Errorf("hypervisor/vmware: network %q CIDR %q must be IPv4", net.Name, net.CIDR)
	}

	fullName := NetworkName(rangeID, net.Name)
	egress := strings.TrimSpace(net.Egress)
	if egress == "" {
		egress = "deny"
	}

	payload := vmwareNetworkCreateRequest{
		Name:              fullName,
		Type:              "DISTRIBUTED_PORTGROUP",
		Datacenter:        a.datacenter,
		DistributedSwitch: a.distributedSwitch,
		VLANID:            net.VLANID,
		CIDR:              net.CIDR,
		Egress:            egress,
		Management:        net.Management,
		Description:       fmt.Sprintf("Project=Meteor range=%s segment=%s vlan=%d egress=%s", rangeID, net.Name, net.VLANID, egress),
	}

	raw, err := a.doJSON(ctx, http.MethodPost, "/api/vcenter/network", payload)
	if err != nil {
		return fmt.Errorf("hypervisor/vmware: create network %q: %w", fullName, err)
	}

	netID, _ := decodeVMwareString(raw)
	if netID == "" {
		var summary vmwareNetworkSummary
		if json.Unmarshal(raw, &summary) == nil && summary.Network != "" {
			netID = summary.Network
		}
	}
	if netID != "" {
		a.mu.Lock()
		a.netIDs[fullName] = netID
		a.mu.Unlock()
	}
	return nil
}

// DestroyNetwork deletes a vCenter network/portgroup associated with rangeID and networkName.
func (a *VMwareAdapter) DestroyNetwork(ctx context.Context, rangeID string, networkName string) error {
	return a.DestroyNetworkByName(ctx, NetworkName(rangeID, networkName))
}

// DestroyNetworkByName deletes an orphaned METEOR-managed vCenter network/portgroup by its full name.
func (a *VMwareAdapter) DestroyNetworkByName(ctx context.Context, fullName string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	trimmed := strings.TrimSpace(fullName)
	if trimmed == "" {
		return fmt.Errorf("hypervisor/vmware: network full name must not be empty")
	}
	netID, err := a.resolveNetworkID(ctx, trimmed)
	if err != nil {
		return err
	}

	path := fmt.Sprintf("/api/vcenter/network/%s", url.PathEscape(netID))
	if _, err := a.doJSON(ctx, http.MethodDelete, path, nil); err != nil {
		return fmt.Errorf("hypervisor/vmware: delete network %q (%s): %w", trimmed, netID, err)
	}

	a.mu.Lock()
	delete(a.netIDs, trimmed)
	a.mu.Unlock()
	return nil
}

// ListNetworks lists all METEOR-managed vCenter networks ("meteor-" prefix).
func (a *VMwareAdapter) ListNetworks(ctx context.Context) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	nets, err := a.listAllNetworks(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0)
	for _, n := range nets {
		if strings.HasPrefix(n.Name, "meteor-") {
			out = append(out, n.Name)
		}
	}
	sort.Strings(out)
	return out, nil
}

// ListManagedNetworks implements engine.HypervisorInspector.
func (a *VMwareAdapter) ListManagedNetworks(ctx context.Context) ([]string, error) {
	return a.ListNetworks(ctx)
}

// CreateVM creates a VM on vCenter with deterministic NIC MACs, distributed portgroup bindings,
// boot firmware, CPU/memory sizing, and optional cloud-init/seed ISO CD-ROMs.
func (a *VMwareAdapter) CreateVM(ctx context.Context, spec ports.VMSpec) (domain.VMHandle, error) {
	if err := ctx.Err(); err != nil {
		return domain.VMHandle{}, err
	}
	if strings.TrimSpace(spec.RangeID) == "" {
		return domain.VMHandle{}, fmt.Errorf("hypervisor/vmware: VMSpec.RangeID must not be empty")
	}
	if strings.TrimSpace(spec.Node.ID) == "" {
		return domain.VMHandle{}, fmt.Errorf("hypervisor/vmware: VMSpec.Node.ID must not be empty")
	}
	if spec.Node.VCPU < 1 {
		return domain.VMHandle{}, fmt.Errorf("hypervisor/vmware: node %q vcpu must be >= 1", spec.Node.ID)
	}
	if spec.Node.RAMMB < 256 {
		return domain.VMHandle{}, fmt.Errorf("hypervisor/vmware: node %q ram_mb must be >= 256", spec.Node.ID)
	}

	domName := DomainName(spec.RangeID, spec.Node.ID)
	isWin := isWindowsSpec(spec)

	guestOS := "UBUNTU_64"
	bootType := "BIOS"
	if isWin {
		guestOS = "WINDOWS_9_SERVER_64"
		bootType = "EFI"
	} else if strings.Contains(strings.ToLower(spec.Node.Image), "debian") {
		guestOS = "DEBIAN_12_64"
	} else if strings.Contains(strings.ToLower(spec.Node.Image), "rocky") || strings.Contains(strings.ToLower(spec.Node.Image), "rhel") {
		guestOS = "RHEL_9_64"
	}

	nics := make([]vmwareVMNICSpec, 0, len(spec.Node.Interfaces))
	for idx, nic := range spec.Node.Interfaces {
		fullNet := NetworkName(spec.RangeID, nic.Network)
		netID, err := a.resolveNetworkID(ctx, fullNet)
		if err != nil {
			return domain.VMHandle{}, fmt.Errorf("hypervisor/vmware: resolve network %q for node %q: %w", fullNet, spec.Node.ID, err)
		}
		nics = append(nics, vmwareVMNICSpec{
			Type:           "VMXNET3",
			MACType:        "MANUAL",
			MACAddress:     domain.DeterministicMAC(spec.RangeID, spec.Node.ID, idx),
			StartConnected: true,
			Backing: vmwareVMNICBacking{
				Type:    "DISTRIBUTED_PORTGROUP",
				Network: netID,
			},
		})
	}

	disks := []vmwareVMDiskSpec{
		{
			Type: "SCSI",
			NewVMDK: &vmwareVMNewVMDK{
				Name:     domName + "-boot",
				Capacity: 32 * 1024 * 1024 * 1024,
			},
		},
	}
	if strings.TrimSpace(spec.OverlayQCOW2) != "" && strings.HasSuffix(strings.ToLower(spec.OverlayQCOW2), ".vmdk") {
		disks = []vmwareVMDiskSpec{
			{
				Type: "SCSI",
				Backing: &vmwareVMDiskSource{
					Type:     "VMDK_FILE",
					VMDKFile: spec.OverlayQCOW2,
				},
			},
		}
	}

	var cdroms []vmwareVMCDROMSpec
	if seed := strings.TrimSpace(spec.SeedISOPath); seed != "" {
		cdroms = append(cdroms, vmwareVMCDROMSpec{
			Type:           "SATA",
			StartConnected: true,
			AllowGuestCtrl: true,
			Backing: vmwareVMCDROMBacking{
				Type:    "ISO_FILE",
				ISOFile: seed,
			},
		})
	}
	if isWin && strings.TrimSpace(spec.VirtIOISOPath) != "" {
		cdroms = append(cdroms, vmwareVMCDROMSpec{
			Type:           "SATA",
			StartConnected: true,
			AllowGuestCtrl: true,
			Backing: vmwareVMCDROMBacking{
				Type:    "ISO_FILE",
				ISOFile: strings.TrimSpace(spec.VirtIOISOPath),
			},
		})
	}

	reqBody := vmwareVMCreateSpec{
		Name:    domName,
		GuestOS: guestOS,
		Placement: vmwareVMPlacement{
			Folder:       a.folder,
			Datastore:    a.datastore,
			Cluster:      a.cluster,
			ResourcePool: a.resourcePool,
		},
		CPU:    vmwareVMCPUConfig{Count: spec.Node.VCPU},
		Memory: vmwareVMMemoryConfig{SizeMiB: spec.Node.RAMMB},
		Boot:   &vmwareVMBootConfig{Type: bootType},
		Disks:  disks,
		CDROMs: cdroms,
		NICs:   nics,
		Metadata: map[string]string{
			"Project":     "Meteor",
			"MeteorRange": spec.RangeID,
			"MeteorNode":  spec.Node.ID,
		},
	}
	if spec.EnableTPM || spec.Node.TPM {
		reqBody.TPM = &vmwareVMTPMConfig{Enabled: true}
	}

	raw, err := a.doJSON(ctx, http.MethodPost, "/api/vcenter/vm", reqBody)
	if err != nil {
		return domain.VMHandle{}, fmt.Errorf("hypervisor/vmware: create VM %q: %w", domName, err)
	}
	vmID, err := decodeVMwareString(raw)
	if err != nil || vmID == "" {
		return domain.VMHandle{}, fmt.Errorf("hypervisor/vmware: decode created VM ID for %q: invalid response", domName)
	}

	return domain.VMHandle{
		ID:     vmID,
		Name:   domName,
		NodeID: spec.Node.ID,
	}, nil
}

// StartVM powers on a vCenter VM if it is not already POWERED_ON.
func (a *VMwareAdapter) StartVM(ctx context.Context, vmID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	moid, err := a.resolveVMID(ctx, vmID)
	if err != nil {
		return err
	}

	power, err := a.getPowerState(ctx, moid)
	if err != nil {
		return err
	}
	if strings.EqualFold(power.State, "POWERED_ON") {
		return nil
	}

	path := fmt.Sprintf("/api/vcenter/vm/%s/power?action=start", url.PathEscape(moid))
	if _, err := a.doJSON(ctx, http.MethodPost, path, nil); err != nil {
		return fmt.Errorf("hypervisor/vmware: start VM %q: %w", moid, err)
	}
	return nil
}

// StopVM initiates guest OS shutdown (falling back to hard power-off if guest tools are unavailable)
// and polls /power until the VM reaches POWERED_OFF.
func (a *VMwareAdapter) StopVM(ctx context.Context, vmID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	moid, err := a.resolveVMID(ctx, vmID)
	if err != nil {
		return err
	}

	power, err := a.getPowerState(ctx, moid)
	if err != nil {
		return err
	}
	if strings.EqualFold(power.State, "POWERED_OFF") {
		return nil
	}

	guestPath := fmt.Sprintf("/api/vcenter/vm/%s/guest/power?action=shutdown", url.PathEscape(moid))
	if _, err := a.doJSON(ctx, http.MethodPost, guestPath, nil); err != nil {
		var apiErr *vmwareAPIError
		if errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusBadRequest || apiErr.StatusCode == http.StatusNotFound || apiErr.StatusCode == http.StatusServiceUnavailable) {
			stopPath := fmt.Sprintf("/api/vcenter/vm/%s/power?action=stop", url.PathEscape(moid))
			if _, stopErr := a.doJSON(ctx, http.MethodPost, stopPath, nil); stopErr != nil {
				return fmt.Errorf("hypervisor/vmware: fallback power stop VM %q: %w", moid, stopErr)
			}
		} else {
			return fmt.Errorf("hypervisor/vmware: shutdown VM %q: %w", moid, err)
		}
	}

	return a.waitPowerOff(ctx, moid)
}

// DestroyVM powers off (if needed) and deletes a vCenter VM.
func (a *VMwareAdapter) DestroyVM(ctx context.Context, vmID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	moid, err := a.resolveVMID(ctx, vmID)
	if err != nil {
		return err
	}

	if power, err := a.getPowerState(ctx, moid); err == nil && !strings.EqualFold(power.State, "POWERED_OFF") {
		stopPath := fmt.Sprintf("/api/vcenter/vm/%s/power?action=stop", url.PathEscape(moid))
		if _, stopErr := a.doJSON(ctx, http.MethodPost, stopPath, nil); stopErr != nil {
			return fmt.Errorf("hypervisor/vmware: stop VM %q before destroy: %w", moid, stopErr)
		}
		if waitErr := a.waitPowerOff(ctx, moid); waitErr != nil {
			return waitErr
		}
	}

	delPath := fmt.Sprintf("/api/vcenter/vm/%s", url.PathEscape(moid))
	if _, err := a.doJSON(ctx, http.MethodDelete, delPath, nil); err != nil {
		return fmt.Errorf("hypervisor/vmware: delete VM %q: %w", moid, err)
	}
	return nil
}

// ListVMs returns all METEOR-managed VMs ("meteor-" prefix) in vCenter.
func (a *VMwareAdapter) ListVMs(ctx context.Context) ([]domain.VMHandle, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	vms, err := a.listAllVMs(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]domain.VMHandle, 0)
	for _, vm := range vms {
		if strings.HasPrefix(vm.Name, "meteor-") {
			out = append(out, domain.VMHandle{
				ID:   vm.VM,
				Name: vm.Name,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ListManagedDomains implements engine.HypervisorInspector.
func (a *VMwareAdapter) ListManagedDomains(ctx context.Context) ([]domain.VMHandle, error) {
	return a.ListVMs(ctx)
}

// SnapshotCreate takes a named vCenter VM snapshot.
func (a *VMwareAdapter) SnapshotCreate(ctx context.Context, vmID string, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	snapName := strings.TrimSpace(name)
	if snapName == "" {
		return fmt.Errorf("hypervisor/vmware: snapshot name must not be empty")
	}
	moid, err := a.resolveVMID(ctx, vmID)
	if err != nil {
		return err
	}

	payload := vmwareSnapshotCreateRequest{
		Name:        snapName,
		Description: "METEOR managed snapshot",
		Memory:      false,
		Quiesce:     false,
	}
	path := fmt.Sprintf("/api/vcenter/vm/%s/snapshots", url.PathEscape(moid))
	if _, err := a.doJSON(ctx, http.MethodPost, path, payload); err != nil {
		return fmt.Errorf("hypervisor/vmware: create snapshot %q for VM %q: %w", snapName, moid, err)
	}
	return nil
}

// SnapshotRevert reverts a vCenter VM to the named snapshot.
func (a *VMwareAdapter) SnapshotRevert(ctx context.Context, vmID string, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	snapName := strings.TrimSpace(name)
	if snapName == "" {
		return fmt.Errorf("hypervisor/vmware: snapshot name must not be empty")
	}
	moid, err := a.resolveVMID(ctx, vmID)
	if err != nil {
		return err
	}

	listPath := fmt.Sprintf("/api/vcenter/vm/%s/snapshots", url.PathEscape(moid))
	raw, err := a.doJSON(ctx, http.MethodGet, listPath, nil)
	if err != nil {
		return fmt.Errorf("hypervisor/vmware: list snapshots for VM %q: %w", moid, err)
	}
	snaps, err := decodeVMwareSlice[vmwareSnapshotSummary](raw)
	if err != nil {
		return fmt.Errorf("hypervisor/vmware: decode snapshots for VM %q: %w", moid, err)
	}

	snapID := ""
	for _, s := range snaps {
		if s.Name == snapName || s.Snapshot == snapName {
			snapID = s.Snapshot
			break
		}
	}
	if snapID == "" {
		return fmt.Errorf("hypervisor/vmware: snapshot %q not found on VM %q", snapName, moid)
	}

	revertPath := fmt.Sprintf("/api/vcenter/vm/%s/snapshots/%s?action=revert", url.PathEscape(moid), url.PathEscape(snapID))
	if _, err := a.doJSON(ctx, http.MethodPost, revertPath, nil); err != nil {
		return fmt.Errorf("hypervisor/vmware: revert snapshot %q (%s) on VM %q: %w", snapName, snapID, moid, err)
	}
	return nil
}

// GetMetrics queries VM power state, CPU configuration/usage, and memory sizing from vCenter.
func (a *VMwareAdapter) GetMetrics(ctx context.Context, vmID string) (domain.VMMetrics, error) {
	if err := ctx.Err(); err != nil {
		return domain.VMMetrics{}, err
	}
	moid, err := a.resolveVMID(ctx, vmID)
	if err != nil {
		return domain.VMMetrics{}, err
	}

	power, err := a.getPowerState(ctx, moid)
	if err != nil {
		return domain.VMMetrics{}, err
	}

	cpuRaw, err := a.doJSON(ctx, http.MethodGet, fmt.Sprintf("/api/vcenter/vm/%s/hardware/cpu", url.PathEscape(moid)), nil)
	if err != nil {
		return domain.VMMetrics{}, fmt.Errorf("hypervisor/vmware: get CPU info for VM %q: %w", moid, err)
	}
	var cpuInfo vmwareCPUInfo
	if err := decodeVMwareObject(cpuRaw, &cpuInfo); err != nil {
		return domain.VMMetrics{}, fmt.Errorf("hypervisor/vmware: decode CPU info for VM %q: %w", moid, err)
	}

	memRaw, err := a.doJSON(ctx, http.MethodGet, fmt.Sprintf("/api/vcenter/vm/%s/hardware/memory", url.PathEscape(moid)), nil)
	if err != nil {
		return domain.VMMetrics{}, fmt.Errorf("hypervisor/vmware: get memory info for VM %q: %w", moid, err)
	}
	var memInfo vmwareMemoryInfo
	if err := decodeVMwareObject(memRaw, &memInfo); err != nil {
		return domain.VMMetrics{}, fmt.Errorf("hypervisor/vmware: decode memory info for VM %q: %w", moid, err)
	}

	memMB := memInfo.ConsumedMiB
	if memMB == 0 {
		memMB = memInfo.SizeMiB
	}

	return domain.VMMetrics{
		VMID:      moid,
		State:     mapVMwarePowerState(power.State),
		CPUPct:    cpuInfo.UsagePct,
		MemoryMB:  memMB,
		UptimeSec: cpuInfo.UptimeSec,
	}, nil
}

func (a *VMwareAdapter) getPowerState(ctx context.Context, moid string) (vmwarePowerInfo, error) {
	raw, err := a.doJSON(ctx, http.MethodGet, fmt.Sprintf("/api/vcenter/vm/%s/power", url.PathEscape(moid)), nil)
	if err != nil {
		return vmwarePowerInfo{}, fmt.Errorf("hypervisor/vmware: get power state for VM %q: %w", moid, err)
	}
	var info vmwarePowerInfo
	if err := decodeVMwareObject(raw, &info); err != nil {
		return vmwarePowerInfo{}, fmt.Errorf("hypervisor/vmware: decode power state for VM %q: %w", moid, err)
	}
	return info, nil
}

func (a *VMwareAdapter) waitPowerOff(ctx context.Context, moid string) error {
	waitCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		waitCtx, cancel = context.WithTimeout(ctx, a.stopTimeout)
		defer cancel()
	}

	for {
		power, err := a.getPowerState(waitCtx, moid)
		if err != nil {
			return err
		}
		if strings.EqualFold(power.State, "POWERED_OFF") {
			return nil
		}

		timer := time.NewTimer(a.stopPollInterval)
		select {
		case <-waitCtx.Done():
			timer.Stop()
			return fmt.Errorf("hypervisor/vmware: timed out waiting for VM %q to reach POWERED_OFF (last state=%s): %w", moid, power.State, waitCtx.Err())
		case <-timer.C:
		}
	}
}

func (a *VMwareAdapter) listAllNetworks(ctx context.Context) ([]vmwareNetworkSummary, error) {
	raw, err := a.doJSON(ctx, http.MethodGet, "/api/vcenter/network", nil)
	if err != nil {
		return nil, fmt.Errorf("hypervisor/vmware: list networks: %w", err)
	}
	nets, err := decodeVMwareSlice[vmwareNetworkSummary](raw)
	if err != nil {
		return nil, fmt.Errorf("hypervisor/vmware: decode networks: %w", err)
	}
	return nets, nil
}

func (a *VMwareAdapter) listAllVMs(ctx context.Context) ([]vmwareVMSummary, error) {
	raw, err := a.doJSON(ctx, http.MethodGet, "/api/vcenter/vm", nil)
	if err != nil {
		return nil, fmt.Errorf("hypervisor/vmware: list VMs: %w", err)
	}
	vms, err := decodeVMwareSlice[vmwareVMSummary](raw)
	if err != nil {
		return nil, fmt.Errorf("hypervisor/vmware: decode VMs: %w", err)
	}
	return vms, nil
}

func (a *VMwareAdapter) resolveNetworkID(ctx context.Context, fullName string) (string, error) {
	a.mu.Lock()
	if id, ok := a.netIDs[fullName]; ok && id != "" {
		a.mu.Unlock()
		return id, nil
	}
	a.mu.Unlock()

	nets, err := a.listAllNetworks(ctx)
	if err != nil {
		return "", err
	}
	for _, n := range nets {
		if n.Name == fullName || n.Network == fullName {
			a.mu.Lock()
			a.netIDs[fullName] = n.Network
			a.mu.Unlock()
			return n.Network, nil
		}
	}
	return "", fmt.Errorf("hypervisor/vmware: network %q not found", fullName)
}

func (a *VMwareAdapter) resolveVMID(ctx context.Context, vmID string) (string, error) {
	trimmed := strings.TrimSpace(vmID)
	if trimmed == "" {
		return "", fmt.Errorf("hypervisor/vmware: vmID must not be empty")
	}
	if !strings.HasPrefix(trimmed, "meteor-") {
		return trimmed, nil
	}
	vms, err := a.listAllVMs(ctx)
	if err != nil {
		return "", err
	}
	for _, vm := range vms {
		if vm.Name == trimmed || vm.VM == trimmed {
			return vm.VM, nil
		}
	}
	return "", fmt.Errorf("hypervisor/vmware: VM %q not found", trimmed)
}

func (a *VMwareAdapter) doJSON(ctx context.Context, method, apiPath string, payload any) ([]byte, error) {
	var bodyBytes []byte
	if payload != nil {
		var err error
		bodyBytes, err = json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("marshal request %s %s: %w", method, apiPath, err)
		}
	}

	failedSessionID := ""
	for attempt := 0; attempt < 2; attempt++ {
		sessionID, err := a.ensureSession(ctx, failedSessionID)
		if err != nil {
			return nil, err
		}

		var bodyReader io.Reader
		if len(bodyBytes) > 0 {
			bodyReader = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequestWithContext(ctx, method, a.endpoint+apiPath, bodyReader)
		if err != nil {
			return nil, fmt.Errorf("build request %s %s: %w", method, apiPath, err)
		}
		req.Header.Set(vmwareSessionHeader, sessionID)
		req.Header.Set("Accept", "application/json")
		if len(bodyBytes) > 0 {
			req.Header.Set("Content-Type", "application/json")
		}

		resp, err := a.httpClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("http %s %s: %w", method, apiPath, err)
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read response %s %s: %w", method, apiPath, readErr)
		}

		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			failedSessionID = sessionID
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, &vmwareAPIError{
				StatusCode: resp.StatusCode,
				Method:     method,
				Path:       apiPath,
				Body:       strings.TrimSpace(string(raw)),
			}
		}
		return raw, nil
	}

	return nil, fmt.Errorf("hypervisor/vmware: %s %s failed after session refresh", method, apiPath)
}

func decodeVMwareString(raw []byte) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		return s, nil
	}
	var wrapped struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(trimmed, &wrapped); err == nil && wrapped.Value != "" {
		return wrapped.Value, nil
	}
	return "", fmt.Errorf("unexpected string payload %q", string(trimmed))
}

func decodeVMwareSlice[T any](raw []byte) ([]T, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	var list []T
	if err := json.Unmarshal(trimmed, &list); err == nil {
		return list, nil
	}
	var wrapped struct {
		Value []T `json:"value"`
	}
	if err := json.Unmarshal(trimmed, &wrapped); err != nil {
		return nil, err
	}
	return wrapped.Value, nil
}

func decodeVMwareObject[T any](raw []byte, out *T) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	var env struct {
		Value json.RawMessage `json:"value"`
	}
	if err := json.Unmarshal(trimmed, &env); err == nil && len(env.Value) > 0 && string(env.Value) != "null" {
		return json.Unmarshal(env.Value, out)
	}
	return json.Unmarshal(trimmed, out)
}

func mapVMwarePowerState(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "POWERED_ON":
		return "running"
	case "POWERED_OFF":
		return "stopped"
	case "SUSPENDED":
		return "suspended"
	default:
		if trimmed := strings.ToLower(strings.TrimSpace(s)); trimmed != "" {
			return trimmed
		}
		return "unknown"
	}
}
