// SPDX-License-Identifier: MPL-2.0

package hypervisor

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/engine"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

const (
	defaultProxmoxStorage          = "local-lvm"
	defaultProxmoxISOStorage       = "local"
	defaultProxmoxBridge           = "vmbr0"
	defaultProxmoxVMIDMin          = 9000
	defaultProxmoxVMIDMax          = 9999
	defaultProxmoxRequestTimeout   = 30 * time.Second
	defaultProxmoxTaskPollInterval = 500 * time.Millisecond
	defaultProxmoxTaskTimeout      = 5 * time.Minute
)

var (
	_ ports.HypervisorPort       = (*ProxmoxAdapter)(nil)
	_ engine.HypervisorInspector = (*ProxmoxAdapter)(nil)
)

// ProxmoxConfig configures the Proxmox VE REST API (/api2/json) hypervisor adapter.
type ProxmoxConfig struct {
	Endpoint           string         `yaml:"endpoint" json:"endpoint"`
	Node               string         `yaml:"node" json:"node"`
	User               string         `yaml:"user" json:"user"`
	TokenID            string         `yaml:"token_id" json:"token_id"`
	TokenSecret        string         `yaml:"token_secret" json:"token_secret"`
	Storage            string         `yaml:"storage" json:"storage"`
	ISOStorage         string         `yaml:"iso_storage" json:"iso_storage"`
	SDNZone            string         `yaml:"sdn_zone" json:"sdn_zone"`
	DefaultBridge      string         `yaml:"default_bridge" json:"default_bridge"`
	TemplateVMIDs      map[string]int `yaml:"template_vmids" json:"template_vmids"`
	VMIDMin            int            `yaml:"vmid_min" json:"vmid_min"`
	VMIDMax            int            `yaml:"vmid_max" json:"vmid_max"`
	CACertPEM          []byte         `yaml:"-" json:"-"`
	CACertPath         string         `yaml:"ca_cert_path" json:"ca_cert_path"`
	InsecureSkipVerify bool           `yaml:"insecure_skip_verify" json:"insecure_skip_verify"`
	RequestTimeout     time.Duration  `yaml:"request_timeout" json:"request_timeout"`
	TaskPollInterval   time.Duration  `yaml:"task_poll_interval" json:"task_poll_interval"`
	TaskTimeout        time.Duration  `yaml:"task_timeout" json:"task_timeout"`
	HTTPClient         *http.Client   `yaml:"-" json:"-"`
}

type proxmoxNetMeta struct {
	FullName   string
	Bridge     string
	VNet       string
	CIDR       string
	VLANID     int
	Management bool
	Egress     string
}

// ProxmoxAdapter implements ports.HypervisorPort and engine.HypervisorInspector over Proxmox VE REST API.
type ProxmoxAdapter struct {
	endpoint         string
	node             string
	authHeader       string
	storage          string
	isoStorage       string
	sdnZone          string
	defaultBridge    string
	templateVMIDs    map[string]int
	vmidMin          int
	vmidMax          int
	taskPollInterval time.Duration
	taskTimeout      time.Duration
	httpClient       *http.Client

	mu            sync.RWMutex
	nets          map[string]proxmoxNetMeta
	reservedVMIDs map[int]struct{}
}

type proxmoxEnvelope[T any] struct {
	Data    T                 `json:"data"`
	Errors  map[string]string `json:"errors,omitempty"`
	Message string            `json:"message,omitempty"`
}

type proxmoxTaskStatus struct {
	Status     string `json:"status"`
	ExitStatus string `json:"exitstatus"`
	Type       string `json:"type"`
	UPID       string `json:"upid"`
}

type proxmoxVMListItem struct {
	VMID   int    `json:"vmid"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Tags   string `json:"tags"`
}

type proxmoxVMStatus struct {
	VMID      int     `json:"vmid"`
	Name      string  `json:"name"`
	Status    string  `json:"status"`
	CPU       float64 `json:"cpu"`
	CPUs      int     `json:"cpus"`
	Mem       uint64  `json:"mem"`
	MaxMem    uint64  `json:"maxmem"`
	DiskRead  uint64  `json:"diskread"`
	DiskWrite uint64  `json:"diskwrite"`
	NetIn     uint64  `json:"netin"`
	NetOut    uint64  `json:"netout"`
	Uptime    uint64  `json:"uptime"`
}

type proxmoxNodeNetItem struct {
	Iface    string `json:"iface"`
	Type     string `json:"type"`
	CIDR     string `json:"cidr"`
	Comments string `json:"comments"`
}

type proxmoxSDNVNet struct {
	VNet  string `json:"vnet"`
	Zone  string `json:"zone"`
	Alias string `json:"alias"`
	Tag   int    `json:"tag"`
}

type proxmoxSDNSubnet struct {
	ID     string `json:"id"`
	Subnet string `json:"subnet"`
	CIDR   string `json:"cidr"`
}

// NewProxmoxAdapter validates cfg and constructs a Proxmox VE REST API adapter.
func NewProxmoxAdapter(cfg ProxmoxConfig) (*ProxmoxAdapter, error) {
	endpoint := strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	if endpoint == "" {
		return nil, fmt.Errorf("hypervisor/proxmox: endpoint must not be empty")
	}
	parsedURL, err := url.Parse(endpoint)
	if err != nil || parsedURL.Scheme == "" || parsedURL.Host == "" {
		return nil, fmt.Errorf("hypervisor/proxmox: invalid endpoint %q", cfg.Endpoint)
	}
	node := strings.TrimSpace(cfg.Node)
	if node == "" {
		return nil, fmt.Errorf("hypervisor/proxmox: node must not be empty")
	}
	authHeader, err := formatProxmoxAuthHeader(cfg.User, cfg.TokenID, cfg.TokenSecret)
	if err != nil {
		return nil, err
	}

	storage := strings.TrimSpace(cfg.Storage)
	if storage == "" {
		storage = defaultProxmoxStorage
	}
	isoStorage := strings.TrimSpace(cfg.ISOStorage)
	if isoStorage == "" {
		isoStorage = defaultProxmoxISOStorage
	}
	defaultBridge := strings.TrimSpace(cfg.DefaultBridge)
	if defaultBridge == "" {
		defaultBridge = defaultProxmoxBridge
	}
	vmidMin := cfg.VMIDMin
	if vmidMin <= 0 {
		vmidMin = defaultProxmoxVMIDMin
	}
	vmidMax := cfg.VMIDMax
	if vmidMax <= 0 {
		vmidMax = defaultProxmoxVMIDMax
	}
	if vmidMin > vmidMax {
		return nil, fmt.Errorf("hypervisor/proxmox: vmid_min (%d) must be <= vmid_max (%d)", vmidMin, vmidMax)
	}

	reqTimeout := cfg.RequestTimeout
	if reqTimeout <= 0 {
		reqTimeout = defaultProxmoxRequestTimeout
	}
	pollInterval := cfg.TaskPollInterval
	if pollInterval <= 0 {
		pollInterval = defaultProxmoxTaskPollInterval
	}
	taskTimeout := cfg.TaskTimeout
	if taskTimeout <= 0 {
		taskTimeout = defaultProxmoxTaskTimeout
	}

	client := cfg.HTTPClient
	if client == nil {
		tlsCfg, tlsErr := buildTLSConfig(cfg.CACertPEM, cfg.CACertPath, cfg.InsecureSkipVerify)
		if tlsErr != nil {
			return nil, fmt.Errorf("hypervisor/proxmox: %w", tlsErr)
		}
		client = &http.Client{
			Timeout: reqTimeout,
			Transport: &http.Transport{
				TLSClientConfig: tlsCfg,
			},
		}
	}

	templates := make(map[string]int, len(cfg.TemplateVMIDs))
	for k, v := range cfg.TemplateVMIDs {
		templates[strings.TrimSpace(k)] = v
	}

	return &ProxmoxAdapter{
		endpoint:         endpoint,
		node:             node,
		authHeader:       authHeader,
		storage:          storage,
		isoStorage:       isoStorage,
		sdnZone:          strings.TrimSpace(cfg.SDNZone),
		defaultBridge:    defaultBridge,
		templateVMIDs:    templates,
		vmidMin:          vmidMin,
		vmidMax:          vmidMax,
		taskPollInterval: pollInterval,
		taskTimeout:      taskTimeout,
		httpClient:       client,
		nets:             make(map[string]proxmoxNetMeta),
		reservedVMIDs:    make(map[int]struct{}),
	}, nil
}

func formatProxmoxAuthHeader(user, tokenID, tokenSecret string) (string, error) {
	u := strings.TrimSpace(user)
	tid := strings.TrimSpace(tokenID)
	sec := strings.TrimSpace(tokenSecret)
	if tid == "" {
		return "", fmt.Errorf("hypervisor/proxmox: token_id must not be empty")
	}
	if sec == "" {
		return "", fmt.Errorf("hypervisor/proxmox: token_secret must not be empty")
	}
	if strings.Contains(tid, "!") {
		return fmt.Sprintf("PVEAPIToken=%s=%s", tid, sec), nil
	}
	if u == "" {
		return "", fmt.Errorf("hypervisor/proxmox: user must not be empty when token_id does not include user!token")
	}
	return fmt.Sprintf("PVEAPIToken=%s!%s=%s", u, tid, sec), nil
}

// Close releases idle HTTP transport connections held by the Proxmox adapter.
func (a *ProxmoxAdapter) Close() error {
	if a != nil && a.httpClient != nil {
		a.httpClient.CloseIdleConnections()
	}
	return nil
}

// CreateNetwork creates an isolated Proxmox SDN VNet (when SDNZone is configured) or node Linux bridge
// with deterministic naming, CIDR addressing, and optional 802.1Q VLAN tagging.
func (a *ProxmoxAdapter) CreateNetwork(ctx context.Context, rangeID string, net domain.Network) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(rangeID) == "" {
		return fmt.Errorf("hypervisor/proxmox: rangeID must not be empty")
	}
	if strings.TrimSpace(net.Name) == "" {
		return fmt.Errorf("hypervisor/proxmox: network name must not be empty")
	}
	prefix, err := netip.ParsePrefix(net.CIDR)
	if err != nil {
		return fmt.Errorf("hypervisor/proxmox: invalid CIDR %q for network %q: %w", net.CIDR, net.Name, err)
	}
	if !prefix.Addr().Is4() {
		return fmt.Errorf("hypervisor/proxmox: network %q CIDR %q must be IPv4", net.Name, net.CIDR)
	}
	gw := prefix.Masked().Addr().Next()
	if !prefix.Contains(gw) {
		return fmt.Errorf("hypervisor/proxmox: CIDR %q for network %q is too small for a gateway IP", net.CIDR, net.Name)
	}

	fullName := NetworkName(rangeID, net.Name)
	egress := strings.TrimSpace(net.Egress)
	if egress == "" {
		egress = "deny"
	}

	if a.sdnZone != "" {
		vnetID := proxmoxVNetID(rangeID, net.Name)
		form := url.Values{
			"vnet":  {vnetID},
			"zone":  {a.sdnZone},
			"alias": {fullName},
		}
		if net.VLANID > 0 {
			form.Set("tag", strconv.Itoa(net.VLANID))
		}
		if err := a.doForm(ctx, http.MethodPost, "/api2/json/cluster/sdn/vnets", form, nil); err != nil {
			return fmt.Errorf("hypervisor/proxmox: create SDN vnet %q (%s): %w", fullName, vnetID, err)
		}

		subForm := url.Values{
			"subnet":  {net.CIDR},
			"type":    {"subnet"},
			"gateway": {gw.String()},
		}
		if strings.EqualFold(egress, "allow") || strings.EqualFold(egress, "nat") {
			subForm.Set("snat", "1")
		}
		subPath := fmt.Sprintf("/api2/json/cluster/sdn/vnets/%s/subnets", url.PathEscape(vnetID))
		if err := a.doForm(ctx, http.MethodPost, subPath, subForm, nil); err != nil {
			_ = a.doRequest(ctx, http.MethodDelete, fmt.Sprintf("/api2/json/cluster/sdn/vnets/%s", url.PathEscape(vnetID)), nil, nil)
			return fmt.Errorf("hypervisor/proxmox: create SDN subnet %q on vnet %q: %w", net.CIDR, vnetID, err)
		}

		rollbackSDN := func() {
			var subnets []proxmoxSDNSubnet
			if err := a.doRequest(ctx, http.MethodGet, subPath, nil, &subnets); err == nil {
				for _, sub := range subnets {
					id := strings.TrimSpace(sub.ID)
					if id == "" {
						id = strings.TrimSpace(sub.Subnet)
					}
					if id != "" {
						_ = a.doRequest(ctx, http.MethodDelete, fmt.Sprintf("%s/%s", subPath, url.PathEscape(id)), nil, nil)
					}
				}
			}
			_ = a.doRequest(ctx, http.MethodDelete, fmt.Sprintf("/api2/json/cluster/sdn/vnets/%s", url.PathEscape(vnetID)), nil, nil)
			var rbUPID string
			if rbErr := a.doForm(ctx, http.MethodPut, "/api2/json/cluster/sdn", nil, &rbUPID); rbErr == nil {
				_ = a.waitUPID(ctx, rbUPID)
			}
		}

		var upid string
		if err := a.doForm(ctx, http.MethodPut, "/api2/json/cluster/sdn", nil, &upid); err != nil {
			rollbackSDN()
			return fmt.Errorf("hypervisor/proxmox: reload cluster SDN for %q: %w", fullName, err)
		}
		if err := a.waitUPID(ctx, upid); err != nil {
			rollbackSDN()
			return fmt.Errorf("hypervisor/proxmox: wait cluster SDN reload for %q: %w", fullName, err)
		}

		a.mu.Lock()
		a.nets[fullName] = proxmoxNetMeta{
			FullName:   fullName,
			Bridge:     vnetID,
			VNet:       vnetID,
			CIDR:       net.CIDR,
			VLANID:     net.VLANID,
			Management: net.Management,
			Egress:     egress,
		}
		a.mu.Unlock()
		return nil
	}

	bridgeName := BridgeName(rangeID, net.Name)
	comment := fmt.Sprintf("meteor:%s range=%s segment=%s vlan=%d egress=%s", fullName, rangeID, net.Name, net.VLANID, egress)
	form := url.Values{
		"iface":     {bridgeName},
		"type":      {"bridge"},
		"cidr":      {fmt.Sprintf("%s/%d", gw.String(), prefix.Bits())},
		"autostart": {"1"},
		"comments":  {comment},
	}
	if net.VLANID > 0 {
		form.Set("bridge_vlan_aware", "1")
	}

	netEndpoint := fmt.Sprintf("/api2/json/nodes/%s/network", url.PathEscape(a.node))
	if err := a.doForm(ctx, http.MethodPost, netEndpoint, form, nil); err != nil {
		return fmt.Errorf("hypervisor/proxmox: create bridge %q (%s): %w", fullName, bridgeName, err)
	}

	var upid string
	if err := a.doForm(ctx, http.MethodPut, netEndpoint, nil, &upid); err != nil {
		_ = a.doRequest(ctx, http.MethodDelete, fmt.Sprintf("%s/%s", netEndpoint, url.PathEscape(bridgeName)), nil, nil)
		return fmt.Errorf("hypervisor/proxmox: reload node network for %q: %w", fullName, err)
	}
	if err := a.waitUPID(ctx, upid); err != nil {
		_ = a.doRequest(ctx, http.MethodDelete, fmt.Sprintf("%s/%s", netEndpoint, url.PathEscape(bridgeName)), nil, nil)
		return fmt.Errorf("hypervisor/proxmox: wait node network reload for %q: %w", fullName, err)
	}

	a.mu.Lock()
	a.nets[fullName] = proxmoxNetMeta{
		FullName:   fullName,
		Bridge:     bridgeName,
		CIDR:       net.CIDR,
		VLANID:     net.VLANID,
		Management: net.Management,
		Egress:     egress,
	}
	a.mu.Unlock()
	return nil
}

// DestroyNetwork removes the Proxmox SDN VNet or node Linux bridge for a range network.
func (a *ProxmoxAdapter) DestroyNetwork(ctx context.Context, rangeID string, networkName string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	fullName := NetworkName(rangeID, networkName)

	if a.sdnZone != "" {
		return a.destroySDNVNet(ctx, fullName, proxmoxVNetID(rangeID, networkName))
	}
	return a.destroyNodeBridge(ctx, fullName, BridgeName(rangeID, networkName))
}

// DestroyNetworkByName removes an orphaned METEOR-managed Proxmox SDN VNet or node Linux bridge
// identified by its full managed name (e.g. "meteor-<range>-<network>").
func (a *ProxmoxAdapter) DestroyNetworkByName(ctx context.Context, fullName string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	trimmed := strings.TrimSpace(fullName)
	if trimmed == "" {
		return fmt.Errorf("hypervisor/proxmox: network full name must not be empty")
	}

	if a.sdnZone != "" {
		var vnets []proxmoxSDNVNet
		if err := a.doRequest(ctx, http.MethodGet, "/api2/json/cluster/sdn/vnets", nil, &vnets); err != nil {
			return fmt.Errorf("hypervisor/proxmox: list SDN vnets for delete %q: %w", trimmed, err)
		}
		for _, v := range vnets {
			if v.Alias == trimmed || v.VNet == trimmed {
				return a.destroySDNVNet(ctx, trimmed, v.VNet)
			}
		}
		return fmt.Errorf("hypervisor/proxmox: SDN vnet %q not found", trimmed)
	}

	var items []proxmoxNodeNetItem
	netEndpoint := fmt.Sprintf("/api2/json/nodes/%s/network", url.PathEscape(a.node))
	if err := a.doRequest(ctx, http.MethodGet, netEndpoint, nil, &items); err != nil {
		return fmt.Errorf("hypervisor/proxmox: list node networks for delete %q: %w", trimmed, err)
	}
	for _, item := range items {
		if parseProxmoxMeteorNetworkComment(item.Comments) == trimmed || item.Iface == trimmed {
			return a.destroyNodeBridge(ctx, trimmed, item.Iface)
		}
	}
	return fmt.Errorf("hypervisor/proxmox: node bridge %q not found", trimmed)
}

func (a *ProxmoxAdapter) destroySDNVNet(ctx context.Context, fullName, vnetID string) error {
	subPath := fmt.Sprintf("/api2/json/cluster/sdn/vnets/%s/subnets", url.PathEscape(vnetID))
	var subnets []proxmoxSDNSubnet
	if err := a.doRequest(ctx, http.MethodGet, subPath, nil, &subnets); err == nil {
		for _, sub := range subnets {
			id := strings.TrimSpace(sub.ID)
			if id == "" {
				id = strings.TrimSpace(sub.Subnet)
			}
			if id != "" {
				_ = a.doRequest(ctx, http.MethodDelete, fmt.Sprintf("%s/%s", subPath, url.PathEscape(id)), nil, nil)
			}
		}
	}
	vnetPath := fmt.Sprintf("/api2/json/cluster/sdn/vnets/%s", url.PathEscape(vnetID))
	if err := a.doRequest(ctx, http.MethodDelete, vnetPath, nil, nil); err != nil {
		return fmt.Errorf("hypervisor/proxmox: delete SDN vnet %q (%s): %w", fullName, vnetID, err)
	}
	var upid string
	if err := a.doForm(ctx, http.MethodPut, "/api2/json/cluster/sdn", nil, &upid); err != nil {
		return fmt.Errorf("hypervisor/proxmox: reload cluster SDN after deleting %q: %w", fullName, err)
	}
	if err := a.waitUPID(ctx, upid); err != nil {
		return fmt.Errorf("hypervisor/proxmox: wait SDN reload after deleting %q: %w", fullName, err)
	}
	a.mu.Lock()
	delete(a.nets, fullName)
	a.mu.Unlock()
	return nil
}

func (a *ProxmoxAdapter) destroyNodeBridge(ctx context.Context, fullName, bridgeName string) error {
	netEndpoint := fmt.Sprintf("/api2/json/nodes/%s/network", url.PathEscape(a.node))
	if err := a.doRequest(ctx, http.MethodDelete, fmt.Sprintf("%s/%s", netEndpoint, url.PathEscape(bridgeName)), nil, nil); err != nil {
		return fmt.Errorf("hypervisor/proxmox: delete bridge %q (%s): %w", fullName, bridgeName, err)
	}
	var upid string
	if err := a.doForm(ctx, http.MethodPut, netEndpoint, nil, &upid); err != nil {
		return fmt.Errorf("hypervisor/proxmox: reload node network after deleting %q: %w", fullName, err)
	}
	if err := a.waitUPID(ctx, upid); err != nil {
		return fmt.Errorf("hypervisor/proxmox: wait node network reload after deleting %q: %w", fullName, err)
	}

	a.mu.Lock()
	delete(a.nets, fullName)
	a.mu.Unlock()
	return nil
}

// ListNetworks returns all METEOR-managed Proxmox SDN VNets or node bridges.
func (a *ProxmoxAdapter) ListNetworks(ctx context.Context) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var out []string
	if a.sdnZone != "" {
		var vnets []proxmoxSDNVNet
		if err := a.doRequest(ctx, http.MethodGet, "/api2/json/cluster/sdn/vnets", nil, &vnets); err != nil {
			return nil, fmt.Errorf("hypervisor/proxmox: list SDN vnets: %w", err)
		}
		for _, v := range vnets {
			if strings.HasPrefix(v.Alias, "meteor-") {
				out = append(out, v.Alias)
			} else if strings.HasPrefix(v.VNet, "meteor-") {
				out = append(out, v.VNet)
			}
		}
		sort.Strings(out)
		return out, nil
	}

	var items []proxmoxNodeNetItem
	netEndpoint := fmt.Sprintf("/api2/json/nodes/%s/network", url.PathEscape(a.node))
	if err := a.doRequest(ctx, http.MethodGet, netEndpoint, nil, &items); err != nil {
		return nil, fmt.Errorf("hypervisor/proxmox: list node networks: %w", err)
	}
	for _, item := range items {
		if name := parseProxmoxMeteorNetworkComment(item.Comments); name != "" {
			out = append(out, name)
		} else if strings.HasPrefix(item.Iface, "meteor-") {
			out = append(out, item.Iface)
		}
	}
	sort.Strings(out)
	return out, nil
}

// ListManagedNetworks implements engine.HypervisorInspector.
func (a *ProxmoxAdapter) ListManagedNetworks(ctx context.Context) ([]string, error) {
	return a.ListNetworks(ctx)
}

// CreateVM provisions a QEMU VM on Proxmox (cloning from a configured template VMID or creating directly),
// attaches virtio network interfaces, cloud-init/seed ISO, and applies default-deny firewall rules when requested.
func (a *ProxmoxAdapter) CreateVM(ctx context.Context, spec ports.VMSpec) (domain.VMHandle, error) {
	if err := ctx.Err(); err != nil {
		return domain.VMHandle{}, err
	}
	if strings.TrimSpace(spec.RangeID) == "" {
		return domain.VMHandle{}, fmt.Errorf("hypervisor/proxmox: VMSpec.RangeID must not be empty")
	}
	if strings.TrimSpace(spec.Node.ID) == "" {
		return domain.VMHandle{}, fmt.Errorf("hypervisor/proxmox: VMSpec.Node.ID must not be empty")
	}
	if spec.Node.VCPU < 1 {
		return domain.VMHandle{}, fmt.Errorf("hypervisor/proxmox: node %q vcpu must be >= 1", spec.Node.ID)
	}
	if spec.Node.RAMMB < 256 {
		return domain.VMHandle{}, fmt.Errorf("hypervisor/proxmox: node %q ram_mb must be >= 256", spec.Node.ID)
	}

	domName := DomainName(spec.RangeID, spec.Node.ID)
	vmid, releaseVMID, err := a.allocateVMID(ctx, domName)
	if err != nil {
		return domain.VMHandle{}, err
	}
	defer releaseVMID()

	configForm := a.buildVMConfigForm(spec, domName)
	qemuBase := fmt.Sprintf("/api2/json/nodes/%s/qemu", url.PathEscape(a.node))

	if tmplID, ok := a.lookupTemplateVMID(spec.Node.Image); ok {
		cloneForm := url.Values{
			"newid":       {strconv.Itoa(vmid)},
			"name":        {domName},
			"full":        {"1"},
			"storage":     {a.storage},
			"description": {fmt.Sprintf("Project=Meteor range=%s node=%s", spec.RangeID, spec.Node.ID)},
		}
		var cloneUPID string
		clonePath := fmt.Sprintf("%s/%d/clone", qemuBase, tmplID)
		if err := a.doForm(ctx, http.MethodPost, clonePath, cloneForm, &cloneUPID); err != nil {
			return domain.VMHandle{}, fmt.Errorf("hypervisor/proxmox: clone template %d for %q: %w", tmplID, domName, err)
		}
		if err := a.waitUPID(ctx, cloneUPID); err != nil {
			return domain.VMHandle{}, fmt.Errorf("hypervisor/proxmox: wait clone template %d for %q: %w", tmplID, domName, err)
		}

		configPath := fmt.Sprintf("%s/%d/config", qemuBase, vmid)
		var cfgUPID string
		if err := a.doForm(ctx, http.MethodPut, configPath, configForm, &cfgUPID); err != nil {
			_ = a.forceDeleteVM(ctx, vmid)
			return domain.VMHandle{}, fmt.Errorf("hypervisor/proxmox: configure cloned VM %q (%d): %w", domName, vmid, err)
		}
		if err := a.waitUPID(ctx, cfgUPID); err != nil {
			_ = a.forceDeleteVM(ctx, vmid)
			return domain.VMHandle{}, fmt.Errorf("hypervisor/proxmox: wait configure cloned VM %q (%d): %w", domName, vmid, err)
		}
	} else {
		configForm.Set("vmid", strconv.Itoa(vmid))
		configForm.Set("scsihw", "virtio-scsi-single")
		diskSpec := fmt.Sprintf("%s:32,format=qcow2", a.storage)
		if strings.TrimSpace(spec.OverlayQCOW2) != "" && strings.Contains(spec.OverlayQCOW2, ":") {
			diskSpec = strings.TrimSpace(spec.OverlayQCOW2)
		}
		configForm.Set("scsi0", diskSpec)
		configForm.Set("boot", "order=scsi0")

		var createUPID string
		if err := a.doForm(ctx, http.MethodPost, qemuBase, configForm, &createUPID); err != nil {
			return domain.VMHandle{}, fmt.Errorf("hypervisor/proxmox: create VM %q (%d): %w", domName, vmid, err)
		}
		if err := a.waitUPID(ctx, createUPID); err != nil {
			_ = a.forceDeleteVM(ctx, vmid)
			return domain.VMHandle{}, fmt.Errorf("hypervisor/proxmox: wait create VM %q (%d): %w", domName, vmid, err)
		}
	}

	if spec.EnforceNWFilter {
		if err := a.configureVMFirewall(ctx, vmid, spec); err != nil {
			_ = a.forceDeleteVM(ctx, vmid)
			return domain.VMHandle{}, fmt.Errorf("hypervisor/proxmox: configure firewall for %q (%d): %w", domName, vmid, err)
		}
	}

	return domain.VMHandle{
		ID:     strconv.Itoa(vmid),
		Name:   domName,
		NodeID: spec.Node.ID,
	}, nil
}

func (a *ProxmoxAdapter) buildVMConfigForm(spec ports.VMSpec, domName string) url.Values {
	isWin := isWindowsSpec(spec)
	osType := "l26"
	if isWin {
		osType = "win11"
	}

	form := url.Values{
		"name":        {domName},
		"cores":       {strconv.Itoa(spec.Node.VCPU)},
		"sockets":     {"1"},
		"memory":      {strconv.Itoa(spec.Node.RAMMB)},
		"ostype":      {osType},
		"agent":       {"1"},
		"tags":        {fmt.Sprintf("meteor;%s", sanitizeProxmoxTag(spec.RangeID))},
		"description": {fmt.Sprintf("Project=Meteor range=%s node=%s", spec.RangeID, spec.Node.ID)},
	}

	if isWin {
		form.Set("bios", "ovmf")
		form.Set("machine", "q35")
		form.Set("efidisk0", fmt.Sprintf("%s:1,efitype=4m,pre-enrolled-keys=1", a.storage))
	}
	if spec.EnableTPM || spec.Node.TPM {
		form.Set("tpmstate0", fmt.Sprintf("%s:1,version=v2.0", a.storage))
	}

	if seed := strings.TrimSpace(spec.SeedISOPath); seed != "" {
		if strings.Contains(seed, ":") {
			form.Set("ide2", fmt.Sprintf("%s,media=cdrom", seed))
		} else {
			form.Set("ide2", fmt.Sprintf("%s:iso/%s,media=cdrom", a.isoStorage, filepath.Base(seed)))
		}
	}
	if isWin {
		if virtio := strings.TrimSpace(spec.VirtIOISOPath); virtio != "" {
			if strings.Contains(virtio, ":") {
				form.Set("ide3", fmt.Sprintf("%s,media=cdrom", virtio))
			} else {
				form.Set("ide3", fmt.Sprintf("%s:iso/%s,media=cdrom", a.isoStorage, filepath.Base(virtio)))
			}
		}
	}

	a.mu.RLock()
	for idx, nic := range spec.Node.Interfaces {
		fullNet := NetworkName(spec.RangeID, nic.Network)
		var bridge string
		vlanTag := 0
		if meta, ok := a.nets[fullNet]; ok {
			bridge = meta.Bridge
			vlanTag = meta.VLANID
		} else if strings.TrimSpace(nic.Network) == "" {
			bridge = a.defaultBridge
		} else if a.sdnZone != "" {
			bridge = proxmoxVNetID(spec.RangeID, nic.Network)
		} else {
			bridge = BridgeName(spec.RangeID, nic.Network)
		}

		mac := domain.DeterministicMAC(spec.RangeID, spec.Node.ID, idx)
		netVal := fmt.Sprintf("virtio=%s,bridge=%s", mac, bridge)
		if vlanTag > 0 && a.sdnZone == "" {
			netVal += fmt.Sprintf(",tag=%d", vlanTag)
		}
		if spec.EnforceNWFilter {
			netVal += ",firewall=1"
		}
		form.Set(fmt.Sprintf("net%d", idx), netVal)
	}
	a.mu.RUnlock()

	return form
}

func (a *ProxmoxAdapter) configureVMFirewall(ctx context.Context, vmid int, spec ports.VMSpec) error {
	fwOptsPath := fmt.Sprintf("/api2/json/nodes/%s/qemu/%d/firewall/options", url.PathEscape(a.node), vmid)
	optsForm := url.Values{
		"enable":     {"1"},
		"policy_in":  {"DROP"},
		"policy_out": {"DROP"},
	}
	if err := a.doForm(ctx, http.MethodPut, fwOptsPath, optsForm, nil); err != nil {
		return fmt.Errorf("set firewall options: %w", err)
	}

	rulesPath := fmt.Sprintf("/api2/json/nodes/%s/qemu/%d/firewall/rules", url.PathEscape(a.node), vmid)
	a.mu.RLock()
	var netMetas []proxmoxNetMeta
	for _, nic := range spec.Node.Interfaces {
		if meta, ok := a.nets[NetworkName(spec.RangeID, nic.Network)]; ok {
			netMetas = append(netMetas, meta)
		}
	}
	a.mu.RUnlock()

	for _, meta := range netMetas {
		if meta.CIDR == "" {
			continue
		}
		// Allow intra-segment VM-to-VM traffic in both directions.
		for _, dir := range []string{"in", "out"} {
			ruleForm := url.Values{
				"type":    {dir},
				"action":  {"ACCEPT"},
				"source":  {meta.CIDR},
				"dest":    {meta.CIDR},
				"enable":  {"1"},
				"comment": {fmt.Sprintf("meteor intra-segment %s", meta.FullName)},
			}
			if err := a.doForm(ctx, http.MethodPost, rulesPath, ruleForm, nil); err != nil {
				return fmt.Errorf("add intra-segment %s rule for %q: %w", dir, meta.FullName, err)
			}
		}
	}
	return nil
}

// StartVM boots a QEMU VM on Proxmox and waits for the start UPID task to complete.
func (a *ProxmoxAdapter) StartVM(ctx context.Context, vmID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	vmid, err := a.resolveVMID(ctx, vmID)
	if err != nil {
		return err
	}

	var upid string
	startPath := fmt.Sprintf("/api2/json/nodes/%s/qemu/%d/status/start", url.PathEscape(a.node), vmid)
	if err := a.doForm(ctx, http.MethodPost, startPath, nil, &upid); err != nil {
		return fmt.Errorf("hypervisor/proxmox: start VM %d: %w", vmid, err)
	}
	return a.waitUPID(ctx, upid)
}

// StopVM sends a graceful ACPI shutdown to a Proxmox QEMU VM and waits for the shutdown task and stopped state.
func (a *ProxmoxAdapter) StopVM(ctx context.Context, vmID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	vmid, err := a.resolveVMID(ctx, vmID)
	if err != nil {
		return err
	}

	status, err := a.getVMStatus(ctx, vmid)
	if err != nil {
		return err
	}
	if strings.EqualFold(status.Status, "stopped") {
		return nil
	}

	var upid string
	shutdownPath := fmt.Sprintf("/api2/json/nodes/%s/qemu/%d/status/shutdown", url.PathEscape(a.node), vmid)
	if err := a.doForm(ctx, http.MethodPost, shutdownPath, nil, &upid); err != nil {
		return fmt.Errorf("hypervisor/proxmox: shutdown VM %d: %w", vmid, err)
	}
	if err := a.waitUPID(ctx, upid); err != nil {
		return fmt.Errorf("hypervisor/proxmox: wait shutdown VM %d: %w", vmid, err)
	}
	return a.waitVMStopped(ctx, vmid)
}

// DestroyVM forcefully stops (if running) and deletes a Proxmox QEMU VM along with unreferenced disks.
func (a *ProxmoxAdapter) DestroyVM(ctx context.Context, vmID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	vmid, err := a.resolveVMID(ctx, vmID)
	if err != nil {
		return err
	}
	return a.forceDeleteVM(ctx, vmid)
}

func (a *ProxmoxAdapter) forceDeleteVM(ctx context.Context, vmid int) error {
	if status, err := a.getVMStatus(ctx, vmid); err == nil && !strings.EqualFold(status.Status, "stopped") {
		var stopUPID string
		stopPath := fmt.Sprintf("/api2/json/nodes/%s/qemu/%d/status/stop", url.PathEscape(a.node), vmid)
		if err := a.doForm(ctx, http.MethodPost, stopPath, nil, &stopUPID); err != nil {
			return fmt.Errorf("hypervisor/proxmox: force stop VM %d: %w", vmid, err)
		}
		if err := a.waitUPID(ctx, stopUPID); err != nil {
			return fmt.Errorf("hypervisor/proxmox: wait force stop VM %d: %w", vmid, err)
		}
	}

	var delUPID string
	delPath := fmt.Sprintf("/api2/json/nodes/%s/qemu/%d?purge=1&destroy-unreferenced-disks=1", url.PathEscape(a.node), vmid)
	if err := a.doRequest(ctx, http.MethodDelete, delPath, nil, &delUPID); err != nil {
		return fmt.Errorf("hypervisor/proxmox: delete VM %d: %w", vmid, err)
	}
	return a.waitUPID(ctx, delUPID)
}

// ListVMs returns all METEOR-managed QEMU VMs on the configured Proxmox node.
func (a *ProxmoxAdapter) ListVMs(ctx context.Context) ([]domain.VMHandle, error) {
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
				ID:   strconv.Itoa(vm.VMID),
				Name: vm.Name,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ListManagedDomains implements engine.HypervisorInspector.
func (a *ProxmoxAdapter) ListManagedDomains(ctx context.Context) ([]domain.VMHandle, error) {
	return a.ListVMs(ctx)
}

// SnapshotCreate takes a named Proxmox QEMU VM snapshot and waits for the UPID task to complete.
func (a *ProxmoxAdapter) SnapshotCreate(ctx context.Context, vmID string, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	snap := strings.TrimSpace(name)
	if snap == "" {
		return fmt.Errorf("hypervisor/proxmox: snapshot name must not be empty")
	}
	vmid, err := a.resolveVMID(ctx, vmID)
	if err != nil {
		return err
	}

	form := url.Values{
		"snapname":    {snap},
		"description": {"METEOR managed snapshot"},
	}
	var upid string
	snapPath := fmt.Sprintf("/api2/json/nodes/%s/qemu/%d/snapshot", url.PathEscape(a.node), vmid)
	if err := a.doForm(ctx, http.MethodPost, snapPath, form, &upid); err != nil {
		return fmt.Errorf("hypervisor/proxmox: create snapshot %q for VM %d: %w", snap, vmid, err)
	}
	return a.waitUPID(ctx, upid)
}

// SnapshotRevert rolls a Proxmox QEMU VM back to a named snapshot and waits for the UPID task to complete.
func (a *ProxmoxAdapter) SnapshotRevert(ctx context.Context, vmID string, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	snap := strings.TrimSpace(name)
	if snap == "" {
		return fmt.Errorf("hypervisor/proxmox: snapshot name must not be empty")
	}
	vmid, err := a.resolveVMID(ctx, vmID)
	if err != nil {
		return err
	}

	var upid string
	rollbackPath := fmt.Sprintf("/api2/json/nodes/%s/qemu/%d/snapshot/%s/rollback", url.PathEscape(a.node), vmid, url.PathEscape(snap))
	if err := a.doForm(ctx, http.MethodPost, rollbackPath, nil, &upid); err != nil {
		return fmt.Errorf("hypervisor/proxmox: revert snapshot %q for VM %d: %w", snap, vmid, err)
	}
	return a.waitUPID(ctx, upid)
}

// GetMetrics queries Proxmox /status/current for live VM state, CPU percentage, memory MB, and uptime.
func (a *ProxmoxAdapter) GetMetrics(ctx context.Context, vmID string) (domain.VMMetrics, error) {
	if err := ctx.Err(); err != nil {
		return domain.VMMetrics{}, err
	}
	vmid, err := a.resolveVMID(ctx, vmID)
	if err != nil {
		return domain.VMMetrics{}, err
	}

	st, err := a.getVMStatus(ctx, vmid)
	if err != nil {
		return domain.VMMetrics{}, err
	}

	cpuPct := st.CPU * 100.0
	if cpuPct < 0 {
		cpuPct = 0
	}
	if cpuPct > 100.0 {
		cpuPct = 100.0
	}

	return domain.VMMetrics{
		VMID:      strconv.Itoa(vmid),
		State:     mapProxmoxState(st.Status),
		CPUPct:    cpuPct,
		MemoryMB:  st.Mem / (1024 * 1024),
		UptimeSec: st.Uptime,
	}, nil
}

func (a *ProxmoxAdapter) getVMStatus(ctx context.Context, vmid int) (proxmoxVMStatus, error) {
	var st proxmoxVMStatus
	statusPath := fmt.Sprintf("/api2/json/nodes/%s/qemu/%d/status/current", url.PathEscape(a.node), vmid)
	if err := a.doRequest(ctx, http.MethodGet, statusPath, nil, &st); err != nil {
		return proxmoxVMStatus{}, fmt.Errorf("hypervisor/proxmox: get status for VM %d: %w", vmid, err)
	}
	return st, nil
}

func (a *ProxmoxAdapter) listAllVMs(ctx context.Context) ([]proxmoxVMListItem, error) {
	var vms []proxmoxVMListItem
	listPath := fmt.Sprintf("/api2/json/nodes/%s/qemu", url.PathEscape(a.node))
	if err := a.doRequest(ctx, http.MethodGet, listPath, nil, &vms); err != nil {
		return nil, fmt.Errorf("hypervisor/proxmox: list VMs on node %q: %w", a.node, err)
	}
	return vms, nil
}

func (a *ProxmoxAdapter) allocateVMID(ctx context.Context, domName string) (int, func(), error) {
	vms, err := a.listAllVMs(ctx)
	if err != nil {
		return 0, nil, err
	}
	used := make(map[int]struct{}, len(vms))
	for _, vm := range vms {
		if vm.Name == domName {
			return 0, nil, fmt.Errorf("hypervisor/proxmox: VM %q already exists with vmid %d", domName, vm.VMID)
		}
		used[vm.VMID] = struct{}{}
	}

	span := a.vmidMax - a.vmidMin + 1
	sum := sha256.Sum256([]byte(domName))
	startOffset := int(binary.BigEndian.Uint32(sum[:4]) % uint32(span))

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.reservedVMIDs == nil {
		a.reservedVMIDs = make(map[int]struct{})
	}
	for i := 0; i < span; i++ {
		candidate := a.vmidMin + ((startOffset + i) % span)
		if _, exists := used[candidate]; exists {
			continue
		}
		if _, reserved := a.reservedVMIDs[candidate]; reserved {
			continue
		}
		a.reservedVMIDs[candidate] = struct{}{}
		release := func() {
			a.mu.Lock()
			delete(a.reservedVMIDs, candidate)
			a.mu.Unlock()
		}
		return candidate, release, nil
	}
	return 0, nil, fmt.Errorf("hypervisor/proxmox: no available VMID in range [%d, %d]", a.vmidMin, a.vmidMax)
}

func (a *ProxmoxAdapter) resolveVMID(ctx context.Context, vmID string) (int, error) {
	trimmed := strings.TrimSpace(vmID)
	if trimmed == "" {
		return 0, fmt.Errorf("hypervisor/proxmox: vmID must not be empty")
	}
	if id, err := strconv.Atoi(trimmed); err == nil && id > 0 {
		return id, nil
	}
	vms, err := a.listAllVMs(ctx)
	if err != nil {
		return 0, err
	}
	for _, vm := range vms {
		if vm.Name == trimmed {
			return vm.VMID, nil
		}
	}
	return 0, fmt.Errorf("hypervisor/proxmox: VM %q not found on node %q", trimmed, a.node)
}

func (a *ProxmoxAdapter) lookupTemplateVMID(image string) (int, bool) {
	if len(a.templateVMIDs) == 0 {
		return 0, false
	}
	key := strings.TrimSpace(image)
	if id, ok := a.templateVMIDs[key]; ok && id > 0 {
		return id, true
	}
	return 0, false
}

func (a *ProxmoxAdapter) waitUPID(ctx context.Context, upid string) error {
	trimmed := strings.TrimSpace(upid)
	if trimmed == "" || !strings.HasPrefix(trimmed, "UPID:") {
		return nil
	}

	waitCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		waitCtx, cancel = context.WithTimeout(ctx, a.taskTimeout)
		defer cancel()
	}

	taskNode := a.node
	if parts := strings.Split(trimmed, ":"); len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
		taskNode = strings.TrimSpace(parts[1])
	}
	statusPath := fmt.Sprintf("/api2/json/nodes/%s/tasks/%s/status", url.PathEscape(taskNode), url.PathEscape(trimmed))
	for {
		var st proxmoxTaskStatus
		if err := a.doRequest(waitCtx, http.MethodGet, statusPath, nil, &st); err != nil {
			return fmt.Errorf("hypervisor/proxmox: poll task %q: %w", trimmed, err)
		}
		if strings.EqualFold(st.Status, "stopped") {
			if st.ExitStatus == "" || strings.EqualFold(st.ExitStatus, "OK") {
				return nil
			}
			return fmt.Errorf("hypervisor/proxmox: task %q failed with exit status %q", trimmed, st.ExitStatus)
		}

		timer := time.NewTimer(a.taskPollInterval)
		select {
		case <-waitCtx.Done():
			timer.Stop()
			return fmt.Errorf("hypervisor/proxmox: timed out waiting for task %q: %w", trimmed, waitCtx.Err())
		case <-timer.C:
		}
	}
}

func (a *ProxmoxAdapter) waitVMStopped(ctx context.Context, vmid int) error {
	waitCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		waitCtx, cancel = context.WithTimeout(ctx, a.taskTimeout)
		defer cancel()
	}

	for {
		st, err := a.getVMStatus(waitCtx, vmid)
		if err != nil {
			return err
		}
		if strings.EqualFold(st.Status, "stopped") {
			return nil
		}
		timer := time.NewTimer(a.taskPollInterval)
		select {
		case <-waitCtx.Done():
			timer.Stop()
			return fmt.Errorf("hypervisor/proxmox: timed out waiting for VM %d to stop (last state=%s): %w", vmid, st.Status, waitCtx.Err())
		case <-timer.C:
		}
	}
}

func (a *ProxmoxAdapter) doForm(ctx context.Context, method, apiPath string, form url.Values, out any) error {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	return a.doRequest(ctx, method, apiPath, body, out)
}

func (a *ProxmoxAdapter) doRequest(ctx context.Context, method, apiPath string, body io.Reader, out any) error {
	reqURL := a.endpoint + apiPath
	req, err := http.NewRequestWithContext(ctx, method, reqURL, body)
	if err != nil {
		return fmt.Errorf("build request %s %s: %w", method, apiPath, err)
	}
	req.Header.Set("Authorization", a.authHeader)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("http %s %s: %w", method, apiPath, err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("read response %s %s: %w", method, apiPath, err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("proxmox API %s %s returned HTTP %d: %s", method, apiPath, resp.StatusCode, formatProxmoxErrorBody(raw))
	}

	if out == nil || len(raw) == 0 {
		return nil
	}

	var env proxmoxEnvelope[json.RawMessage]
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("decode proxmox response envelope for %s %s: %w", method, apiPath, err)
	}
	if len(env.Data) == 0 || string(env.Data) == "null" {
		return nil
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return fmt.Errorf("decode proxmox response data for %s %s: %w", method, apiPath, err)
	}
	return nil
}

func formatProxmoxErrorBody(raw []byte) string {
	var env proxmoxEnvelope[any]
	if err := json.Unmarshal(raw, &env); err == nil {
		var parts []string
		if strings.TrimSpace(env.Message) != "" {
			parts = append(parts, strings.TrimSpace(env.Message))
		}
		if len(env.Errors) > 0 {
			keys := make([]string, 0, len(env.Errors))
			for k := range env.Errors {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				parts = append(parts, fmt.Sprintf("%s=%s", k, env.Errors[k]))
			}
		}
		if len(parts) > 0 {
			return strings.Join(parts, "; ")
		}
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return "empty error body"
	}
	return trimmed
}

func proxmoxVNetID(rangeID, netName string) string {
	sum := sha256.Sum256([]byte(rangeID + "/" + netName))
	return "mv" + hex.EncodeToString(sum[:3])
}

func sanitizeProxmoxTag(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "range"
	}
	return out
}

func parseProxmoxMeteorNetworkComment(comments string) string {
	for _, line := range strings.Split(comments, "\n") {
		fields := strings.Fields(line)
		for _, f := range fields {
			if strings.HasPrefix(f, "meteor:") {
				name := strings.TrimPrefix(f, "meteor:")
				if strings.HasPrefix(name, "meteor-") {
					return name
				}
			}
		}
	}
	return ""
}

func mapProxmoxState(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "running":
		return "running"
	case "stopped":
		return "stopped"
	case "paused":
		return "paused"
	default:
		if trimmed := strings.ToLower(strings.TrimSpace(s)); trimmed != "" {
			return trimmed
		}
		return "unknown"
	}
}
