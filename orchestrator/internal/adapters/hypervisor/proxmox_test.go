// SPDX-License-Identifier: MPL-2.0

package hypervisor

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/engine"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

type fakeProxmoxServer struct {
	mu                 sync.Mutex
	expectedAuth       string
	node               string
	bridges            map[string]proxmoxNodeNetItem
	vnets              map[string]proxmoxSDNVNet
	vnetSubnets        map[string][]proxmoxSDNSubnet
	vms                map[int]*fakeProxmoxVM
	tasks              map[string]*fakeProxmoxTask
	taskSeq            int
	failFirewallOpts   bool
	failTaskExitStatus string
	sdnReloadCount     int
	netReloadCount     int
	taskNodeOverride   string
	createVMDelay      time.Duration
	polledTaskNodes    []string
}

type fakeProxmoxVM struct {
	VMID       int
	Name       string
	Status     string
	Config     map[string]string
	FWOptions  map[string]string
	FWRules    []map[string]string
	Snapshots  map[string]bool
	RevertedTo string
	StopPolls  int
	CPU        float64
	MemBytes   uint64
	Uptime     uint64
	ClonedFrom int
}

type fakeProxmoxTask struct {
	PollsRemaining int
	ExitStatus     string
}

func newFakeProxmoxServer(node, expectedAuth string) (*fakeProxmoxServer, *httptest.Server, []byte) {
	f := &fakeProxmoxServer{
		expectedAuth: expectedAuth,
		node:         node,
		bridges:      make(map[string]proxmoxNodeNetItem),
		vnets:        make(map[string]proxmoxSDNVNet),
		vnetSubnets:  make(map[string][]proxmoxSDNSubnet),
		vms:          make(map[int]*fakeProxmoxVM),
		tasks:        make(map[string]*fakeProxmoxTask),
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(f.handle))
	caPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: srv.Certificate().Raw,
	})
	return f, srv, caPEM
}

func (f *fakeProxmoxServer) newTaskLocked(polls int) string {
	f.taskSeq++
	ownerNode := f.node
	if f.taskNodeOverride != "" {
		ownerNode = f.taskNodeOverride
	}
	upid := fmt.Sprintf("UPID:%s:00001000:00000001:65000000:qmop:%d:root@pam:", ownerNode, f.taskSeq)
	exitStatus := "OK"
	if f.failTaskExitStatus != "" {
		exitStatus = f.failTaskExitStatus
	}
	f.tasks[upid] = &fakeProxmoxTask{
		PollsRemaining: polls,
		ExitStatus:     exitStatus,
	}
	return upid
}

func writePVEJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
}

func (f *fakeProxmoxServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != f.expectedAuth {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"message": "invalid PVEAPIToken"})
		return
	}

	_ = r.ParseForm()
	p := r.URL.Path

	f.mu.Lock()
	defer f.mu.Unlock()

	// Cluster SDN endpoints
	switch {
	case p == "/api2/json/cluster/sdn/vnets" && r.Method == http.MethodGet:
		var list []proxmoxSDNVNet
		for _, v := range f.vnets {
			list = append(list, v)
		}
		writePVEJSON(w, http.StatusOK, list)
		return

	case p == "/api2/json/cluster/sdn/vnets" && r.Method == http.MethodPost:
		tag, _ := strconv.Atoi(r.Form.Get("tag"))
		v := proxmoxSDNVNet{
			VNet:  r.Form.Get("vnet"),
			Zone:  r.Form.Get("zone"),
			Alias: r.Form.Get("alias"),
			Tag:   tag,
		}
		f.vnets[v.VNet] = v
		writePVEJSON(w, http.StatusOK, nil)
		return

	case strings.HasPrefix(p, "/api2/json/cluster/sdn/vnets/") && strings.HasSuffix(p, "/subnets"):
		vnetID := strings.TrimSuffix(strings.TrimPrefix(p, "/api2/json/cluster/sdn/vnets/"), "/subnets")
		if r.Method == http.MethodPost {
			sub := proxmoxSDNSubnet{
				ID:     fmt.Sprintf("%s-%s", vnetID, strings.ReplaceAll(r.Form.Get("subnet"), "/", "-")),
				Subnet: r.Form.Get("subnet"),
				CIDR:   r.Form.Get("subnet"),
			}
			f.vnetSubnets[vnetID] = append(f.vnetSubnets[vnetID], sub)
			writePVEJSON(w, http.StatusOK, nil)
			return
		}
		if r.Method == http.MethodGet {
			writePVEJSON(w, http.StatusOK, f.vnetSubnets[vnetID])
			return
		}

	case strings.HasPrefix(p, "/api2/json/cluster/sdn/vnets/") && strings.Contains(p, "/subnets/") && r.Method == http.MethodDelete:
		rest := strings.TrimPrefix(p, "/api2/json/cluster/sdn/vnets/")
		parts := strings.SplitN(rest, "/subnets/", 2)
		f.vnetSubnets[parts[0]] = nil
		writePVEJSON(w, http.StatusOK, nil)
		return

	case strings.HasPrefix(p, "/api2/json/cluster/sdn/vnets/") && r.Method == http.MethodDelete:
		vnetID := strings.TrimPrefix(p, "/api2/json/cluster/sdn/vnets/")
		delete(f.vnets, vnetID)
		writePVEJSON(w, http.StatusOK, nil)
		return

	case p == "/api2/json/cluster/sdn" && r.Method == http.MethodPut:
		f.sdnReloadCount++
		writePVEJSON(w, http.StatusOK, f.newTaskLocked(1))
		return
	}

	// Node network endpoints
	nodeNetPrefix := fmt.Sprintf("/api2/json/nodes/%s/network", f.node)
	switch {
	case p == nodeNetPrefix && r.Method == http.MethodGet:
		var list []proxmoxNodeNetItem
		for _, item := range f.bridges {
			list = append(list, item)
		}
		writePVEJSON(w, http.StatusOK, list)
		return

	case p == nodeNetPrefix && r.Method == http.MethodPost:
		item := proxmoxNodeNetItem{
			Iface:    r.Form.Get("iface"),
			Type:     r.Form.Get("type"),
			CIDR:     r.Form.Get("cidr"),
			Comments: r.Form.Get("comments"),
		}
		f.bridges[item.Iface] = item
		writePVEJSON(w, http.StatusOK, nil)
		return

	case p == nodeNetPrefix && r.Method == http.MethodPut:
		f.netReloadCount++
		writePVEJSON(w, http.StatusOK, f.newTaskLocked(1))
		return

	case strings.HasPrefix(p, nodeNetPrefix+"/") && r.Method == http.MethodDelete:
		iface := strings.TrimPrefix(p, nodeNetPrefix+"/")
		if _, ok := f.bridges[iface]; !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "bridge not found"})
			return
		}
		delete(f.bridges, iface)
		writePVEJSON(w, http.StatusOK, nil)
		return
	}

	// Task status polling (any node in cluster)
	if strings.HasPrefix(p, "/api2/json/nodes/") && strings.Contains(p, "/tasks/") && strings.HasSuffix(p, "/status") && r.Method == http.MethodGet {
		rest := strings.TrimPrefix(p, "/api2/json/nodes/")
		parts := strings.SplitN(rest, "/tasks/", 2)
		taskNode := parts[0]
		upid := strings.TrimSuffix(parts[1], "/status")
		f.polledTaskNodes = append(f.polledTaskNodes, taskNode)
		t, ok := f.tasks[upid]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if t.PollsRemaining > 0 {
			t.PollsRemaining--
			writePVEJSON(w, http.StatusOK, proxmoxTaskStatus{Status: "running", UPID: upid})
			return
		}
		writePVEJSON(w, http.StatusOK, proxmoxTaskStatus{Status: "stopped", ExitStatus: t.ExitStatus, UPID: upid})
		return
	}

	// QEMU endpoints
	qemuPrefix := fmt.Sprintf("/api2/json/nodes/%s/qemu", f.node)
	if p == qemuPrefix && r.Method == http.MethodGet {
		var list []proxmoxVMListItem
		for _, vm := range f.vms {
			list = append(list, proxmoxVMListItem{
				VMID:   vm.VMID,
				Name:   vm.Name,
				Status: vm.Status,
			})
		}
		writePVEJSON(w, http.StatusOK, list)
		return
	}

	if p == qemuPrefix && r.Method == http.MethodPost {
		vmid, _ := strconv.Atoi(r.Form.Get("vmid"))
		delay := f.createVMDelay
		if delay > 0 {
			f.mu.Unlock()
			time.Sleep(delay)
			f.mu.Lock()
		}
		if _, dup := f.vms[vmid]; dup {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": fmt.Sprintf("VM %d already exists", vmid)})
			return
		}
		cfg := make(map[string]string)
		for k, vals := range r.Form {
			if len(vals) > 0 {
				cfg[k] = vals[0]
			}
		}
		f.vms[vmid] = &fakeProxmoxVM{
			VMID:      vmid,
			Name:      r.Form.Get("name"),
			Status:    "stopped",
			Config:    cfg,
			FWOptions: make(map[string]string),
			Snapshots: make(map[string]bool),
			CPU:       0.275,
			MemBytes:  2048 * 1024 * 1024,
			Uptime:    420,
		}
		writePVEJSON(w, http.StatusOK, f.newTaskLocked(1))
		return
	}

	if strings.HasPrefix(p, qemuPrefix+"/") {
		rest := strings.TrimPrefix(p, qemuPrefix+"/")
		parts := strings.Split(rest, "/")
		vmid, err := strconv.Atoi(parts[0])
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		// Clone template
		if len(parts) == 2 && parts[1] == "clone" && r.Method == http.MethodPost {
			newID, _ := strconv.Atoi(r.Form.Get("newid"))
			f.vms[newID] = &fakeProxmoxVM{
				VMID:       newID,
				Name:       r.Form.Get("name"),
				Status:     "stopped",
				Config:     make(map[string]string),
				FWOptions:  make(map[string]string),
				Snapshots:  make(map[string]bool),
				ClonedFrom: vmid,
				CPU:        0.15,
				MemBytes:   4096 * 1024 * 1024,
				Uptime:     120,
			}
			writePVEJSON(w, http.StatusOK, f.newTaskLocked(1))
			return
		}

		vm, exists := f.vms[vmid]
		if !exists {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "VM not found"})
			return
		}

		switch {
		case len(parts) == 1 && r.Method == http.MethodDelete:
			delete(f.vms, vmid)
			writePVEJSON(w, http.StatusOK, f.newTaskLocked(0))
			return

		case len(parts) == 2 && parts[1] == "config" && r.Method == http.MethodPut:
			for k, vals := range r.Form {
				if len(vals) > 0 {
					vm.Config[k] = vals[0]
				}
			}
			writePVEJSON(w, http.StatusOK, nil)
			return

		case len(parts) == 3 && parts[1] == "firewall" && parts[2] == "options" && r.Method == http.MethodPut:
			if f.failFirewallOpts {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{"message": "firewall daemon unavailable"})
				return
			}
			for k, vals := range r.Form {
				if len(vals) > 0 {
					vm.FWOptions[k] = vals[0]
				}
			}
			writePVEJSON(w, http.StatusOK, nil)
			return

		case len(parts) == 3 && parts[1] == "firewall" && parts[2] == "rules" && r.Method == http.MethodPost:
			rule := make(map[string]string)
			for k, vals := range r.Form {
				if len(vals) > 0 {
					rule[k] = vals[0]
				}
			}
			vm.FWRules = append(vm.FWRules, rule)
			writePVEJSON(w, http.StatusOK, nil)
			return

		case len(parts) == 3 && parts[1] == "status" && parts[2] == "current" && r.Method == http.MethodGet:
			if vm.StopPolls > 0 {
				vm.StopPolls--
				if vm.StopPolls == 0 {
					vm.Status = "stopped"
				}
			}
			writePVEJSON(w, http.StatusOK, proxmoxVMStatus{
				VMID:      vm.VMID,
				Name:      vm.Name,
				Status:    vm.Status,
				CPU:       vm.CPU,
				CPUs:      2,
				Mem:       vm.MemBytes,
				MaxMem:    4096 * 1024 * 1024,
				DiskRead:  102400,
				DiskWrite: 204800,
				NetIn:     4096,
				NetOut:    8192,
				Uptime:    vm.Uptime,
			})
			return

		case len(parts) == 3 && parts[1] == "status" && parts[2] == "start" && r.Method == http.MethodPost:
			vm.Status = "running"
			writePVEJSON(w, http.StatusOK, f.newTaskLocked(1))
			return

		case len(parts) == 3 && parts[1] == "status" && parts[2] == "shutdown" && r.Method == http.MethodPost:
			vm.StopPolls = 2
			writePVEJSON(w, http.StatusOK, f.newTaskLocked(1))
			return

		case len(parts) == 3 && parts[1] == "status" && parts[2] == "stop" && r.Method == http.MethodPost:
			vm.Status = "stopped"
			writePVEJSON(w, http.StatusOK, f.newTaskLocked(0))
			return

		case len(parts) == 2 && parts[1] == "snapshot" && r.Method == http.MethodPost:
			vm.Snapshots[r.Form.Get("snapname")] = true
			writePVEJSON(w, http.StatusOK, f.newTaskLocked(1))
			return

		case len(parts) == 4 && parts[1] == "snapshot" && parts[3] == "rollback" && r.Method == http.MethodPost:
			snap := parts[2]
			if !vm.Snapshots[snap] {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"message": "snapshot not found"})
				return
			}
			vm.RevertedTo = snap
			writePVEJSON(w, http.StatusOK, f.newTaskLocked(1))
			return
		}
	}

	w.WriteHeader(http.StatusNotFound)
	_ = json.NewEncoder(w).Encode(map[string]any{"message": "unhandled path " + p})
}

func TestProxmoxAdapterFullLifecycleAndInspector(t *testing.T) {
	const expectedAuth = "PVEAPIToken=root@pam!meteor=super-secret-token"
	fake, srv, caPEM := newFakeProxmoxServer("pve1", expectedAuth)
	defer srv.Close()

	adapter, err := NewProxmoxAdapter(ProxmoxConfig{
		Endpoint:         srv.URL,
		Node:             "pve1",
		User:             "root@pam",
		TokenID:          "meteor",
		TokenSecret:      "super-secret-token",
		Storage:          "local-lvm",
		ISOStorage:       "local",
		CACertPEM:        caPEM,
		TaskPollInterval: 5 * time.Millisecond,
		TaskTimeout:      5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewProxmoxAdapter: %v", err)
	}
	defer func() { _ = adapter.Close() }()

	// Verify both interfaces at runtime too.
	var _ ports.HypervisorPort = adapter
	var _ engine.HypervisorInspector = adapter

	ctx := context.Background()

	// 1. Network create + list
	netSpec := domain.Network{
		Name:       "corp",
		CIDR:       "10.10.20.0/24",
		VLANID:     20,
		Management: false,
		Egress:     "deny",
	}
	if err := adapter.CreateNetwork(ctx, "lab1", netSpec); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	nets, err := adapter.ListManagedNetworks(ctx)
	if err != nil {
		t.Fatalf("ListManagedNetworks: %v", err)
	}
	if len(nets) != 1 || nets[0] != "meteor-lab1-corp" {
		t.Fatalf("unexpected managed networks: %v", nets)
	}

	// 2. Create VM with firewall + cloud-init ISO + VLAN tag
	handle, err := adapter.CreateVM(ctx, ports.VMSpec{
		RangeID: "lab1",
		Node: domain.Node{
			ID:    "web01",
			Image: "ubuntu-24.04",
			VCPU:  2,
			RAMMB: 2048,
			Interfaces: []domain.NodeInterface{
				{Network: "corp", IP: "10.10.20.10"},
			},
		},
		OS:              "linux",
		SeedISOPath:     "/tmp/web01-cidata.iso",
		EnforceNWFilter: true,
	})
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}
	if handle.Name != "meteor-lab1-web01" || handle.NodeID != "web01" {
		t.Fatalf("unexpected handle: %+v", handle)
	}

	vmid, _ := strconv.Atoi(handle.ID)
	fake.mu.Lock()
	vm := fake.vms[vmid]
	fwPolicyOut := vm.FWOptions["policy_out"]
	fwEnable := vm.FWOptions["enable"]
	net0 := vm.Config["net0"]
	ide2 := vm.Config["ide2"]
	ruleCount := len(vm.FWRules)
	fake.mu.Unlock()

	if fwEnable != "1" || fwPolicyOut != "DROP" {
		t.Fatalf("expected default-deny firewall options, got enable=%q policy_out=%q", fwEnable, fwPolicyOut)
	}
	if !strings.Contains(net0, "tag=20") || !strings.Contains(net0, "firewall=1") {
		t.Fatalf("expected VLAN tag=20 and firewall=1 in net0, got %q", net0)
	}
	if ide2 != "local:iso/web01-cidata.iso,media=cdrom" {
		t.Fatalf("unexpected seed ISO ide2 config: %q", ide2)
	}
	if ruleCount != 2 {
		t.Fatalf("expected 2 intra-segment firewall rules, got %d", ruleCount)
	}

	// 3. ListManagedDomains
	doms, err := adapter.ListManagedDomains(ctx)
	if err != nil {
		t.Fatalf("ListManagedDomains: %v", err)
	}
	if len(doms) != 1 || doms[0].Name != "meteor-lab1-web01" {
		t.Fatalf("unexpected managed domains: %v", doms)
	}

	// 4. StartVM + GetMetrics
	if err := adapter.StartVM(ctx, handle.ID); err != nil {
		t.Fatalf("StartVM: %v", err)
	}
	metrics, err := adapter.GetMetrics(ctx, handle.ID)
	if err != nil {
		t.Fatalf("GetMetrics: %v", err)
	}
	if metrics.State != "running" || metrics.MemoryMB != 2048 || metrics.CPUPct < 27.0 || metrics.UptimeSec != 420 {
		t.Fatalf("unexpected metrics: %+v", metrics)
	}

	// 5. SnapshotCreate + SnapshotRevert
	if err := adapter.SnapshotCreate(ctx, handle.ID, "clean-base"); err != nil {
		t.Fatalf("SnapshotCreate: %v", err)
	}
	if err := adapter.SnapshotRevert(ctx, handle.ID, "clean-base"); err != nil {
		t.Fatalf("SnapshotRevert: %v", err)
	}
	fake.mu.Lock()
	reverted := fake.vms[vmid].RevertedTo
	fake.mu.Unlock()
	if reverted != "clean-base" {
		t.Fatalf("expected snapshot rollback to clean-base, got %q", reverted)
	}

	// 6. StopVM (polls until stopped)
	if err := adapter.StopVM(ctx, handle.Name); err != nil {
		t.Fatalf("StopVM by name: %v", err)
	}
	metricsAfterStop, err := adapter.GetMetrics(ctx, handle.ID)
	if err != nil {
		t.Fatalf("GetMetrics after stop: %v", err)
	}
	if metricsAfterStop.State != "stopped" {
		t.Fatalf("expected stopped state, got %q", metricsAfterStop.State)
	}

	// 7. DestroyVM + DestroyNetwork
	if err := adapter.DestroyVM(ctx, handle.ID); err != nil {
		t.Fatalf("DestroyVM: %v", err)
	}
	if err := adapter.DestroyNetwork(ctx, "lab1", "corp"); err != nil {
		t.Fatalf("DestroyNetwork: %v", err)
	}
	netsAfter, err := adapter.ListNetworks(ctx)
	if err != nil {
		t.Fatalf("ListNetworks after destroy: %v", err)
	}
	if len(netsAfter) != 0 {
		t.Fatalf("expected 0 networks after destroy, got %v", netsAfter)
	}
}

func TestProxmoxAdapterSDNAndTemplateCloneAndRollback(t *testing.T) {
	const expectedAuth = "PVEAPIToken=root@pam!meteor=sec123"
	fake, srv, caPEM := newFakeProxmoxServer("pve2", expectedAuth)
	defer srv.Close()

	adapter, err := NewProxmoxAdapter(ProxmoxConfig{
		Endpoint:         srv.URL,
		Node:             "pve2",
		TokenID:          "root@pam!meteor",
		TokenSecret:      "sec123",
		SDNZone:          "meteorzone",
		TemplateVMIDs:    map[string]int{"win2022": 900},
		CACertPEM:        caPEM,
		TaskPollInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewProxmoxAdapter: %v", err)
	}
	defer func() { _ = adapter.Close() }()

	ctx := context.Background()

	// SDN VNet create + list + destroy
	if err := adapter.CreateNetwork(ctx, "adlab", domain.Network{
		Name:   "mgmt",
		CIDR:   "10.50.0.0/24",
		VLANID: 50,
		Egress: "deny",
	}); err != nil {
		t.Fatalf("SDN CreateNetwork: %v", err)
	}
	nets, err := adapter.ListManagedNetworks(ctx)
	if err != nil || len(nets) != 1 || nets[0] != "meteor-adlab-mgmt" {
		t.Fatalf("expected SDN managed network, got %v (err=%v)", nets, err)
	}

	// Clone from template VMID 900
	handle, err := adapter.CreateVM(ctx, ports.VMSpec{
		RangeID: "adlab",
		Node: domain.Node{
			ID:    "dc01",
			Image: "win2022",
			VCPU:  4,
			RAMMB: 4096,
			TPM:   true,
			Interfaces: []domain.NodeInterface{
				{Network: "mgmt", IP: "10.50.0.10"},
			},
		},
		OS:            "windows",
		VirtIOISOPath: "/var/lib/vz/template/iso/virtio-win.iso",
		EnableTPM:     true,
	})
	if err != nil {
		t.Fatalf("CreateVM clone: %v", err)
	}
	vmid, _ := strconv.Atoi(handle.ID)
	fake.mu.Lock()
	clonedFrom := fake.vms[vmid].ClonedFrom
	ostype := fake.vms[vmid].Config["ostype"]
	tpm := fake.vms[vmid].Config["tpmstate0"]
	fake.mu.Unlock()
	if clonedFrom != 900 || ostype != "win11" || tpm == "" {
		t.Fatalf("expected template clone 900 with win11 & tpm, got clonedFrom=%d ostype=%q tpm=%q", clonedFrom, ostype, tpm)
	}

	// Verify rollback deletes VM when firewall setup fails
	fake.mu.Lock()
	fake.failFirewallOpts = true
	fake.mu.Unlock()

	_, err = adapter.CreateVM(ctx, ports.VMSpec{
		RangeID: "adlab",
		Node: domain.Node{
			ID:    "ws01",
			Image: "ubuntu-24.04",
			VCPU:  2,
			RAMMB: 1024,
			Interfaces: []domain.NodeInterface{
				{Network: "mgmt"},
			},
		},
		EnforceNWFilter: true,
	})
	if err == nil || !strings.Contains(err.Error(), "configure firewall") {
		t.Fatalf("expected firewall error, got %v", err)
	}
	doms, err := adapter.ListVMs(ctx)
	if err != nil {
		t.Fatalf("ListVMs after rollback: %v", err)
	}
	if len(doms) != 1 || doms[0].Name != "meteor-adlab-dc01" {
		t.Fatalf("expected failed VM ws01 to be rolled back, remaining: %v", doms)
	}

	// Verify UPID failure surfaces error
	fake.mu.Lock()
	fake.failFirewallOpts = false
	fake.failTaskExitStatus = "TASK ERROR: storage full"
	fake.mu.Unlock()

	if err := adapter.SnapshotCreate(ctx, handle.ID, "broken-snap"); err == nil || !strings.Contains(err.Error(), "storage full") {
		t.Fatalf("expected UPID failure error, got %v", err)
	}

	// Reset task exit status and destroy SDN network
	fake.mu.Lock()
	fake.failTaskExitStatus = ""
	fake.mu.Unlock()
	if err := adapter.DestroyNetwork(ctx, "adlab", "mgmt"); err != nil {
		t.Fatalf("SDN DestroyNetwork: %v", err)
	}
}

func TestProxmoxAdapterAuthRejectionAndValidation(t *testing.T) {
	_, srv, caPEM := newFakeProxmoxServer("pve1", "PVEAPIToken=root@pam!good=right")
	defer srv.Close()

	adapter, err := NewProxmoxAdapter(ProxmoxConfig{
		Endpoint:    srv.URL,
		Node:        "pve1",
		TokenID:     "root@pam!good",
		TokenSecret: "wrong",
		CACertPEM:   caPEM,
	})
	if err != nil {
		t.Fatalf("NewProxmoxAdapter: %v", err)
	}
	if _, err := adapter.ListVMs(context.Background()); err == nil || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("expected HTTP 401 auth failure, got %v", err)
	}

	if _, err := NewProxmoxAdapter(ProxmoxConfig{Endpoint: "", Node: "pve1", TokenID: "a!b", TokenSecret: "c"}); err == nil {
		t.Fatal("expected error for empty endpoint")
	}
}

func TestProxmoxAdapterConcurrentVMIDMultiNodeUPIDAndNetworkRollback(t *testing.T) {
	const expectedAuth = "PVEAPIToken=root@pam!tok=sec"
	fake, srv, caPEM := newFakeProxmoxServer("pve1", expectedAuth)
	defer srv.Close()

	// 1. Concurrent CreateVM in small VMID range must not collide.
	fake.mu.Lock()
	fake.createVMDelay = 25 * time.Millisecond
	fake.mu.Unlock()

	adapter, err := NewProxmoxAdapter(ProxmoxConfig{
		Endpoint:         srv.URL,
		Node:             "pve1",
		TokenID:          "root@pam!tok",
		TokenSecret:      "sec",
		VMIDMin:          9000,
		VMIDMax:          9004,
		CACertPEM:        caPEM,
		TaskPollInterval: 2 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewProxmoxAdapter: %v", err)
	}
	defer func() { _ = adapter.Close() }()

	ctx := context.Background()
	var wg sync.WaitGroup
	errCh := make(chan error, 5)
	ids := make(chan string, 5)
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			h, cErr := adapter.CreateVM(ctx, ports.VMSpec{
				RangeID: "conc",
				Node: domain.Node{
					ID:    fmt.Sprintf("node-%d", idx),
					Image: "ubuntu-24.04",
					VCPU:  1,
					RAMMB: 512,
				},
			})
			if cErr != nil {
				errCh <- cErr
				return
			}
			ids <- h.ID
		}(i)
	}
	wg.Wait()
	close(errCh)
	close(ids)
	for cErr := range errCh {
		t.Fatalf("concurrent CreateVM failed: %v", cErr)
	}
	seenIDs := make(map[string]bool)
	for id := range ids {
		if seenIDs[id] {
			t.Fatalf("duplicate VMID allocated concurrently: %s", id)
		}
		seenIDs[id] = true
	}
	if len(seenIDs) != 5 {
		t.Fatalf("expected 5 distinct VMIDs, got %d", len(seenIDs))
	}

	// 2. Bridge reload UPID failure rolls back created bridge.
	fake.mu.Lock()
	fake.createVMDelay = 0
	fake.failTaskExitStatus = "TASK ERROR: ifreload failed"
	fake.mu.Unlock()

	if err := adapter.CreateNetwork(ctx, "rb", domain.Network{Name: "badbr", CIDR: "10.60.0.0/24"}); err == nil {
		t.Fatal("expected bridge reload UPID failure")
	}
	fake.mu.Lock()
	brCount := len(fake.bridges)
	fake.mu.Unlock()
	if brCount != 0 {
		t.Fatalf("expected bridge to be rolled back on reload UPID failure, got %d bridges", brCount)
	}

	// 3. Cluster SDN task UPID owned by another node ("pve-cluster-2") polls that node, and rolls back on failure.
	sdnAdapter, err := NewProxmoxAdapter(ProxmoxConfig{
		Endpoint:         srv.URL,
		Node:             "pve1",
		TokenID:          "root@pam!tok",
		TokenSecret:      "sec",
		SDNZone:          "z1",
		CACertPEM:        caPEM,
		TaskPollInterval: 2 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewProxmoxAdapter(sdn): %v", err)
	}
	defer func() { _ = sdnAdapter.Close() }()

	fake.mu.Lock()
	fake.taskNodeOverride = "pve-cluster-2"
	fake.failTaskExitStatus = "TASK ERROR: sdn apply failed"
	fake.polledTaskNodes = nil
	fake.mu.Unlock()

	if err := sdnAdapter.CreateNetwork(ctx, "rb", domain.Network{Name: "badsdn", CIDR: "10.61.0.0/24"}); err == nil {
		t.Fatal("expected SDN reload UPID failure")
	}
	fake.mu.Lock()
	vnetCount := len(fake.vnets)
	polledNodes := append([]string(nil), fake.polledTaskNodes...)
	fake.mu.Unlock()
	if vnetCount != 0 {
		t.Fatalf("expected SDN vnet to be rolled back on reload failure, got %d vnets", vnetCount)
	}
	foundOtherNode := false
	for _, n := range polledNodes {
		if n == "pve-cluster-2" {
			foundOtherNode = true
			break
		}
	}
	if !foundOtherNode {
		t.Fatalf("expected waitUPID to poll UPID owning node pve-cluster-2, polled: %v", polledNodes)
	}
}

func TestProxmoxAdapterDestroyNetworkByName(t *testing.T) {
	_, srv, caPEM := newFakeProxmoxServer("pve1", "PVEAPIToken=root@pam!tok=sec")
	defer srv.Close()

	ctx := context.Background()

	// 1. Node bridge mode orphan network cleanup by full managed name.
	brAdapter, err := NewProxmoxAdapter(ProxmoxConfig{
		Endpoint:         srv.URL,
		Node:             "pve1",
		TokenID:          "root@pam!tok",
		TokenSecret:      "sec",
		CACertPEM:        caPEM,
		TaskPollInterval: 2 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewProxmoxAdapter(bridge): %v", err)
	}
	defer func() { _ = brAdapter.Close() }()

	if err := brAdapter.CreateNetwork(ctx, "orp", domain.Network{Name: "corp", CIDR: "10.70.0.0/24"}); err != nil {
		t.Fatalf("CreateNetwork(bridge): %v", err)
	}
	nets, err := brAdapter.ListManagedNetworks(ctx)
	if err != nil || len(nets) != 1 || nets[0] != "meteor-orp-corp" {
		t.Fatalf("expected [meteor-orp-corp], got %v (err=%v)", nets, err)
	}
	if err := brAdapter.DestroyNetworkByName(ctx, nets[0]); err != nil {
		t.Fatalf("DestroyNetworkByName(bridge): %v", err)
	}
	nets, err = brAdapter.ListManagedNetworks(ctx)
	if err != nil || len(nets) != 0 {
		t.Fatalf("expected 0 managed bridges after DestroyNetworkByName, got %v (err=%v)", nets, err)
	}

	// 2. Cluster SDN mode orphan network cleanup by full managed name.
	sdnAdapter, err := NewProxmoxAdapter(ProxmoxConfig{
		Endpoint:         srv.URL,
		Node:             "pve1",
		TokenID:          "root@pam!tok",
		TokenSecret:      "sec",
		SDNZone:          "z1",
		CACertPEM:        caPEM,
		TaskPollInterval: 2 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewProxmoxAdapter(sdn): %v", err)
	}
	defer func() { _ = sdnAdapter.Close() }()

	if err := sdnAdapter.CreateNetwork(ctx, "orp", domain.Network{Name: "sdn", CIDR: "10.71.0.0/24"}); err != nil {
		t.Fatalf("CreateNetwork(sdn): %v", err)
	}
	nets, err = sdnAdapter.ListManagedNetworks(ctx)
	if err != nil || len(nets) != 1 || nets[0] != "meteor-orp-sdn" {
		t.Fatalf("expected [meteor-orp-sdn], got %v (err=%v)", nets, err)
	}
	if err := sdnAdapter.DestroyNetworkByName(ctx, nets[0]); err != nil {
		t.Fatalf("DestroyNetworkByName(sdn): %v", err)
	}
	nets, err = sdnAdapter.ListManagedNetworks(ctx)
	if err != nil || len(nets) != 0 {
		t.Fatalf("expected 0 managed SDN vnets after DestroyNetworkByName, got %v (err=%v)", nets, err)
	}
}
