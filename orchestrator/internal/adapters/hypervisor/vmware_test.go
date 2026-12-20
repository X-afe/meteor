// SPDX-License-Identifier: MPL-2.0

package hypervisor

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/engine"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

type fakeVMwareServer struct {
	mu                 sync.Mutex
	username           string
	password           string
	activeSessions     map[string]bool
	sessionCounter     int
	deletedSessions    int
	forceExpireOnce    bool
	expireSessionID    string
	guestShutdownFails bool
	nets               map[string]fakeVMwareNet
	vms                map[string]*fakeVMwareVM
	netSeq             int
	vmSeq              int
	snapSeq            int
}

type fakeVMwareNet struct {
	ID     string
	Name   string
	Type   string
	VLANID int
	CIDR   string
	Egress string
}

type fakeVMwareVM struct {
	ID           string
	Name         string
	PowerState   string
	StopPolls    int
	CPUCount     int
	MemorySizeMB uint64
	UsagePct     float64
	UptimeSec    uint64
	Snapshots    map[string]vmwareSnapshotSummary
	RevertedSnap string
	Spec         vmwareVMCreateSpec
}

func newFakeVMwareServer(user, pass string) (*fakeVMwareServer, *httptest.Server, []byte) {
	f := &fakeVMwareServer{
		username:       user,
		password:       pass,
		activeSessions: make(map[string]bool),
		nets:           make(map[string]fakeVMwareNet),
		vms:            make(map[string]*fakeVMwareVM),
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(f.handle))
	caPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: srv.Certificate().Raw,
	})
	return f, srv, caPEM
}

func (f *fakeVMwareServer) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	p := r.URL.Path

	f.mu.Lock()
	defer f.mu.Unlock()

	if p == "/api/session" {
		if r.Method == http.MethodPost {
			u, pw, ok := r.BasicAuth()
			if !ok || u != f.username || pw != f.password {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid credentials"})
				return
			}
			f.sessionCounter++
			sid := fmt.Sprintf("vsphere-sess-%d", f.sessionCounter)
			f.activeSessions[sid] = true
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(sid)
			return
		}
		if r.Method == http.MethodDelete {
			sid := r.Header.Get(vmwareSessionHeader)
			if !f.activeSessions[sid] {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			delete(f.activeSessions, sid)
			f.deletedSessions++
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}

	sid := r.Header.Get(vmwareSessionHeader)
	if f.expireSessionID != "" && sid == f.expireSessionID {
		delete(f.activeSessions, sid)
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "session expired"})
		return
	}
	if f.forceExpireOnce && sid != "" {
		f.forceExpireOnce = false
		delete(f.activeSessions, sid)
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "session expired"})
		return
	}
	if !f.activeSessions[sid] {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "missing or invalid session"})
		return
	}

	// Networks
	switch {
	case p == "/api/vcenter/network" && r.Method == http.MethodPost:
		var req vmwareNetworkCreateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.netSeq++
		id := fmt.Sprintf("dvportgroup-%d", f.netSeq)
		f.nets[id] = fakeVMwareNet{
			ID:     id,
			Name:   req.Name,
			Type:   req.Type,
			VLANID: req.VLANID,
			CIDR:   req.CIDR,
			Egress: req.Egress,
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(id)
		return

	case p == "/api/vcenter/network" && r.Method == http.MethodGet:
		list := make([]vmwareNetworkSummary, 0, len(f.nets))
		for _, n := range f.nets {
			list = append(list, vmwareNetworkSummary{
				Network: n.ID,
				Name:    n.Name,
				Type:    n.Type,
			})
		}
		_ = json.NewEncoder(w).Encode(list)
		return

	case strings.HasPrefix(p, "/api/vcenter/network/") && r.Method == http.MethodDelete:
		id := strings.TrimPrefix(p, "/api/vcenter/network/")
		if _, ok := f.nets[id]; !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		delete(f.nets, id)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// VMs
	if p == "/api/vcenter/vm" && r.Method == http.MethodPost {
		var spec vmwareVMCreateSpec
		if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.vmSeq++
		id := fmt.Sprintf("vm-%d", f.vmSeq)
		f.vms[id] = &fakeVMwareVM{
			ID:           id,
			Name:         spec.Name,
			PowerState:   "POWERED_OFF",
			CPUCount:     spec.CPU.Count,
			MemorySizeMB: uint64(spec.Memory.SizeMiB),
			UsagePct:     18.5,
			UptimeSec:    900,
			Snapshots:    make(map[string]vmwareSnapshotSummary),
			Spec:         spec,
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(id)
		return
	}

	if p == "/api/vcenter/vm" && r.Method == http.MethodGet {
		list := make([]vmwareVMSummary, 0, len(f.vms))
		for _, vm := range f.vms {
			list = append(list, vmwareVMSummary{
				VM:           vm.ID,
				Name:         vm.Name,
				PowerState:   vm.PowerState,
				CPUCount:     vm.CPUCount,
				MemorySizeMB: vm.MemorySizeMB,
			})
		}
		_ = json.NewEncoder(w).Encode(list)
		return
	}

	if strings.HasPrefix(p, "/api/vcenter/vm/") {
		rest := strings.TrimPrefix(p, "/api/vcenter/vm/")
		parts := strings.Split(rest, "/")
		vmID := parts[0]
		vm, ok := f.vms[vmID]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "vm not found"})
			return
		}

		switch {
		case len(parts) == 1 && r.Method == http.MethodDelete:
			if vm.PowerState != "POWERED_OFF" {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "cannot delete running vm"})
				return
			}
			delete(f.vms, vmID)
			w.WriteHeader(http.StatusNoContent)
			return

		case len(parts) == 2 && parts[1] == "power" && r.Method == http.MethodGet:
			if vm.StopPolls > 0 {
				vm.StopPolls--
				if vm.StopPolls == 0 {
					vm.PowerState = "POWERED_OFF"
				}
			}
			_ = json.NewEncoder(w).Encode(vmwarePowerInfo{State: vm.PowerState})
			return

		case len(parts) == 2 && parts[1] == "power" && r.Method == http.MethodPost:
			action := r.URL.Query().Get("action")
			switch action {
			case "start":
				vm.PowerState = "POWERED_ON"
			case "stop":
				vm.PowerState = "POWERED_OFF"
			case "reset":
				vm.PowerState = "POWERED_ON"
			default:
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return

		case len(parts) == 3 && parts[1] == "guest" && parts[2] == "power" && r.Method == http.MethodPost:
			if f.guestShutdownFails {
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "vmware tools not running"})
				return
			}
			vm.StopPolls = 2
			w.WriteHeader(http.StatusNoContent)
			return

		case len(parts) == 3 && parts[1] == "hardware" && parts[2] == "cpu" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(vmwareCPUInfo{
				Count:     vm.CPUCount,
				UsagePct:  vm.UsagePct,
				UptimeSec: vm.UptimeSec,
			})
			return

		case len(parts) == 3 && parts[1] == "hardware" && parts[2] == "memory" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(vmwareMemoryInfo{
				SizeMiB:     vm.MemorySizeMB,
				ConsumedMiB: vm.MemorySizeMB / 2,
			})
			return

		case len(parts) == 2 && parts[1] == "snapshots" && r.Method == http.MethodPost:
			var req vmwareSnapshotCreateRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			f.snapSeq++
			snapID := fmt.Sprintf("snapshot-%d", f.snapSeq)
			vm.Snapshots[snapID] = vmwareSnapshotSummary{
				Snapshot:    snapID,
				Name:        req.Name,
				Description: req.Description,
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(snapID)
			return

		case len(parts) == 2 && parts[1] == "snapshots" && r.Method == http.MethodGet:
			list := make([]vmwareSnapshotSummary, 0, len(vm.Snapshots))
			for _, s := range vm.Snapshots {
				list = append(list, s)
			}
			_ = json.NewEncoder(w).Encode(list)
			return

		case len(parts) == 3 && parts[1] == "snapshots" && r.Method == http.MethodPost:
			if r.URL.Query().Get("action") != "revert" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			snapID := parts[2]
			s, exists := vm.Snapshots[snapID]
			if !exists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			vm.RevertedSnap = s.Name
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}

	w.WriteHeader(http.StatusNotFound)
}

func TestVMwareAdapterFullLifecycleAndSessionCleanup(t *testing.T) {
	fake, srv, caPEM := newFakeVMwareServer("administrator@vsphere.local", "LabPass!123")
	defer srv.Close()

	adapter, err := NewVMwareAdapter(VMwareConfig{
		Endpoint:          srv.URL,
		Username:          "administrator@vsphere.local",
		Password:          "LabPass!123",
		Datacenter:        "datacenter-1",
		Cluster:           "domain-c7",
		Folder:            "group-v22",
		Datastore:         "datastore-10",
		DistributedSwitch: "dvs-1",
		CACertPEM:         caPEM,
		StopPollInterval:  5 * time.Millisecond,
		StopTimeout:       5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewVMwareAdapter: %v", err)
	}

	var _ ports.HypervisorPort = adapter
	var _ engine.HypervisorInspector = adapter

	ctx := context.Background()

	// 1. Network create + list
	if err := adapter.CreateNetwork(ctx, "soc", domain.Network{
		Name:   "dmz",
		CIDR:   "10.20.30.0/24",
		VLANID: 30,
		Egress: "deny",
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}
	nets, err := adapter.ListManagedNetworks(ctx)
	if err != nil || len(nets) != 1 || nets[0] != "meteor-soc-dmz" {
		t.Fatalf("unexpected networks: %v (err=%v)", nets, err)
	}

	// 2. Create VM + check session auto-reauth on 401
	fake.mu.Lock()
	fake.forceExpireOnce = true
	fake.mu.Unlock()

	handle, err := adapter.CreateVM(ctx, ports.VMSpec{
		RangeID: "soc",
		Node: domain.Node{
			ID:    "siem01",
			Image: "ubuntu-24.04",
			VCPU:  4,
			RAMMB: 8192,
			Interfaces: []domain.NodeInterface{
				{Network: "dmz", IP: "10.20.30.5"},
			},
		},
		OS:          "linux",
		SeedISOPath: "[datastore-10] isos/siem01-seed.iso",
	})
	if err != nil {
		t.Fatalf("CreateVM with session refresh: %v", err)
	}
	if handle.Name != "meteor-soc-siem01" || handle.ID != "vm-1" {
		t.Fatalf("unexpected VM handle: %+v", handle)
	}

	// 3. ListManagedDomains
	doms, err := adapter.ListManagedDomains(ctx)
	if err != nil || len(doms) != 1 || doms[0].ID != "vm-1" {
		t.Fatalf("unexpected managed domains: %v (err=%v)", doms, err)
	}

	// 4. StartVM + GetMetrics
	if err := adapter.StartVM(ctx, handle.ID); err != nil {
		t.Fatalf("StartVM: %v", err)
	}
	metrics, err := adapter.GetMetrics(ctx, handle.ID)
	if err != nil {
		t.Fatalf("GetMetrics: %v", err)
	}
	if metrics.State != "running" || metrics.MemoryMB != 4096 || metrics.CPUPct != 18.5 || metrics.UptimeSec != 900 {
		t.Fatalf("unexpected metrics: %+v", metrics)
	}

	// 5. SnapshotCreate + SnapshotRevert
	if err := adapter.SnapshotCreate(ctx, handle.ID, "pre-attack"); err != nil {
		t.Fatalf("SnapshotCreate: %v", err)
	}
	if err := adapter.SnapshotRevert(ctx, handle.ID, "pre-attack"); err != nil {
		t.Fatalf("SnapshotRevert: %v", err)
	}
	fake.mu.Lock()
	reverted := fake.vms["vm-1"].RevertedSnap
	fake.mu.Unlock()
	if reverted != "pre-attack" {
		t.Fatalf("expected reverted snapshot pre-attack, got %q", reverted)
	}

	// 6. StopVM (polls guest shutdown until POWERED_OFF)
	if err := adapter.StopVM(ctx, handle.Name); err != nil {
		t.Fatalf("StopVM: %v", err)
	}

	// 7. Start again, test fallback to hard power-off when VMware Tools unavailable
	if err := adapter.StartVM(ctx, handle.ID); err != nil {
		t.Fatalf("StartVM #2: %v", err)
	}
	fake.mu.Lock()
	fake.guestShutdownFails = true
	fake.mu.Unlock()
	if err := adapter.StopVM(ctx, handle.ID); err != nil {
		t.Fatalf("StopVM fallback: %v", err)
	}

	// 8. Start again and DestroyVM (must stop before delete) + DestroyNetwork
	if err := adapter.StartVM(ctx, handle.ID); err != nil {
		t.Fatalf("StartVM #3: %v", err)
	}
	if err := adapter.DestroyVM(ctx, handle.ID); err != nil {
		t.Fatalf("DestroyVM: %v", err)
	}
	if err := adapter.DestroyNetwork(ctx, "soc", "dmz"); err != nil {
		t.Fatalf("DestroyNetwork: %v", err)
	}

	// 9. Close must DELETE /api/session
	if err := adapter.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	fake.mu.Lock()
	deleted := fake.deletedSessions
	fake.mu.Unlock()
	if deleted != 1 {
		t.Fatalf("expected 1 deleted vSphere session on Close(), got %d", deleted)
	}
}

func TestVMwareAdapterErrorHandling(t *testing.T) {
	_, srv, caPEM := newFakeVMwareServer("admin", "secret")
	defer srv.Close()

	badAuth, err := NewVMwareAdapter(VMwareConfig{
		Endpoint:  srv.URL,
		Username:  "admin",
		Password:  "wrong",
		CACertPEM: caPEM,
	})
	if err != nil {
		t.Fatalf("NewVMwareAdapter: %v", err)
	}
	if err := badAuth.Authenticate(context.Background()); err == nil || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("expected HTTP 401 on bad credentials, got %v", err)
	}

	if _, err := NewVMwareAdapter(VMwareConfig{Endpoint: srv.URL, Username: "", Password: "x"}); err == nil {
		t.Fatal("expected error for missing username")
	}
}

func TestVMwareAdapterConcurrentSessionRefreshNoLeak(t *testing.T) {
	fake, srv, caPEM := newFakeVMwareServer("admin", "secret")
	defer srv.Close()

	adapter, err := NewVMwareAdapter(VMwareConfig{
		Endpoint:  srv.URL,
		Username:  "admin",
		Password:  "secret",
		CACertPEM: caPEM,
	})
	if err != nil {
		t.Fatalf("NewVMwareAdapter: %v", err)
	}
	defer func() { _ = adapter.Close() }()

	ctx := context.Background()
	if err := adapter.Authenticate(ctx); err != nil {
		t.Fatalf("Authenticate: %v", err)
	}

	// Expire initial session "vsphere-sess-1" for all concurrent callers.
	fake.mu.Lock()
	fake.expireSessionID = "vsphere-sess-1"
	fake.mu.Unlock()

	var wg sync.WaitGroup
	errCh := make(chan error, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, lErr := adapter.ListNetworks(ctx); lErr != nil {
				errCh <- lErr
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for lErr := range errCh {
		t.Fatalf("concurrent ListNetworks after 401 failed: %v", lErr)
	}

	fake.mu.Lock()
	totalSessions := fake.sessionCounter
	fake.mu.Unlock()
	if totalSessions != 2 {
		t.Fatalf("expected exactly 2 total sessions (initial + 1 deduplicated refresh), got %d", totalSessions)
	}
}

func TestVMwareAdapterDestroyNetworkByName(t *testing.T) {
	_, srv, caPEM := newFakeVMwareServer("admin", "secret")
	defer srv.Close()

	adapter, err := NewVMwareAdapter(VMwareConfig{
		Endpoint:  srv.URL,
		Username:  "admin",
		Password:  "secret",
		CACertPEM: caPEM,
	})
	if err != nil {
		t.Fatalf("NewVMwareAdapter: %v", err)
	}
	defer func() { _ = adapter.Close() }()

	ctx := context.Background()
	if err := adapter.CreateNetwork(ctx, "orp", domain.Network{Name: "corp", CIDR: "10.80.0.0/24", VLANID: 80}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}
	nets, err := adapter.ListManagedNetworks(ctx)
	if err != nil || len(nets) != 1 || nets[0] != "meteor-orp-corp" {
		t.Fatalf("expected [meteor-orp-corp], got %v (err=%v)", nets, err)
	}
	if err := adapter.DestroyNetworkByName(ctx, nets[0]); err != nil {
		t.Fatalf("DestroyNetworkByName: %v", err)
	}
	nets, err = adapter.ListManagedNetworks(ctx)
	if err != nil || len(nets) != 0 {
		t.Fatalf("expected 0 managed networks after DestroyNetworkByName, got %v (err=%v)", nets, err)
	}
}
