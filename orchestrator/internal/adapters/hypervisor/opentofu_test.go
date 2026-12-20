// SPDX-License-Identifier: MPL-2.0

package hypervisor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/engine"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

type recordedCommand struct {
	Dir  string
	Name string
	Args []string
}

type fakeCommandRunner struct {
	mu          sync.Mutex
	calls       []recordedCommand
	showPayload map[string][]byte
	outPayload  map[string][]byte
	failOnCmd   string
}

func newFakeCommandRunner() *fakeCommandRunner {
	return &fakeCommandRunner{
		showPayload: make(map[string][]byte),
		outPayload:  make(map[string][]byte),
	}
}

func (r *fakeCommandRunner) Run(_ context.Context, dir string, _ []string, name string, args ...string) ([]byte, []byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, recordedCommand{
		Dir:  dir,
		Name: name,
		Args: append([]string(nil), args...),
	})
	sub := ""
	if len(args) > 0 {
		sub = args[0]
	}
	if r.failOnCmd != "" && sub == r.failOnCmd {
		return nil, []byte("simulated " + sub + " failure"), errors.New("exit status 1")
	}
	switch sub {
	case "show":
		if raw, ok := r.showPayload[dir]; ok {
			return raw, nil, nil
		}
		return []byte(`{"values":{"root_module":{"resources":[]}}}`), nil, nil
	case "output":
		if raw, ok := r.outPayload[dir]; ok {
			return raw, nil, nil
		}
		return []byte(`{}`), nil, nil
	default:
		return []byte("ok"), nil, nil
	}
}

func TestOpenTofuRenderHCLForAWSGCPAzure(t *testing.T) {
	networks := []domain.Network{
		{Name: "corp", CIDR: "10.0.10.0/24", VLANID: 10, Management: false, Egress: "deny"},
		{Name: "mgmt", CIDR: "10.0.20.0/24", VLANID: 20, Management: true, Egress: "deny"},
	}
	vms := []ports.VMSpec{
		{
			RangeID: "purple01",
			Node: domain.Node{
				ID:    "dc01",
				Image: "win2022",
				VCPU:  4,
				RAMMB: 8192,
				Interfaces: []domain.NodeInterface{
					{Network: "corp", IP: "10.0.10.10"},
					{Network: "mgmt", IP: "10.0.20.10"},
				},
			},
			OS: "windows",
		},
	}

	// AWS HCL assertions
	awsAdapter, err := NewOpenTofuAdapter(OpenTofuConfig{
		CloudProvider: CloudProviderAWS,
		Region:        "us-west-2",
		WorkDir:       t.TempDir(),
		ImageMap:      map[string]string{"win2022": "ami-0123456789abcdef0"},
		Runner:        newFakeCommandRunner(),
	})
	if err != nil {
		t.Fatalf("NewOpenTofuAdapter(aws): %v", err)
	}
	awsHCL, err := awsAdapter.RenderWorkspaceHCL("purple01", networks, vms)
	if err != nil {
		t.Fatalf("RenderWorkspaceHCL(aws): %v", err)
	}
	for _, want := range []string{
		`provider "aws"`,
		`region = "us-west-2"`,
		`resource "aws_vpc" "meteor_vpc"`,
		`Project     = "Meteor"`,
		`MeteorRange = "purple01"`,
		`resource "aws_subnet" "net_corp"`,
		`resource "aws_security_group" "sg_corp"`,
		`Default-deny outbound egress`,
		`resource "aws_instance" "vm_dc01"`,
		`ami                         = "ami-0123456789abcdef0"`,
		`resource "aws_ec2_instance_state" "state_dc01"`,
		`user_data_base64`,
	} {
		if !strings.Contains(awsHCL, want) {
			t.Fatalf("AWS HCL missing %q:\n%s", want, awsHCL)
		}
	}
	if strings.Contains(awsHCL, `cidr_blocks = ["0.0.0.0/0"]`) {
		t.Fatalf("AWS default-deny HCL must not permit 0.0.0.0/0 egress:\n%s", awsHCL)
	}

	// GCP HCL assertions
	gcpAdapter, err := NewOpenTofuAdapter(OpenTofuConfig{
		CloudProvider: CloudProviderGCP,
		ProjectID:     "meteor-lab-proj",
		Region:        "us-central1",
		WorkDir:       t.TempDir(),
		Runner:        newFakeCommandRunner(),
	})
	if err != nil {
		t.Fatalf("NewOpenTofuAdapter(gcp): %v", err)
	}
	gcpHCL, err := gcpAdapter.RenderWorkspaceHCL("purple01", networks, vms)
	if err != nil {
		t.Fatalf("RenderWorkspaceHCL(gcp): %v", err)
	}
	for _, want := range []string{
		`provider "google"`,
		`project = "meteor-lab-proj"`,
		`resource "google_compute_network" "meteor_vpc"`,
		`resource "google_compute_subnetwork" "net_corp"`,
		`resource "google_compute_firewall" "fw_egress_deny_corp"`,
		`direction          = "EGRESS"`,
		`destination_ranges = ["0.0.0.0/0"]`,
		`deny {`,
		`resource "google_compute_instance" "vm_dc01"`,
		`project      = "meteor"`,
		`meteor_range = "purple01"`,
	} {
		if !strings.Contains(gcpHCL, want) {
			t.Fatalf("GCP HCL missing %q:\n%s", want, gcpHCL)
		}
	}

	// Azure HCL assertions
	azAdapter, err := NewOpenTofuAdapter(OpenTofuConfig{
		CloudProvider:  CloudProviderAzure,
		Region:         "eastus2",
		SubscriptionID: "sub-12345",
		WorkDir:        t.TempDir(),
		Runner:         newFakeCommandRunner(),
	})
	if err != nil {
		t.Fatalf("NewOpenTofuAdapter(azure): %v", err)
	}
	azHCL, err := azAdapter.RenderWorkspaceHCL("purple01", networks, vms)
	if err != nil {
		t.Fatalf("RenderWorkspaceHCL(azure): %v", err)
	}
	for _, want := range []string{
		`provider "azurerm"`,
		`subscription_id = "sub-12345"`,
		`resource "azurerm_virtual_network" "meteor_vnet"`,
		`resource "azurerm_subnet" "net_corp"`,
		`name                       = "DenyAllOutbound"`,
		`access                     = "Deny"`,
		`resource "azurerm_windows_virtual_machine" "vm_dc01"`,
		`Project          = "Meteor"`,
		`MeteorRange      = "purple01"`,
	} {
		if !strings.Contains(azHCL, want) {
			t.Fatalf("Azure HCL missing %q:\n%s", want, azHCL)
		}
	}
}

func TestOpenTofuAdapterLifecycleStateAndDestroy(t *testing.T) {
	workDir := t.TempDir()
	runner := newFakeCommandRunner()
	adapter, err := NewOpenTofuAdapter(OpenTofuConfig{
		CloudProvider: CloudProviderAWS,
		Binary:        "tofu",
		WorkDir:       workDir,
		Region:        "us-east-1",
		ImageMap:      map[string]string{"ubuntu-24.04": "ami-base-ubuntu"},
		Runner:        runner,
	})
	if err != nil {
		t.Fatalf("NewOpenTofuAdapter: %v", err)
	}

	var _ ports.HypervisorPort = adapter
	var _ engine.HypervisorInspector = adapter

	ctx := context.Background()
	wsDir := filepath.Join(workDir, "cloudlab")

	// Prepare fake output & show JSON payloads for workspace
	outJSON, _ := json.Marshal(map[string]tofuOutputValue{
		"meteor_vms": {
			Value: map[string]any{
				"meteor-cloudlab-app01": "i-0abc123def456",
			},
		},
	})
	runner.outPayload[wsDir] = outJSON

	showJSON, _ := json.Marshal(map[string]any{
		"values": map[string]any{
			"root_module": map[string]any{
				"resources": []map[string]any{
					{
						"address": "aws_subnet.net_app",
						"type":    "aws_subnet",
						"name":    "net_app",
						"values": map[string]any{
							"id": "subnet-111",
							"tags": map[string]any{
								"Name":        "meteor-cloudlab-app",
								"Project":     "Meteor",
								"MeteorRange": "cloudlab",
							},
						},
					},
					{
						"address": "aws_instance.vm_app01",
						"type":    "aws_instance",
						"name":    "vm_app01",
						"values": map[string]any{
							"id":             "i-0abc123def456",
							"instance_state": "running",
							"tags": map[string]any{
								"Name":        "meteor-cloudlab-app01",
								"Project":     "Meteor",
								"MeteorRange": "cloudlab",
								"MeteorNode":  "app01",
							},
						},
					},
					{
						"address": "aws_ami_from_instance.snap_meteor_cloudlab_app01_clean",
						"type":    "aws_ami_from_instance",
						"name":    "snap_meteor_cloudlab_app01_clean",
						"values": map[string]any{
							"id": "ami-snap-99999",
						},
					},
				},
			},
		},
	})
	runner.showPayload[wsDir] = showJSON

	// 1. CreateNetwork runs init + apply
	if err := adapter.CreateNetwork(ctx, "cloudlab", domain.Network{
		Name:   "app",
		CIDR:   "10.0.1.0/24",
		Egress: "deny",
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	// 2. CreateVM applies HCL and resolves cloud ID from `tofu output -json`
	handle, err := adapter.CreateVM(ctx, ports.VMSpec{
		RangeID: "cloudlab",
		Node: domain.Node{
			ID:    "app01",
			Image: "ubuntu-24.04",
			VCPU:  2,
			RAMMB: 4096,
			Interfaces: []domain.NodeInterface{
				{Network: "app", IP: "10.0.1.20"},
			},
		},
		OS: "linux",
	})
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}
	if handle.ID != "i-0abc123def456" || handle.Name != "meteor-cloudlab-app01" {
		t.Fatalf("unexpected handle: %+v", handle)
	}

	// 3. StartVM updates state in main.tf to "running"
	if err := adapter.StartVM(ctx, handle.ID); err != nil {
		t.Fatalf("StartVM: %v", err)
	}
	tfBytes, err := os.ReadFile(filepath.Join(wsDir, "main.tf"))
	if err != nil {
		t.Fatalf("read main.tf: %v", err)
	}
	if !strings.Contains(string(tfBytes), `state       = "running"`) {
		t.Fatalf("expected running instance state in main.tf:\n%s", string(tfBytes))
	}

	// 4. SnapshotCreate + SnapshotRevert updates AMI in main.tf
	if err := adapter.SnapshotCreate(ctx, handle.ID, "clean"); err != nil {
		t.Fatalf("SnapshotCreate: %v", err)
	}
	if err := adapter.SnapshotRevert(ctx, handle.ID, "clean"); err != nil {
		t.Fatalf("SnapshotRevert: %v", err)
	}
	tfBytes, _ = os.ReadFile(filepath.Join(wsDir, "main.tf"))
	if !strings.Contains(string(tfBytes), `ami                         = "ami-snap-99999"`) {
		t.Fatalf("expected reverted snapshot AMI in main.tf:\n%s", string(tfBytes))
	}

	// 5. GetMetrics + HypervisorInspector
	metrics, err := adapter.GetMetrics(ctx, handle.ID)
	if err != nil {
		t.Fatalf("GetMetrics: %v", err)
	}
	if metrics.VMID != "i-0abc123def456" || metrics.State != "running" || metrics.MemoryMB != 4096 {
		t.Fatalf("unexpected metrics: %+v", metrics)
	}

	doms, err := adapter.ListManagedDomains(ctx)
	if err != nil || len(doms) != 1 || doms[0].ID != "i-0abc123def456" {
		t.Fatalf("unexpected managed domains: %v (err=%v)", doms, err)
	}
	nets, err := adapter.ListManagedNetworks(ctx)
	if err != nil || len(nets) != 1 || nets[0] != "meteor-cloudlab-app" {
		t.Fatalf("unexpected managed networks: %v (err=%v)", nets, err)
	}

	// 6. StopVM updates state to "stopped"
	if err := adapter.StopVM(ctx, handle.ID); err != nil {
		t.Fatalf("StopVM: %v", err)
	}
	tfBytes, _ = os.ReadFile(filepath.Join(wsDir, "main.tf"))
	if !strings.Contains(string(tfBytes), `state       = "stopped"`) {
		t.Fatalf("expected stopped instance state in main.tf:\n%s", string(tfBytes))
	}

	// 7. DestroyVM + DestroyNetwork triggers `tofu destroy -auto-approve` once workspace is empty
	if err := adapter.DestroyVM(ctx, handle.ID); err != nil {
		t.Fatalf("DestroyVM: %v", err)
	}
	if err := adapter.DestroyNetwork(ctx, "cloudlab", "app"); err != nil {
		t.Fatalf("DestroyNetwork: %v", err)
	}

	// Verify command sequence contains init once, multiple applies, show/output, and final destroy
	var initCount, applyCount, destroyCount int
	for _, c := range runner.calls {
		if len(c.Args) == 0 {
			continue
		}
		switch c.Args[0] {
		case "init":
			initCount++
		case "apply":
			applyCount++
		case "destroy":
			destroyCount++
		}
	}
	if initCount != 1 {
		t.Fatalf("expected exactly 1 tofu init call, got %d", initCount)
	}
	if applyCount < 5 {
		t.Fatalf("expected >= 5 tofu apply calls across lifecycle, got %d", applyCount)
	}
	if destroyCount != 1 {
		t.Fatalf("expected 1 tofu destroy call when workspace emptied, got %d", destroyCount)
	}
}

func TestOpenTofuAdapterErrors(t *testing.T) {
	if _, err := NewOpenTofuAdapter(OpenTofuConfig{CloudProvider: "oracle"}); err == nil {
		t.Fatal("expected error for unsupported cloud provider")
	}
	if _, err := NewOpenTofuAdapter(OpenTofuConfig{CloudProvider: CloudProviderGCP}); err == nil {
		t.Fatal("expected error for missing GCP project_id")
	}

	runner := newFakeCommandRunner()
	runner.failOnCmd = "apply"
	adapter, err := NewOpenTofuAdapter(OpenTofuConfig{
		CloudProvider: CloudProviderAWS,
		WorkDir:       t.TempDir(),
		Runner:        runner,
	})
	if err != nil {
		t.Fatalf("NewOpenTofuAdapter: %v", err)
	}
	if err := adapter.CreateNetwork(context.Background(), "errlab", domain.Network{
		Name: "net1",
		CIDR: "10.0.1.0/24",
	}); err == nil || !strings.Contains(err.Error(), "simulated apply failure") {
		t.Fatalf("expected apply error propagation, got %v", err)
	}
}
