# Getting Started

This guide takes you from a fresh clone of METEOR to building binaries, staging golden images, running the 3-node reference lab (`templates/three-node-wazuh-lab/`), scoring detections, and tearing the range down cleanly.

---

## 1. Prerequisites

| Component | Requirement | Notes |
| :--- | :--- | :--- |
| **OS** | Linux (x86_64) | Required for local KVM/QEMU + `LinuxLinkManager` 802.1Q VLAN/`vEth` SDN |
| **Go** | 1.27.4+ | Built strictly with `CGO_ENABLED=0` (zero C dependencies) |
| **Rust** | stable toolchain | With targets `x86_64-unknown-linux-musl` and `x86_64-pc-windows-gnu`, plus `rustfmt` and `clippy` |
| **Cross-compilers** | `musl-tools`, `gcc-mingw-w64-x86-64` | Used by `make build-agents` for static Linux musl and Windows PE `meteor-bot` binaries |
| **Image tools** | `qemu-utils` (`qemu-img`) | Required for QCOW2 CoW overlays and image pipeline operations |
| **Bun** | latest | Manages the React 19 + TypeScript + Vite Web Dashboard in `web/` |
| **Hypervisor (local)** | KVM + QEMU + libvirt | User must have access to the libvirt Unix socket (auto-detected) |
| **Optional: `protoc`** | `protoc`, `protoc-gen-go`, `protoc-gen-go-grpc` | Only needed when editing `proto/meteor/c2/v1/agent.proto` |
| **Optional: `golangci-lint`** | latest | Runs automatically during `make lint` if installed |
| **Optional: PostgreSQL** | 14+ | Only needed for multi-user `--state-dsn postgres://...` server mode |

Install the Debian/Ubuntu system packages and Rust targets:

```bash
# System tools (use pkexec if running from a non-interactive environment)
apt-get update && apt-get install -y musl-tools gcc-mingw-w64-x86-64 qemu-utils

# Rust cross-compilation targets and lint components
rustup component add rustfmt clippy
rustup target add x86_64-unknown-linux-musl x86_64-pc-windows-gnu
```

---

## 2. Build, Verify, and Stage Artifacts

From the repository root:

```bash
# Full quality gate: lint, web typecheck/tests/build, Go+Rust tests, and static builds
make check

# Cross-compile static Linux musl and Windows PE meteor-bot binaries
make build-agents

# Sync built meteor-bot binaries into ~/.meteor/cache/artifacts/
make stage-artifacts

# Confirm the orchestrator binary
./bin/meteor version
```

Other common targets (`make help` lists all of them):

| Target | Purpose |
| :--- | :--- |
| `make lint` | Runs `gofmt`, `go vet`, `golangci-lint` (if installed), `cargo fmt --check`, `cargo clippy -D warnings`, web typecheck, and JSON Schema checks |
| `make test` | Runs Go (`CGO_ENABLED=0`) and Rust unit/integration tests |
| `make test-web` | Runs `bun run typecheck` and `bun run test` (Vitest) in `web/` |
| `make build` | Builds `bin/meteor` (`CGO_ENABLED=0`) and debug `agent/` binary |
| `make build-web` | Builds production SPA bundle into `web/dist/` |
| `make build-agents` | Outputs `bin/meteor-bot-linux-amd64` and `bin/meteor-bot-windows-amd64.exe` |
| `make stage-artifacts` | Builds and syncs `meteor-bot` binaries into `~/.meteor/cache/artifacts/` |
| `make proto` | Regenerates Go stubs in `orchestrator/pkg/c2v1/` from `proto/meteor/c2/v1/agent.proto` |

---

## 3. Initialize Workspace and Run Diagnostics

Initialize `~/.meteor/` (golden images, artifact cache) and the local SQLite state database (`.meteor.db`):

```bash
./bin/meteor init
./bin/meteor doctor
```

`meteor doctor` inspects your hypervisor connectivity, KVM availability, required host tools, workspace directories, and state reconciliation. You can export a sanitized diagnostic archive with:

```bash
./bin/meteor doctor --bundle ./meteor-diag.tar.gz
```

---

## 4. Prepare Golden Base Images and Artifacts

METEOR uses a two-tier image pipeline: immutable golden base images live in `~/.meteor/images/`, and each deployed VM gets a thin QCOW2 copy-on-write (CoW) overlay.

### Import a Linux Base Image

```bash
./bin/meteor image import \
  --name ubuntu-24.04-base \
  --os linux \
  --source /path/to/ubuntu-24.04-server-cloudimg-amd64.img \
  --sha256 <expected-sha256-hex>
```

`--source` accepts either a local QCOW2 path or an HTTP(S) URL.

### Prepare the Windows Server 2022 Baseline

Windows Server 2022 is the supported baseline image (`win2022-base`). Import `virtio-win.iso` and build the unattended golden image:

```bash
./bin/meteor image import-virtio --source /path/to/virtio-win.iso --sha256 <expected-sha256-hex>

./bin/meteor image build win2022 \
  --iso /path/to/windows-server-2022.iso \
  --name win2022-base
```

List cached golden images at any time:

```bash
./bin/meteor image list
```

### Generate Seed ISOs Manually (Optional)

`meteor apply` automatically creates per-node seed ISOs (`CIDATA` NoCloud for Linux, `OEMDRV` `autounattend.xml` + `unattend.xml` for Windows). To generate one offline for inspection or custom workflows:

```bash
./bin/meteor image seed-iso \
  --topology templates/three-node-wazuh-lab/topology.yaml \
  --node target-win01 \
  --range <range-id> \
  --out ./target-win01-seed.iso
```

### Manage Staged Installers (`~/.meteor/cache/artifacts/`)

Non-secret installers and `meteor-bot` binaries are SHA-256 verified and served over the ephemeral management-bridge HTTP staging server during `meteor apply`:

```bash
./bin/meteor artifact put --file /path/to/sysmon.zip --name sysmon.zip
./bin/meteor artifact list
./bin/meteor artifact sync --from-dir ./bin
```

> **Security Note:** Never put private keys, mTLS certificates, or credentials in the artifact cache. Secrets travel strictly over encrypted SSH (`0600` SFTP) and WinRM.

---

## 5. End-to-End Walkthrough (`three-node-wazuh-lab`)

### Step 1: Validate Topology and Scenario

```bash
./bin/meteor validate \
  -t templates/three-node-wazuh-lab/topology.yaml \
  -s templates/three-node-wazuh-lab/scenario.yaml
```

### Step 2: Deploy the Range

```bash
./bin/meteor apply \
  -t templates/three-node-wazuh-lab/topology.yaml \
  --ad-auth ntlm
```

This creates isolated networks with fail-closed `nwfilter` egress rules, thin QCOW2 overlays, per-range ephemeral mTLS PKI, boots the VMs, provisions roles (`siem-wazuh`, `fake-internet`, `ad-dc`/`ad-member`, `meteor-bot`, `wazuh-agent`, `sysmon`), and tears down the ephemeral HTTP staging server immediately afterward.

`apply` refuses a topology whose `metadata.name` maps to a range that already exists (`Lab A` and `lab-a` map to the same range ID). Run `meteor destroy --range <id>` first, or change the name.

Useful `apply` flags:

- `--hypervisor libvirt|proxmox|vmware|opentofu` (default: `libvirt`, env: `METEOR_HYPERVISOR`)
- `--ad-auth ntlm|kerberos` and `--krb5-conf <path>` for Active Directory labs
- `--ssh-pubkey <path>` and `--ssh-privkey <path>` to supply your own Linux SSH keypair (auto-generated if omitted)
- `--admin-password <password>` for Windows Administrator (random if omitted)
- `--provision-timeout 5m` to increase SSH/WinRM readiness timeout
- `--webhook-tls` to enforce HTTPS/TLS 1.3 for SIEM webhook integration URLs regardless of port
- `--skip-provision` to boot VMs without waiting for SSH/WinRM provisioning

### Step 3: Run the Attack Scenario with Live TUI

```bash
./bin/meteor load \
  --range <range-id> \
  -s templates/three-node-wazuh-lab/scenario.yaml \
  --tui
```

This starts the mTLS gRPC C2 listener (`127.0.0.1:50051` by default), the SIEM webhook listener, and executes the Atomic Red Team DAG waves across connected `meteor-bot` agents while displaying the live Bubble Tea v2 command center.

### Step 4: Score and Record Purple Team Milestones

```bash
# View the MTTD / MTTT / MTTC scorecard (add --json for machine-readable output)
./bin/meteor purple scorecard --range <range-id>

# Record analyst triage (MTTT)
./bin/meteor purple triage --range <range-id> --task <task-id> --analyst "alice" --notes "Confirmed suspicious enumeration"

# Record containment (MTTC)
./bin/meteor purple contain --range <range-id> --task <task-id> --analyst "alice" --action "isolate-host"
```

### Step 5: Snapshot, Stop, Destroy, and Cleanup

```bash
# Save and revert clean VM states
./bin/meteor snapshot create --range <range-id> --node target-win01 --name pre-attack
./bin/meteor snapshot revert --range <range-id> --node target-win01 --name pre-attack

# Cleanly shut down running VMs without deleting overlays
./bin/meteor stop --range <range-id>

# Tear down VMs, overlays, networks, and persisted state
./bin/meteor destroy --range <range-id>

# Detect (and optionally remove with --force) orphaned meteor-* domains and networks
./bin/meteor cleanup
./bin/meteor cleanup --force
```

---

## Next Steps

- Understand the internals: [ARCHITECTURE.md](./ARCHITECTURE.md)
- Deploy across Proxmox, VMware, OpenTofu, PostgreSQL, and Web Dashboard: [DEPLOYMENT.md](./DEPLOYMENT.md)
- Author your own topologies and attack scenarios: [AUTHORING-GUIDES.md](./AUTHORING-GUIDES.md)
- Run tests or debug issues: [TESTING-AND-TROUBLESHOOTING.md](./TESTING-AND-TROUBLESHOOTING.md)
- Contribute code or community templates: [../CONTRIBUTING.md](../CONTRIBUTING.md)
