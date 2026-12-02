# METEOR: Cyber Range Platform Engine

**METEOR** (built under the **X-afe** community) is an open-source **Cyber Range Orchestrator-as-Code (CROaC)** that fuses GOAD-style realistic lab topologies, Atomic Red Team (ART) modular attacks, and live Blue Team SIEM telemetry into a single, lightweight workflow with automated **Mean Time to Detect (MTTD)** scoring.

---

## Tech Stack

| Layer | Technology |
| :--- | :--- |
| **Orchestrator (`meteor`)** | Go 1.27+ (`CGO_ENABLED=0`), Hexagonal Architecture, Cobra + Viper |
| **Attack Agent (`meteor-bot`)** | Rust (`tokio` + `tonic` v0.14.9 + `rustls` + `windows-rs`) |
| **C2 Transport** | gRPC + mTLS (TLS 1.3) via shared `/proto` contracts |
| **Local Hypervisor (v0.1)** | KVM/QEMU via `digitalocean/go-libvirt` + Linux Bridge/`vEth`/VLAN SDN |
| **Provisioning** | Go `crypto/ssh` + `sftp` / `masterzen/winrm` + Ephemeral HTTP Staging |
| **Terminal UI (v0.1)** | Bubble Tea v2 + Lip Gloss v2 |
| **State Persistence** | GORM + Pure-Go SQLite (`.meteor.db`, v0.1) / PostgreSQL (v0.2+) |

---

## Monorepo Layout

```text
meteor/
├── orchestrator/   # Go 1.27+ core engine, CLI, TUI, and Hexagonal adapters
├── agent/          # Rust meteor-bot (linux-musl and Windows targets)
├── proto/          # Shared gRPC .proto definitions
├── schemas/        # JSON Schemas validating topology.yaml and scenario.yaml
├── templates/      # MIT-licensed community topologies and attack scenarios
├── docs/           # Architecture Decision Records (ADRs) and ROADMAP
└── Makefile        # Unified lint, test, build, and check entrypoints
```

---

## Quickstart

```bash
make check
./bin/meteor version
```

See [AGENTS.md](./AGENTS.md), [docs/ROADMAP.md](./docs/ROADMAP.md), and [docs/adr/0001-initial-architecture.md](./docs/adr/0001-initial-architecture.md) for engineering conventions and architectural decisions.

---

## Scope Summary

- **v0.1 MVP (Locked Scope):** Local KVM/QEMU (`go-libvirt`), isolated Linux bridge SDN + QCOW2 CoW snapshots, `meteor image` (Linux + Windows Server 2022), `ProvisionerPort` (SSH/SFTP + WinRM + Ephemeral HTTP Staging), Ephemeral Per-Range PKI, Rust `meteor-bot` over gRPC + mTLS, 3-node reference topology (Target + Wazuh + Bot), Wazuh webhook + multi-key MTTD correlation, Pure-Go SQLite + Bubble Tea v2 TUI.
- **v0.2+ (Deferred):** Proxmox/VMware/OpenTofu adapters, Fake Internet (INetSim) node, ELK/custom SIEM webhooks, Time-to-Triage and Time-to-Contain scoring, PostgreSQL multi-user server mode, Web Dashboard + Network Topology Visualizer.

---

## Licensing

- **Core Engine & Agent (`orchestrator/`, `agent/`, `proto/`):** [MPL-2.0](./LICENSE)
- **Community Topologies & Scenarios (`templates/`):** [MIT](./templates/LICENSE)
