# METEOR: Cyber Range Platform Engine

**METEOR** (built under the **X-afe** community) is an open-source **Cyber Range Orchestrator-as-Code (CROaC)** that fuses GOAD-style realistic lab topologies, Atomic Red Team (ART) modular attacks, air-gapped Fake Internet simulation, and live Blue/Purple Team SIEM telemetry into a single, lightweight workflow with automated **MTTD / MTTT / MTTC** scoring.

---

## Tech Stack

| Layer | Technology |
| :--- | :--- |
| **Orchestrator (`meteor`)** | Go 1.27+ (`CGO_ENABLED=0`), Hexagonal Architecture, Cobra + Viper |
| **Attack Agent (`meteor-bot`)** | Rust (`tokio` + `tonic` v0.14.9 + `rustls` + `windows-rs`) |
| **C2 Transport** | gRPC + mTLS (TLS 1.3) via shared `/proto` contracts |
| **Hypervisors (`HypervisorPort`)** | KVM/QEMU (`digitalocean/go-libvirt` + `LinuxLinkManager` + `nwfilter`), Proxmox VE (`/api2/json`), VMware vSphere (`/api/vcenter/*`), OpenTofu/Terraform (`aws`/`gcp`/`azure`) |
| **Air-Gapped C2 Responder** | Built-in pure-Go Fake Internet node (RFC 1035 UDP/TCP DNS + INetSim HTTP/HTTPS with `RangePKI` SNI TLS) |
| **Provisioning** | Go `crypto/ssh` + `0600` `sftp` / `masterzen/winrm` (NTLM & Kerberos) + Ephemeral HTTP Staging (`manifest.json` + SHA-256) |
| **Telemetry & Purple Scoring** | TLS 1.3 + Bearer webhooks for Wazuh, ELK/Elastic, and declarative custom JSONPath (`Splunk`/`Sentinel` presets) + MTTD/MTTT/MTTC correlation |
| **Terminal UI & Web Dashboard** | Bubble Tea v2 + Lip Gloss v2 TUI; React 19 + TypeScript + Vite SPA + interactive SVG Network Topology Visualizer over REST & RFC 6455 WebSockets |
| **State Persistence** | GORM + Pure-Go SQLite (`.meteor.db`) and Pure-Go PostgreSQL (`pgx/v5`, `--state-dsn`) with AES-256-GCM encrypted secrets and multi-user RBAC |

---

## Monorepo Layout

```text
meteor/
├── orchestrator/   # Go 1.27+ core engine, CLI, TUI, REST/WS server, and Hexagonal adapters
├── agent/          # Rust meteor-bot (linux-musl and Windows targets)
├── web/            # React 19 + TypeScript + Vite Web Dashboard & Network Topology Visualizer
├── proto/          # Shared gRPC .proto definitions
├── schemas/        # JSON Schemas validating topology.yaml and scenario.yaml
├── templates/      # MIT-licensed community topologies and attack scenarios
├── docs/           # Architecture Decision Records (ADRs), ROADMAP, and Audit reports
└── Makefile        # Unified lint, web, test, build, and check entrypoints
```

---

## Quickstart

```bash
make check            # Run lint, web checks/build, Go+Rust tests, and static builds
make build-agents     # Cross-compile static Linux musl and Windows PE meteor-bot binaries
make stage-artifacts  # Sync built meteor-bot binaries into ~/.meteor/cache/artifacts/
make build-web        # Build production Web Dashboard SPA into web/dist/
./bin/meteor version
```

Core CLI subcommands include `init`, `validate`, `image` (`import`, `list`, `build`, `seed-iso --range`), `artifact` (`put`, `list`, `sync`), `apply` (`--hypervisor libvirt|proxmox|vmware|opentofu`, `--ad-auth ntlm|kerberos`, `--krb5-conf`), `load` (`--tui`, `--fake-internet`), `stop`, `destroy`, `snapshot`, `doctor`, `cleanup`, `tui`, `serve` (`--state-dsn`, `--auth-required`, `--web-dir`), `fakeinet start`, and `purple` (`scorecard`, `triage`, `contain`).

See [AGENTS.md](./AGENTS.md), [docs/ROADMAP.md](./docs/ROADMAP.md), [docs/AUDIT-DRIFT-REPORT.md](./docs/AUDIT-DRIFT-REPORT.md), [docs/adr/0001-initial-architecture.md](./docs/adr/0001-initial-architecture.md), and [docs/adr/0002-v02-platform-and-adapters.md](./docs/adr/0002-v02-platform-and-adapters.md) for engineering conventions and architectural decisions.

---

## Scope Summary

- **v0.1 MVP:** Local KVM/QEMU (`go-libvirt`), `LinuxLinkManager` 802.1Q VLAN/`vEth` SDN + fail-closed `nwfilter` + QCOW2 CoW and UEFI external snapshots, `meteor image` (air-gapped Linux + Windows Server 2022 `sysprep`/`OEMDRV` + `seed-iso --range`), `ProvisionerPort` (SSH/SFTP + WinRM NTLM/Kerberos + Ephemeral HTTP Staging + `meteor artifact` + guest SHA-256 verification), Ephemeral Per-Range PKI, Rust `meteor-bot` over gRPC + TLS 1.3 mTLS with DAG wave dispatch and ART YAML execution, 3-node reference topology & scenario (`templates/three-node-wazuh-lab/`), TLS 1.3 Bearer-authenticated Wazuh webhook + run-scoped multi-key MTTD correlation (`ExpectedRuleIDs`/`ExpectedMitreIDs`), Pure-Go SQLite + Bubble Tea v2 command center TUI (`p`/`r`, `P`/`R`, `+`, `x`, `i`, `!`).
- **v0.2 Platform Expansion:** Proxmox VE / VMware vSphere / OpenTofu cloud `HypervisorPort` adapters (`--hypervisor`), pure-Go Fake Internet (INetSim DNS/HTTP/HTTPS) node (`meteor fakeinet start`, `meteor load --fake-internet`, `templates/airgapped-c2-fakeinet/`), ELK/Elastic and declarative custom JSONPath SIEM webhooks + MTTT/MTTC Purple Team scoring (`meteor purple`), pure-Go PostgreSQL `StatePort` (`--state-dsn`) + multi-user RBAC REST/WebSocket API server (`meteor serve`), and React 19 + TypeScript Web Dashboard with interactive SVG Network Topology Visualizer (`web/`).

---

## Licensing

- **Core Engine, Agent, Web Dashboard & Proto (`orchestrator/`, `agent/`, `web/`, `proto/`):** [MPL-2.0](./LICENSE)
- **Community Topologies & Scenarios (`templates/`):** [MIT](./templates/LICENSE)
