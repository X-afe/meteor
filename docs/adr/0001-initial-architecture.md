# ADR 0001: Initial Architecture & v0.1 Scope Freeze

- **Status**: Accepted
- **Date**: 2026-12-02

## Context

Enterprise cyber ranges (Cyberbit, SimSpace, DETER) are heavy and expensive, while pentest labs such as GOAD provide realistic infrastructure without Blue Team orchestration, live attack controls, or automated detection scoring. METEOR aims to bridge that gap as an open-source Cyber Range Orchestrator-as-Code (CROaC) under the X-afe community, prioritizing zero-dependency deployment, strict malware containment, and clear v0.1 scope discipline.

## Decision

1. **Polyglot Split (Go 1.27+ + Rust over gRPC + mTLS):**
   - `/orchestrator` is written in **Go 1.27+** (`CGO_ENABLED=0`, Cobra + Viper, Bubble Tea v2 + Lip Gloss v2) to leverage Go's IaC ecosystem and single static binary distribution.
   - `/agent` (`meteor-bot`) is written in **Rust** (`tokio` + `tonic` v0.14.9 + `rustls` + `windows-rs`) for minimal memory footprint across dense VM labs and native Win32 telemetry triggers.
   - Both communicate strictly over bidirectional **gRPC + mTLS (TLS 1.3)** defined in `/proto` (zero FFI, zero `cgo` bridges).

2. **Hexagonal Architecture (4 Ports):**
   - Core domain logic communicates exclusively through `HypervisorPort`, `ProvisionerPort`, `TelemetryPort`, and `StatePort`.

3. **Zero-Dependency Local Infrastructure & Image Pipeline (v0.1):**
   - `HypervisorPort` uses `digitalocean/go-libvirt` (pure-Go RPC) with thin QCOW2 CoW overlays, isolated Linux bridge/`vEth`/VLAN SDN, and default-deny egress.
   - Two-Tier Image Pipeline (`meteor image` -> `~/.meteor/images/`) uses `kdomanski/iso9660` for pure-Go ISO generation (`CIDATA` NoCloud for Linux; `autounattend.xml` + `virtio-win.iso` for **Windows Server 2022**, pinned as the v0.1 baseline to avoid Win2025 QEMU/UEFI boot loops).

4. **Provisioning & Ephemeral HTTP Staging Security Split:**
   - `ProvisionerPort` uses native Go `crypto/ssh` + `sftp` and `masterzen/winrm` (NTLM/Kerberos) with `RebootAndWait` and `SwitchAuthContext` (Workgroup -> AD Domain), eliminating host Ansible/Python dependencies.
   - Heavy non-secret installers travel over a short-lived HTTP staging server (bound strictly to the management bridge IP, random high port, per-deploy bearer token, SHA-256 verified, cached in `~/.meteor/cache/artifacts/`). mTLS certs/keys and credentials travel strictly over encrypted SSH/WinRM.

5. **Ephemeral Per-Range PKI & Multi-Key MTTD:**
   - Go `crypto/x509` generates a disposable Root CA and node mTLS certs per deployment.
   - `TelemetryPort` ingests Wazuh webhooks in v0.1 and correlates alerts against `meteor-bot` execution reports using `(Target Host/IP + MITRE Technique ID + Time Window + Process/Command Hash)`.

6. **Persistence & Dual Licensing:**
   - GORM with Pure-Go SQLite (`.meteor.db`, `CGO_ENABLED=0`) in v0.1; PostgreSQL deferred to v0.2+.
   - **MPL-2.0** for Core Engine & Agent (`orchestrator/`, `agent/`, `proto/`); **MIT** for `/templates`.

## Consequences

- **Positive:** Single-binary host installation (`CGO_ENABLED=0`, no `libvirt-dev`, no `genisoimage`, no host Python/Ansible); atomic `.proto` and schema changes inside one monorepo; clear v0.1 scope freeze preventing Proxmox/OpenTofu/INetSim/Web UI scope creep.
- **Tradeoffs:** Maintaining a polyglot Go + Rust toolchain requires Protobuf codegen and cross-compilation in CI (`Makefile`). Windows Server 2022 is required as the v0.1 Windows baseline until Win2025 QEMU stability improves.
