# ADR 0001: Initial Architecture & v0.1 Scope Freeze

- **Status**: Accepted (section 4 amended by [ADR 0003](./0003-remote-hypervisor-orchestrator-address.md); section 5 amended by [ADR 0004](./0004-range-pki-lifetime.md))
- **Date**: 2026-12-02

## Context

Enterprise cyber ranges (Cyberbit, SimSpace, DETER) are heavy and expensive, while pentest labs such as GOAD provide realistic infrastructure without Blue Team orchestration, live attack controls, or automated detection scoring. METEOR aims to bridge that gap as an open-source Cyber Range Orchestrator-as-Code (CROaC) under the X-afe community, prioritizing zero-dependency deployment, strict malware containment, and clear v0.1 scope discipline.

## Decision

1. **Polyglot Split (Go 1.27+ + Rust over gRPC + mTLS):**
   - `/orchestrator` is written in **Go 1.27+** (`CGO_ENABLED=0`, Cobra + Viper, Bubble Tea v2 + Lip Gloss v2) to leverage Go's IaC ecosystem and single static binary distribution.
   - `/agent` (`meteor-bot`) is written in **Rust** (`tokio` + `tonic` v0.14.9 + `rustls` + `windows-rs`) for minimal memory footprint across dense VM labs and native Win32 telemetry triggers.
   - Both communicate strictly over bidirectional **gRPC + mTLS (TLS 1.3)** defined in `/proto` (zero FFI, zero `cgo` bridges).

2. **Hexagonal Architecture (5 Ports):**
   - Core domain logic communicates exclusively through `HypervisorPort`, `ProvisionerPort`, `TelemetryPort`, `StatePort`, and `AgentC2Port` (plus core-local orchestration interfaces `AssetPreparer`, `RangeProvisioner`, and `HypervisorInspector`), with zero production imports from `internal/adapters/*`.

3. **Zero-Dependency Local Infrastructure & Image Pipeline (v0.1):**
   - `HypervisorPort` uses `digitalocean/go-libvirt` (pure-Go RPC) with thin QCOW2 CoW overlays, UEFI `pflash` external disk-only snapshots, `DomainUndefineNvram`/`DomainUndefineTpm` cleanup, synchronous `StopVM` shutoff polling, `LinuxLinkManager` 802.1Q VLAN filtering/PVID + deterministic `vEth` pairs (`mv-<hash>a`/`mv-<hash>b`), and fail-closed libvirt `nwfilter` default-deny egress.
   - Two-Tier Image Pipeline (`meteor image` -> `~/.meteor/images/`, including `meteor image seed-iso --range`) uses `kdomanski/iso9660` for pure-Go ISO generation (air-gapped `CIDATA` NoCloud for Linux; `OEMDRV` emitting `autounattend.xml` + `unattend.xml` with `sysprep /generalize /oobe /shutdown /quiet` and `virtio-win.iso` for **Windows Server 2022**, pinned as the v0.1 baseline to avoid Win2025 QEMU/UEFI boot loops).

4. **Provisioning & Ephemeral HTTP Staging Security Split:**
   - `ProvisionerPort` uses native Go `crypto/ssh` + `sftp` (locking uploaded files to `0600` before writing bytes) and `masterzen/winrm` (NTLM and Kerberos via `--ad-auth ntlm|kerberos` and `--krb5-conf` with auto-generated `0600` `krb5.conf` and AD FQDN SPN derivation), supporting `RebootAndWait` and `SwitchAuthContext` (Workgroup -> AD Domain) with zero host Ansible/Python dependencies.
   - Heavy non-secret installers travel over a short-lived HTTP staging server (bound strictly to the management bridge IP, random high port, per-deploy bearer token, `manifest.json` integrity tracking, host + guest SHA-256 verification, managed via `meteor artifact put|list|sync` in `~/.meteor/cache/artifacts/`). mTLS certs/keys and credentials travel strictly over encrypted SSH/WinRM.

5. **Ephemeral Per-Range PKI, Multi-Key MTTD & Command Center TUI:**
   - Go `crypto/x509` generates a disposable Root CA and node mTLS certs per deployment.
   - `TelemetryPort` ingests TLS 1.3 + Bearer-authenticated Wazuh webhooks in v0.1 and performs run-scoped correlation against `meteor-bot` execution reports using `(Target Host/IP + MITRE Technique ID + Time Window + Process/Command Hash)` alongside `ExpectedRuleIDs` and `ExpectedMitreIDs` enforcement.
   - Bubble Tea v2 + Lip Gloss v2 TUI exposes live C2 controls (`p`/`r` global pause/resume, `P`/`R` per-task pause/resume, `+` prioritize queued task, `x` abort task, `i` ping, `!` global kill switch) over direct C2 or `0600` Unix socket IPC.

6. **Persistence & Dual Licensing:**
   - GORM with Pure-Go SQLite (`.meteor.db`, `CGO_ENABLED=0`) in v0.1; PostgreSQL deferred to v0.2+.
   - **MPL-2.0** for Core Engine & Agent (`orchestrator/`, `agent/`, `proto/`); **MIT** for `/templates`.

## Consequences

- **Positive:** Single-binary host installation (`CGO_ENABLED=0`, no `libvirt-dev`, no `genisoimage`, no host Python/Ansible); atomic `.proto` and schema changes inside one monorepo; clear v0.1 scope freeze preventing Proxmox/OpenTofu/INetSim/Web UI scope creep.
- **Tradeoffs:** Maintaining a polyglot Go + Rust toolchain requires Protobuf codegen and cross-compilation in CI (`Makefile`). Windows Server 2022 is required as the v0.1 Windows baseline until Win2025 QEMU stability improves.
