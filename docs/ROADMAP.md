# METEOR Roadmap

## v0.1 MVP (Locked Scope)

### Phase 1: Foundation, Monorepo & Schemas
- [x] Initialize polyglot monorepo (`/orchestrator`, `/agent`, `/proto`, `/schemas`, `/templates`), agent docs, and quality gate
- [x] Define Hexagonal Ports (`HypervisorPort`, `ProvisionerPort`, `TelemetryPort`, `StatePort`, `AgentC2Port`), `/proto` C2 contract, and `/schemas`
- [x] Wire Cobra + Viper CLI (`init`, `validate`, `image`, `artifact`, `apply`, `load`, `stop`, `destroy`, `snapshot`, `doctor`, `cleanup`, `tui`, `version`) and JSON Schema validation
- [x] Implement `StatePort` with GORM + Pure-Go SQLite (`.meteor.db`, `CGO_ENABLED=0`)

### Phase 2: Two-Tier Image Pipeline & HypervisorPort
- [x] Implement `~/.meteor/images/` golden cache and pure-Go ISO generation (`kdomanski/iso9660`) for air-gapped Linux `CIDATA`, `meteor image seed-iso --range`, and Windows Server 2022 (`OEMDRV` `autounattend.xml` + `unattend.xml` + `sysprep` + `virtio-win.iso`)
- [x] Implement `HypervisorPort` with `digitalocean/go-libvirt`, QCOW2 CoW overlays, UEFI `pflash` external disk-only snapshot create/revert, NVRAM/TPM undefine, and synchronous `StopVM` shutoff polling
- [x] Automate isolated Linux bridges, `LinuxLinkManager` 802.1Q VLAN filtering/PVID, deterministic `vEth` pairs, and fail-closed `nwfilter` default-deny outbound rules

### Phase 3: ProvisionerPort, Ephemeral HTTP Staging & PKI
- [x] Implement `SSHAdapter` (`crypto/ssh` + `0600` `sftp`) and `WinRMAdapter` (`masterzen/winrm` with NTLM and Kerberos via `--ad-auth`/`--krb5-conf`)
- [x] Implement `RebootAndWait` and mid-playbook `SwitchAuthContext` (Workgroup -> AD Domain)
- [x] Implement Ephemeral HTTP Staging (management-bridge bound, random high port, per-deploy bearer token, `manifest.json` + host/guest SHA-256 verification, immediate teardown) + `meteor artifact put|list|sync` (`~/.meteor/cache/artifacts/`)
- [x] Implement Ephemeral Per-Range PKI (`crypto/x509` disposable Root CA + mTLS certs delivered via SSH/WinRM)

### Phase 4: Rust `meteor-bot` & Attack Engine
- [x] Implement `meteor-bot` gRPC + mTLS client (`tokio` + `tonic` v0.14.9 + `rustls` + `windows-rs`)
- [x] Implement bidirectional `ControlStream` (global & per-task `Pause`/`Resume`, `Prioritize`, per-task/active/global `Abort`), DAG parallel wave dispatch, and ART YAML payload execution (`input_arguments`, `dependencies`, `elevation_required`, path containment)
- [x] Wire cross-compilation (`x86_64-unknown-linux-musl` and Windows PE) and `make stage-artifacts`

### Phase 5: Telemetry, Multi-Key MTTD & Bubble Tea v2 TUI
- [x] Implement TLS 1.3 + Bearer-authenticated Wazuh webhook listener and alert normalizer (`TelemetryPort`)
- [x] Implement run-scoped Multi-Key MTTD Correlation `(Target Host/IP + MITRE Technique ID + Time Window + Process/Command Hash)` with `ExpectedRuleIDs` and `ExpectedMitreIDs` enforcement
- [x] Build Bubble Tea v2 + Lip Gloss v2 command center TUI (`p`/`r`, `P`/`R`, `+`, `x`, `i`, `!`, `tab`, `q`) over live C2 / `0600` Unix IPC and SQLite fallback
- [x] Validate end-to-end 3-node reference topology and scenario (`templates/three-node-wazuh-lab/topology.yaml` + `scenario.yaml`)

---

## v0.2+ (Deferred Post-MVP)

- [ ] Additional `HypervisorPort` adapters: Proxmox, VMware, and OpenTofu/Terraform cloud providers
- [ ] Built-in Fake Internet node (INetSim / mock DNS & HTTP responder) for air-gapped C2 chains
- [ ] ELK / custom SIEM webhook adapters + Time-to-Triage and Time-to-Contain Purple Team scoring
- [ ] Multi-user PostgreSQL server mode (`StatePort`)
- [ ] Web Dashboard (TypeScript + React/Vue + WebSockets + interactive Network Topology Visualizer)
