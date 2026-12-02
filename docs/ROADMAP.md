# METEOR Roadmap

## v0.1 MVP (Locked Scope)

### Phase 1: Foundation, Monorepo & Schemas
- [x] Initialize polyglot monorepo (`/orchestrator`, `/agent`, `/proto`, `/schemas`, `/templates`), agent docs, and quality gate
- [x] Define initial Hexagonal Ports (`HypervisorPort`, `ProvisionerPort`, `TelemetryPort`, `StatePort`), `/proto` C2 contract, and `/schemas`
- [x] Wire Cobra + Viper CLI (`image`, `init`, `apply`, `load`, `stop`, `destroy`) and JSON Schema validation
- [x] Implement `StatePort` with GORM + Pure-Go SQLite (`.meteor.db`, `CGO_ENABLED=0`)

### Phase 2: Two-Tier Image Pipeline & HypervisorPort
- [x] Implement `~/.meteor/images/` golden cache and pure-Go ISO generation (`kdomanski/iso9660`) for Linux `CIDATA` and Windows Server 2022 (`autounattend.xml` + `virtio-win.iso`)
- [x] Implement `HypervisorPort` with `digitalocean/go-libvirt`, QCOW2 CoW overlays, and snapshot create/revert
- [x] Automate isolated Linux bridges, `vEth`, VLANs, and default-deny outbound rules

### Phase 3: ProvisionerPort, Ephemeral HTTP Staging & PKI
- [x] Implement `SSHAdapter` (`crypto/ssh` + `sftp`) and `WinRMAdapter` (`masterzen/winrm` with NTLM/Kerberos)
- [x] Implement `RebootAndWait` and mid-playbook `SwitchAuthContext` (Workgroup -> AD Domain)
- [x] Implement Ephemeral HTTP Staging (management-bridge bound, random high port, per-deploy bearer token, immediate teardown) + `~/.meteor/cache/artifacts/`
- [x] Implement Ephemeral Per-Range PKI (`crypto/x509` disposable Root CA + mTLS certs delivered via SSH/WinRM)

### Phase 4: Rust `meteor-bot` & Attack Engine
- [ ] Implement `meteor-bot` gRPC + mTLS client (`tokio` + `tonic` v0.14.9 + `rustls` + `windows-rs`)
- [ ] Implement bidirectional `ControlStream` (`Pause`, `Resume`, `Prioritize`, `Abort`) and ART YAML payload execution
- [ ] Wire cross-compilation (`x86_64-unknown-linux-musl` and Windows PE)

### Phase 5: Telemetry, Multi-Key MTTD & Bubble Tea v2 TUI
- [ ] Implement Wazuh webhook listener and alert normalizer (`TelemetryPort`)
- [ ] Implement Multi-Key MTTD Correlation `(Target Host/IP + MITRE Technique ID + Time Window + Process/Command Hash)`
- [ ] Build Bubble Tea v2 + Lip Gloss v2 command center TUI
- [ ] Validate end-to-end 3-node reference topology (`templates/three-node-wazuh-lab/`)

---

## v0.2+ (Deferred Post-MVP)

- [ ] Additional `HypervisorPort` adapters: Proxmox, VMware, and OpenTofu/Terraform cloud providers
- [ ] Built-in Fake Internet node (INetSim / mock DNS & HTTP responder) for air-gapped C2 chains
- [ ] ELK / custom SIEM webhook adapters + Time-to-Triage and Time-to-Contain Purple Team scoring
- [ ] Multi-user PostgreSQL server mode (`StatePort`)
- [ ] Web Dashboard (TypeScript + React/Vue + WebSockets + interactive Network Topology Visualizer)
