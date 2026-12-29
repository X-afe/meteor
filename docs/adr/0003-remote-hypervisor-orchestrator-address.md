# ADR 0003: Remote Hypervisor Orchestrator Address and TLS 1.3 Staging

- **Status**: Accepted
- **Date**: 2026-12-29
- **Amends**: ADR 0001 (section 4: Ephemeral HTTP Staging), ADR 0002 (section 1: Remote Hypervisor Adapters)

## Context

On local KVM/QEMU (`libvirt`), the management bridge gateway IP (`managementBridgeIP`) exists directly on the orchestrator host. On remote hypervisors (Proxmox VE, VMware vSphere) and cloud providers (OpenTofu on AWS/GCP/Azure), that bridge IP does not exist on the machine running `meteor`, so:

1. Ephemeral HTTP staging fails with a raw socket bind error during `meteor apply`.
2. Even if installers were pushed over SSH/WinRM (original Option B in #33), `managementBridgeIP` is also used for `meteor-bot --endpoint https://<ip>:50051`, the Wazuh SIEM webhook URL, and `meteor load` default C2, webhook, and Fake Internet bind addresses. Guests on remote hypervisors still need a reachable orchestrator address for the entire control plane.
3. The current `WinRMAdapter.Upload` implementation sends 3 KiB chunks with a fresh `powershell.exe` process per chunk, making it impractical for large Windows installers such as `meteor-bot-windows-amd64.exe` (~10 MiB) and `wazuh-agent.msi` (~40 MiB).

## Decision

1. **Immediate Local-Interface Guardrail (`staging.CheckLocalBindIP`):**
   - Validate the resolved bind IP against `net.InterfaceAddrs()` before starting the ephemeral staging server (and as a pre-flight check in `meteor apply` before creating remote VMs or networks).
   - Return `staging.ErrNonLocalBindIP` with actionable remediation naming `--orchestrator-addr` and `--orchestrator-bind`.

2. **Generalized Orchestrator Address (Option A):**
   - Add `--orchestrator-addr` (advertised IP or hostname reachable by guests), `--orchestrator-bind` (local interface IP to bind listeners; defaults to `--orchestrator-addr` when it is an IP or to the management bridge IP), and `--staging-tls` to `meteor apply` (with Viper config fallbacks under `apply.*` / `orchestrator.*`).
   - Persist `OrchestratorAddr` and `OrchestratorBind` on `domain.RangeRecord` in both SQLite and PostgreSQL.
   - Propagate persisted addresses and SANs to `meteor load` defaults for C2 mTLS (`:50051`), SIEM webhooks (`:8443`), and Fake Internet.

3. **TLS 1.3 Staging Off the Local Bridge:**
   - Whenever ephemeral staging leaves the local management bridge (or `--staging-tls` is set), serve artifacts over TLS 1.3 using a certificate signed by the range's `RangePKI` CA (`RangePKI.StagingTLSConfig`).
   - Guests trust the already-deployed per-range `ca.crt` (via `curl --cacert` on Linux and `Import-Certificate` on Windows).
   - Keep the existing security split: mTLS certificates, private keys, and credentials still travel strictly over encrypted SSH/SFTP and WinRM, never over staging.

4. **Deferred Hybrid SSH/WinRM Push (Option B):**
   - Direct SFTP upload works well for Linux guests, but hybrid WinRM installer push is deferred until `WinRMAdapter.Upload` replaces per-chunk PowerShell spawns with a persistent streaming transport.

## Consequences

- **Positive:** One consistent mechanism handles staging, C2, SIEM webhooks, and Fake Internet across local libvirt, Proxmox, VMware, and OpenTofu; remote hypervisors fail fast before allocating VMs; off-bridge staging is protected by TLS 1.3 and per-deploy bearer tokens.
- **Tradeoffs:** Operators running remote hypervisors must ensure routing and firewall reachability to `--orchestrator-addr` on the staging ephemeral port, C2 port (`50051`), and webhook port (`8443`).
