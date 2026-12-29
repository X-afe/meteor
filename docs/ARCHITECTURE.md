# Architecture

METEOR is a polyglot monorepo built around **Hexagonal Architecture (Ports & Adapters)**, strict **zero-`cgo` Go distribution**, a lightweight **Rust attack agent**, and a **fail-closed security model**.

For historical context and design tradeoffs, see:

- [ADR 0001: Initial Architecture & v0.1 Scope Freeze](./adr/0001-initial-architecture.md)
- [ADR 0002: v0.2 Platform Adapters, Fake Internet, Purple Scoring, Multi-User API & Web Dashboard](./adr/0002-v02-platform-and-adapters.md)
- [ADR 0003: Remote Hypervisor Orchestrator Address and TLS 1.3 Staging](./adr/0003-remote-hypervisor-orchestrator-address.md)
- [ADR 0004: Configurable Range Certificate Lifetime and Fail-Fast Expiry](./adr/0004-range-pki-lifetime.md)
- [ROADMAP.md](./ROADMAP.md)
- [AUDIT-DRIFT-REPORT.md](./AUDIT-DRIFT-REPORT.md)

---

## High-Level Component Diagram

```mermaid
flowchart TD
    User["Operator / Purple Team"] --> CLI["CLI (Cobra + Viper)"]
    User --> TUI["Bubble Tea v2 TUI"]
    User --> Web["React 19 Web Dashboard (web/)"]

    Web -- "REST + RFC 6455 WS" --> API["API Server (adapters/api)"]
    CLI --> Core["Orchestrator Core (internal/core/)"]
    TUI -- "C2 / 0600 Unix IPC" --> C2["gRPC C2 Server (adapters/c2)"]
    API -- "0600 Unix IPC" --> C2

    Core --> HP["HypervisorPort"]
    Core --> PP["ProvisionerPort"]
    Core --> TP["TelemetryPort"]
    Core --> SP["StatePort"]
    Core --> CP["AgentC2Port"]

    HP --> Libvirt["KVM/QEMU (go-libvirt)"]
    HP --> Proxmox["Proxmox VE REST"]
    HP --> VMware["VMware vSphere REST"]
    HP --> OpenTofu["OpenTofu (AWS/GCP/Azure)"]

    PP --> SSH["SSH / 0600 SFTP"]
    PP --> WinRM["WinRM (NTLM / Kerberos)"]
    PP --> Staging["Ephemeral HTTP Staging"]

    TP --> Wazuh["Wazuh Webhook"]
    TP --> ELK["ELK / Watcher Webhook"]
    TP --> Custom["Custom JSONPath (Splunk/Sentinel)"]

    SP --> SQLite["Pure-Go SQLite (.meteor.db)"]
    SP --> Postgres["Pure-Go PostgreSQL (pgx/v5)"]

    CP --> C2
    C2 -- "gRPC + mTLS (TLS 1.3)" --> Bot["Rust meteor-bot (agent/)"]
    Bot --> Target["Isolated Range VMs"]
    FakeInet["Fake Internet (DNS/HTTP/HTTPS)"] -. "Air-gapped C2 Sinkhole" .- Target
```

---

## Monorepo Layout

| Path | Language / Stack | Responsibility | License |
| :--- | :--- | :--- | :--- |
| `orchestrator/` | Go 1.27+ (`CGO_ENABLED=0`) | Core domain engine, Hexagonal ports/adapters, CLI, TUI, REST/WS API server, Fake Internet responder | MPL-2.0 |
| `agent/` | Rust (`tokio`, `tonic` v0.14.9, `rustls`, `windows-rs`) | Lightweight `meteor-bot` gRPC+mTLS attack agent with DAG wave scheduler and ART YAML executor | MPL-2.0 |
| `web/` | React 19, TypeScript, Vite, Bun | Web Dashboard SPA with SVG Network Topology Visualizer, Purple Scorecard, C2 Console, and AuthGate | MPL-2.0 |
| `proto/` | Protocol Buffers | Shared `meteor.c2.v1.AgentService` gRPC contract (`orchestrator/pkg/c2v1/` + `agent/build.rs`) | MPL-2.0 |
| `schemas/` | JSON Schema Draft 2020-12 | Canonical validators for `topology.yaml` and `scenario.yaml` | MPL-2.0 |
| `templates/` | YAML / PowerShell | Reference lab topologies and Atomic Red Team attack scenarios | MIT |
| `docs/` | Markdown | Guides, ADRs, roadmap, and drift audit report | MPL-2.0 |

### Orchestrator Package Map

```text
orchestrator/
├── cmd/meteor/               # Binary entrypoint
├── pkg/c2v1/                 # Generated Go protobuf/gRPC stubs
└── internal/
    ├── core/
    │   ├── config/           # YAML/JSON Schema validation and semantic checks
    │   ├── domain/           # Core entities (Topology, Scenario, Range, User, MTTDRecord, etc.)
    │   ├── engine/           # Orchestration logic, DAG, MTTDCorrelator, PurpleTracker
    │   └── ports/            # 5 Hexagonal Port interfaces
    ├── adapters/
    │   ├── api/              # REST + RFC 6455 WebSocket server (coder/websocket), RBAC, SPA serving
    │   ├── c2/               # gRPC + TLS 1.3 mTLS C2 server and 0600 Unix socket IPC
    │   ├── fakeinet/         # Pure-Go RFC 1035 DNS + INetSim HTTP/HTTPS responder
    │   ├── hypervisor/       # libvirt, proxmox, vmware, opentofu + ProviderConfig factory
    │   ├── images/           # ~/.meteor/images/ cache + pure-Go ISO9660 generator
    │   ├── pki/              # Disposable per-range x509 Root CA and mTLS cert generator
    │   ├── provisioner/      # crypto/ssh + 0600 sftp, masterzen/winrm (NTLM/Kerberos)
    │   ├── staging/          # Ephemeral HTTP staging server + ~/.meteor/cache/artifacts/
    │   ├── state/            # Pure-Go SQLite and PostgreSQL (pgx/v5) + AES-256-GCM encryption
    │   ├── telemetry/        # TLS 1.3 Bearer webhooks + Wazuh/ELK/Custom JSONPath normalizers
    │   └── tui/              # TUI adapter bridge
    ├── cli/                  # Cobra + Viper subcommands
    └── tui/                  # Bubble Tea v2 + Lip Gloss v2 command center model
```

### Rust Agent Module Map (`agent/src/`)

| File | Responsibility |
| :--- | :--- |
| `main.rs` | Process startup and runtime bootstrap |
| `config.rs` | Agent configuration and mTLS certificate loading |
| `client.rs` | `tonic` + `rustls` bidirectional `ControlStream` gRPC client |
| `proto.rs` | Generated protobuf/gRPC module bindings |
| `scheduler.rs` | DAG parallel wave dispatch, pause/resume, prioritize, and abort handling |
| `art.rs` | Atomic Red Team YAML parser (`input_arguments`, `dependencies`, `elevation_required`) |
| `executor.rs` | Safe subprocess execution with path containment (`powershell`, `command_prompt`, `bash`, `python`) |
| `host.rs` | Host identity and metadata reporting |

### Web Dashboard Module Map (`web/src/`)

| Path | Responsibility |
| :--- | :--- |
| `api/client.ts` | REST client for `/api/v1/*` |
| `api/ws.ts` | RFC 6455 WebSocket subscriber for `/ws/events` |
| `api/normalize.ts` | Payload normalization helpers |
| `state/rangeReducer.ts` | Deterministic state reducer for live range and telemetry updates |
| `components/TopologyVisualizer.tsx` | Pan/zoom/fit SVG network topology canvas, MITRE attack edges, node inspector drawer |
| `components/PurpleScorecard.tsx` | 6 KPI cards (detection/triage/containment rates and MTTD/MTTT/MTTC), timeline table, alert stream |
| `components/C2Console.tsx` | ANSI-stripped execution log terminal, task prioritization, double-confirmed Kill Switch |
| `components/AuthGate.tsx` | Bearer token login and local-mode discovery via `/api/v1/health` |
| `utils/rbac.ts` | Role-gated UI controls (`viewer` / `operator` / `admin`) |
| `utils/topologyLayout.ts` | Graph layout math for VLANs, segments, and multi-NIC nodes |

---

## Hexagonal Architecture Boundaries

Core business logic inside `orchestrator/internal/core/` must **never** import concrete adapters, CLI, or TUI packages (`internal/adapters/*`, `internal/cli`, `internal/tui`).

The 5 primary ports in `orchestrator/internal/core/ports/` are:

1. **`HypervisorPort`**: Network/VLAN creation, VM lifecycle, snapshots, and cleanup.
2. **`ProvisionerPort`**: Command execution, file upload, `RebootAndWait`, and `SwitchAuthContext`.
3. **`TelemetryPort`**: Webhook ingestion, alert normalization, and Purple Team event subscription.
4. **`StatePort`**: Range persistence, MTTD/MTTT/MTTC records, users, and API token verification.
5. **`AgentC2Port`**: Bidirectional control plane commands (`Pause`, `Resume`, `Prioritize`, `Abort`, kill switch) and telemetry streams.

Core also uses core-local composition interfaces (`AssetPreparer`, `RangeProvisioner`, `HypervisorInspector`) where cross-cutting orchestration is required. CI enforces both the import boundary and `CGO_ENABLED=0` automatically.

---

## Security and Containment Model

1. **Fail-Closed Network Isolation**: Every network in `topology.yaml` enforces `egress: deny`. On KVM/QEMU, `LinuxLinkManager` manages 802.1Q VLAN filtering/PVID and deterministic `vEth` pairs while libvirt `nwfilter` blocks outbound traffic by default. Proxmox, VMware, and OpenTofu adapters apply equivalent default-deny egress rules.
2. **Ephemeral Per-Range PKI**: Each deployment generates a disposable x509 Root CA and node mTLS certificates (`internal/adapters/pki`) with a configurable TTL (`--cert-ttl`, default `24h`, range `5m..720h`). `LoadRangePKI` and leaf signing fail fast with `pki.ErrCAExpired` after expiration, and `meteor status` / `meteor doctor` report CA expiry. All `meteor-bot` C2 traffic runs over gRPC + TLS 1.3 mTLS.
3. **Staging vs Secret Split**:
   - Large non-secret installers and agent binaries are served from a short-lived HTTP or HTTPS (TLS 1.3 via `RangePKI` when off the local management bridge or with `--staging-tls`) server bound strictly to a verified local unicast/loopback IP on a random high port with a per-deploy bearer token, tracked via `manifest.json`, and SHA-256 verified on both host and guest.
   - mTLS certificates, private keys, and credentials travel strictly over encrypted SSH (`0600` SFTP) and WinRM (NTLM or Kerberos).
4. **Loopback-by-Default Listeners**:
   - `meteor serve` refuses non-loopback binds unless `--auth-required=true` is explicitly set.
   - `meteor serve` validates the `Host` header against the listen address (and loopback aliases when bound to loopback, plus optional `--allowed-hosts`), rejects disallowed cross-origin or `Sec-Fetch-Site: cross-site` mutating requests, and requires `Content-Type: application/json` for mutating `/api/` routes.
   - `meteor fakeinet start` refuses wildcard binds (`0.0.0.0`, `::`, `::ffff:0.0.0.0`) unless `--allow-wildcard` is explicitly passed.
5. **State Encryption and RBAC**:
   - Sensitive fields persisted in SQLite or PostgreSQL are encrypted with AES-256-GCM (optional external 32-byte key via `--state-key-file` / `METEOR_STATE_KEY_FILE`).
   - API tokens are stored strictly as 64-character SHA-256 hex digests; users hold `viewer`, `operator`, or `admin` roles with owner isolation for non-admins.
6. **Kernel-Confined Static Serving & IPC**:
   - `meteor serve` serves the SPA via `os.OpenRoot` to prevent path traversal.
   - Local TUI/API-to-C2 control channels use `0600` Unix domain sockets.
7. **SIEM Webhook Auth**: Webhook endpoints enforce constant-time Bearer token comparison before provider lookup and run over TLS 1.3.

---

## Multi-Key MTTD and Purple Team Scoring

When `meteor load` runs a scenario:

- `MTTDCorrelator` correlates incoming SIEM alerts against `meteor-bot` execution reports using the configured `match_keys`: `target_ip`, `mitre_technique_id`, `time_window`, and `command_hash` (plus optional `expected_rule_ids` and `expected_mitre_ids` enforcement).
- `engine.PurpleTracker` tracks **MTTD** (Time to Detect), **MTTT** (Time to Triage), **MTTC** (Time to Contain), and **Total Response**, clamping clock skew safely and attributing detections to the `SIEMProvider`.
