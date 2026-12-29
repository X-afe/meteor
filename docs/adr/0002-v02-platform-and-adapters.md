# ADR 0002: v0.2 Platform Adapters, Fake Internet, Purple Scoring, Multi-User API & Web Dashboard

- **Status**: Accepted (section 1 amended by [ADR 0003](./0003-remote-hypervisor-orchestrator-address.md))
- **Date**: 2026-12-20

## Context

With v0.1 MVP verified end-to-end on local KVM/QEMU (`go-libvirt`), pure-Go SQLite, Wazuh webhooks, and the Bubble Tea v2 TUI, METEOR needed to expand into a multi-backend, multi-user Purple Team platform while strictly preserving its core invariants: `CGO_ENABLED=0` static Go binaries, Hexagonal Architecture boundaries (`internal/core/` depends only on `internal/core/ports/` and core-local interfaces), zero external runtime dependencies for local air-gapped labs, and fail-closed security defaults.

## Decision

1. **Multi-Backend `HypervisorPort` Adapters & Provider Factory (`orchestrator/internal/adapters/hypervisor/`):**
   - Added three additional pure-Go adapters implementing both `ports.HypervisorPort` and `engine.HypervisorInspector`:
     - **Proxmox VE (`proxmox.go`):** Native HTTPS `/api2/json` REST client using `PVEAPIToken` authentication, SDN VNet and bridge/VLAN provisioning, default-deny QEMU firewall rules, template cloning and direct QEMU VM creation, concurrent VMID reservation, multi-node UPID task polling, snapshots, and runtime status metrics.
     - **VMware vSphere (`vmware.go`):** Native HTTPS `/api/session` and `/api/vcenter/*` client with deduplicated concurrent 401 session refresh, `DELETE /api/session` cleanup on `Close()`, distributed portgroup/VLAN networking, graceful guest shutdown with hard-stop fallback, snapshots, and VM metrics.
     - **OpenTofu / Terraform (`opentofu.go`):** Deterministic pure-Go HCL generator targeting `aws`, `gcp`, and `azure` with default-deny egress security rules, `hclQuote` escaping, mutex-synchronized `tofu`/`terraform` CLI execution (`init`, `apply`, `show -json`, `destroy`), rollback restoration of `main.tf` on failed apply, and cloud snapshot support.
   - Added `factory.go` (`ProviderConfig` + `NewHypervisor`) wired into the CLI via persistent `--hypervisor libvirt|proxmox|vmware|opentofu` (`METEOR_HYPERVISOR` / `hypervisor.*` Viper config) without changing core engine domain logic.

2. **Built-In Pure-Go Fake Internet Node (`orchestrator/internal/adapters/fakeinet/`, `cli/fakeinet.go`):**
   - Implemented an INetSim-compatible pure-Go responder for air-gapped C2 simulations:
     - **RFC 1035 DNS (`dns.go`):** Full UDP + TCP wire parser and encoder supporting `A`, `AAAA`, `CNAME`, `MX`, `TXT` (multi-chunk validation), and `ANY`, DNS `0x20` QNAME case preservation, pointer-loop and header-pointer rejection, and TCP `TC=1` truncation.
     - **HTTP/HTTPS Responder (`http.go`):** Custom routes, extension-based default payloads, bounded 1 MiB request body capture with SHA-256 hashing, and TLS 1.2/1.3 dynamic SNI certificate signing backed by `pki.RangePKI` or an ephemeral CA with a bounded cert cache.
     - **Safety & CLI Wiring (`server.go`, `cli/fakeinet.go`, `cli/provision_roles.go`, `cli/load.go`):** Refuses wildcard binds (`0.0.0.0`, `::`, IPv4-mapped IPv6 `::ffff:0.0.0.0`) unless `--allow-wildcard` is passed, exposes `meteor fakeinet start`, supports in-process `meteor load --fake-internet`, recognizes the `fake-internet` node role during provisioning, and ships `templates/airgapped-c2-fakeinet/`.

3. **Multi-SIEM Webhook Ingestion & Purple Team MTTT/MTTC Scoring (`adapters/telemetry/`, `core/engine/purple.go`, `cli/purple.go`):**
   - Extended `TelemetryPort` normalizers with **ELK/Elastic & Watcher** (`ELKNormalizer` supporting Kibana Detection Engine `context.alerts[]`/`context.alert`, Watcher `hits.hits[]._source`, NDJSON, ECS `host.ip` filtering, and canonical SHA-256 command hashing) and declarative **Custom JSONPath `FieldMapping`** (`CustomMappingNormalizer` with Splunk and Microsoft Sentinel presets).
   - Added Purple Team lifecycle webhook routes (`POST /api/v1/webhooks/{provider}/triage` and `/contain`), enforcing constant-time Bearer auth prior to provider lookup and streaming events via `SubscribePurpleEvents`.
   - Implemented `engine.PurpleTracker` and `ComputePurpleScorecard` in `internal/core/engine/purple.go` (strictly Hexagonal) to correlate triage and containment events by exact `TaskID` or `(TargetIP + MitreID)` + topology-host fallback, computing **MTTD**, **MTTT**, **MTTC**, and **Total Response** with clock-skew clamping.
   - Exposed `meteor purple scorecard|triage|contain` CLI commands and wired live `SubscribePurpleEvents` + `PurpleTracker` + `StatePort` persistence (plus `SIEMProvider` attribution in `MTTDCorrelator`) into `meteor load`.

4. **Pure-Go PostgreSQL `StatePort` & Multi-User RBAC API Server (`adapters/state/postgres.go`, `adapters/api/`, `cli/serve.go`):**
   - Extended `domain.MTTDRecord`, `domain.RangeRecord` (`OwnerID`), `domain.UserRecord` (`viewer`/`operator`/`admin`), `domain.APITokenRecord` (strict 64-char SHA-256 hex digest only), and `ports.StatePort` (`RecordTriage`, `RecordContainment`, `ListRangesByOwner`, `UpsertUser`, `GetUserByUsername`, `CreateAPIToken`, `ValidateAPIToken`).
   - Added `state.OpenPostgres` using `gorm.io/driver/postgres` (`jackc/pgx/v5`, zero `cgo`) with connection pooling, redacted DSN validation, AES-256-GCM secrets encryption, and unified `state.OpenStore` wired across the CLI via persistent `--state-dsn` (`METEOR_STATE_DSN`) and `--state-key-file`.
   - Implemented `adapters/api` (`Server`, `EventHub`, `auth.go`, `handlers.go`, `ws.go`) using `github.com/coder/websocket` (RFC 6455, zero `cgo`), providing 11 REST endpoints (`/api/v1/health`, `/auth/me`, `/auth/tokens`, `/ranges`, `/ranges/{id}`, `/topology`, `/mttd`, `/triage`, `/contain`, `/c2/control`, `/logs`), real-time `/ws/events` streaming (11 event types), RBAC + non-admin owner isolation, wildcard-free CORS/origin allowlists, optional TLS 1.3, kernel-confined `os.OpenRoot` SPA static serving, and `meteor serve` (refusing non-loopback binds without `--auth-required=true`).

5. **React + TypeScript Web Dashboard & Interactive Topology Visualizer (`/web`):**
   - Built a Vite + React 19 + TypeScript SPA in `web/` (licensed MPL-2.0) consuming the exact REST and WebSocket contracts exposed by `meteor serve`:
     - `TopologyVisualizer` (`topologyLayout.ts`): pan/zoom/fit SVG network canvas rendering VLAN/egress segments, multi-NIC VM nodes, MITRE attack edges, accessible node inspector drawer, and live C2 actions.
     - `PurpleScorecard`: 6 KPI metrics (Detection/Triage/Containment rates and MTTD/MTTT/MTTC), correlation timeline table with RBAC-gated inline triage/contain mutations, and provider-filtered live SIEM alert stream.
     - `C2Console` and `AuthGate`: ANSI-stripped searchable execution log terminal, queued-task prioritization, double-confirmed Global Kill Switch, and Bearer token login flow with local-mode discovery via `/api/v1/health`.
   - Wired `test-web` (`typecheck` + Vitest) and `build-web` (`vite build`) into `Makefile` (`make check`) and `.github/workflows/ci.yml`.

## Consequences

- **Positive:** METEOR scales smoothly from single-node local KVM/SQLite labs to multi-user PostgreSQL + Web Dashboard deployments across Proxmox, VMware, and AWS/GCP/Azure via OpenTofu, while retaining 100% `CGO_ENABLED=0` static Go builds and zero Hexagonal boundary violations.
- **Tradeoffs:** The monorepo now includes a third toolchain (`bun`/TypeScript in `web/`) integrated into `make check` and CI; `web/node_modules` and `web/dist` remain untracked build outputs excluded via `web/.gitignore`.
