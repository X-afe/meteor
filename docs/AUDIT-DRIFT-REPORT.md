# METEOR Audit & E2E Drift Report

- **Audit Date:** 2026-12-20 (updated from initial 2026-12-03 baseline)
- **Repository:** `/home/danny/allprojects/meteor` (`main`)
- **Audited Against:** `AGENTS.md`, `docs/ROADMAP.md`, `docs/adr/0001-initial-architecture.md`, `docs/adr/0002-v02-platform-and-adapters.md`, `README.md`, `.no-mistakes.yaml`, `Makefile`, `.golangci.yml`, `.github/workflows/ci.yml`, `schemas/topology.schema.json`, `schemas/scenario.schema.json`, and original METEOR SRS / Architecture / Security / Risk specifications.

---

## 1. Executive Summary

- **Open Drifts & Bugs:** **0 remaining (`0 P0`, `0 P1`, `0 P2`, `0 P3`)** - all v0.1 drifts, live-KVM integration bugs, and v0.2 platform expansion milestones have been integrated, cross-wired, and verified.
- **Verification Baseline (v0.2):** `make check` (`gofmt`, `go vet`, `golangci-lint` with `0 issues`, `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `web/` `tsc --noEmit` + Vitest `4 files / 19 tests` + `vite build`, `schemas/*.json`), `make build-agents` (`x86_64-unknown-linux-musl` + `x86_64-pc-windows-gnu`), uncached `CGO_ENABLED=0 go test -count=1 ./...` (all **16** Go test packages), `go test -race -count=1 ./...` (all **16** Go test packages), `25/25` Rust tests, `make proto` zero-diff check, Hexagonal boundary audit (empty), zero-`cgo` dependency audit (empty), schema parity checks, and live `api.Server` + built `web/dist` SPA + RFC 6455 WebSocket E2E all passed.
- **Windows Media Note:** Live Windows Server 2022 VM boot and AD promotion E2E remain external/pending user-supplied Windows Server 2022 evaluation ISO and `virtio-win.iso` media (verified up through `meteor image build win2022 --dry-run`, `OEMDRV` `autounattend.xml` + `unattend.xml` (`sysprep`) ISO generation, WinRM HTTPS/NTLM and Kerberos wire tests, and `x86_64-pc-windows-gnu` cross-compilation/clippy).

---

## 2. Resolved Original Drifts (`DRIFT-P2-01` - `DRIFT-P3-01`)

### `DRIFT-P2-01` [RESOLVED]: `meteor load` Misattributes `--timeout` (`context.DeadlineExceeded`) as Correlator Failure
- **Files Updated:** `orchestrator/internal/cli/load.go`, `orchestrator/internal/cli/cli_test.go`.
- **Resolution:**
  - Added `isContextStopErr(runCtx, err)` to ignore `context.DeadlineExceeded` from background streams (`whErrCh`, `corrErrCh`, and Bubble Tea shutdown) only when `runCtx` itself hit `--timeout`, without masking genuine downstream timeouts while `runCtx` remains active.
  - Extracted the headless execution and `mttdGrace` loop into `runLoadHeadless` and updated both `runLoadHeadless`, `runLoadTUI`, and `drainStreamErrors` to use `isContextStopErr`.
  - Added `TestRunLoadHeadlessTimeoutHandling` and a timeout subtest in `TestRunLoadTUIMonitorsStreamsAndDrainsAttackResults`.

### `DRIFT-P2-02` [RESOLVED]: Rust `meteor-bot` Fails Bracketed IPv6 C2 Endpoints & `IPCClient.SubscribeEvents` Skips HTTP Status Check
- **Files Updated:** `agent/src/client.rs`, `orchestrator/internal/adapters/c2/ipc.go`, `orchestrator/internal/adapters/c2/ipc_test.go`.
- **Resolution:**
  - Extracted `resolve_connect_target(&Uri)` in `agent/src/client.rs` to strip surrounding `[` and `]` from bracketed IPv6 literal hosts before `TcpStream::connect((host.as_str(), port))`. Added unit and async IPv6 loopback socket connection tests (`resolve_connect_target_strips_ipv6_brackets_and_preserves_hosts`, `resolve_connect_target_connects_to_ipv6_loopback_socket`).
  - Added `resp.StatusCode != http.StatusOK` guards in `IPCClient.SubscribeEvents` and `IPCClient.ListAgents` in `orchestrator/internal/adapters/c2/ipc.go`, verified by `TestIPCSubscribeRejectsNon200Status`.

### `DRIFT-P2-03` [RESOLVED]: `node.id` Schema Allows `..` Rejected by `images.Store` & `provisionADRole` Reboots on Already-Promoted Exit `0`
- **Files Updated:** `schemas/topology.schema.json`, `orchestrator/internal/core/config/schemas/topology.schema.json`, `orchestrator/internal/core/config/loader.go`, `orchestrator/internal/core/config/loader_test.go`, `orchestrator/internal/cli/provision_roles.go`, `orchestrator/internal/cli/cli_test.go`.
- **Resolution:**
  - Added `"not": { "pattern": "\\.\\." }` to `nodes.items.properties.id` in both `schemas/topology.schema.json` and the embedded copy in `orchestrator/internal/core/config/schemas/topology.schema.json` (using RE2-compatible schema negation), plus defense-in-depth `strings.Contains(node.ID, "..")` rejection in `validateTopologySemantics`.
  - Updated `provisionADRole` in `orchestrator/internal/cli/provision_roles.go` to invoke `SetPostRebootAuth` and `RebootAndWait` only when `res.ExitCode == 3010`, while still applying `SwitchAuthContext` when `res.ExitCode == 0`.
  - Added schema/loader rejection cases (`node..1`, `node..`), updated AD reboot tests for exit `3010`, and added `TestProvisionADRoleSkipsRebootOnExitZero`.

### `DRIFT-P3-01` [RESOLVED]: `templates/ad-domain-recon/scenario.yaml` Hardcoded LAN IPs & Multi-Port Exit Status
- **Files Updated:** `orchestrator/internal/core/engine/attack.go`, `orchestrator/internal/core/engine/attack_test.go`, `templates/ad-domain-recon/scenario.yaml`.
- **Resolution:**
  - Updated `resolveTargetHost` (via `resolveSelectorNode` and `resolveNodeTargetIP`) in `attack.go` to prefer non-management VLAN interfaces for target hosts before falling back to management IPs or node IDs.
  - Added `renderStepCommand` in `attack.go` supporting `{{target_ip}}`, `{{target_id}}`, `{{selector.<name>.ip}}`, and `{{selector.<name>.id}}` command payload interpolation prior to C2 dispatch and SHA-256 hashing.
  - Updated `templates/ad-domain-recon/scenario.yaml` to interpolate `{{target_ip}}` and track open ports across `53 88 389 445` with `found` counter (`test "$found" -gt 0`), verified by `TestAttackEnginePrefersNonMgmtIPAndInterpolatesCommand` and `TestCLIValidate`.

---

## 3. Additional Bugs Discovered & Fixed During Live Multi-VM KVM E2E

Running real KVM/QEMU guests against host `virtqemud` / `virtnetworkd` / `virtnwfilterd` surfaced 5 host-integration issues that mocked tests did not catch:

1. **Workspace `libvirt-qemu` Directory Traversal Permissions (`images/store.go`, `images/iso.go`, `cli/init.go`):**
   - `libvirt-qemu` could not traverse `0750` user directories (`~/.meteor`, `images/`, `overlays/<rangeID>/`, `seeds/<rangeID>/`) to access backing QCOW2s, CoW overlays, and seed ISOs.
   - Added `EnsureTraversePerm` (`mode | 0o111`) on workspace root, `images/`, `overlays/`, and `seeds/` directories (while keeping `cache/` private) and `0644` permissions on generated seed ISOs. Verified by `TestStoreEnsuresTraversePermissionsForLibvirtQEMU`.
2. **Libvirt `UpdateManagementNWFilter` UUID Conflict (`hypervisor/libvirt.go`, `hypervisor/libvirt_test.go`):**
   - Calling `NwfilterDefineXML` when dynamically opening the ephemeral HTTP staging port failed on live `virtnwfilterd` with `filter '...' already exists with uuid ...` because the updated XML omitted the existing filter's UUID.
   - Added `defineOrUpdateNWFilter` / `formatLibvirtUUID` / `injectNWFilterUUID` to look up existing filters and preserve `<uuid>` across updates. Verified in `TestLibvirtAdapterLifecycle` (with UUID enforcement in `fakeLibvirtClient`) and live `meteor apply`.
3. **Libvirt `nwfilter` Intra-Segment Reply Packet Drops (`hypervisor/network.go`, `hypervisor/libvirt_test.go`):**
   - On nftables-backed libvirt `nwfilter`, the priority `300` intra-segment rule defaulted to `statematch='true'`, causing libvirt to emit `ct direction original ct state established,new accept` and drop `ct direction reply` packets between VMs on the same segment.
   - Added `statematch='false'` to the priority `300` intra-segment `<rule>` in `BuildNWFilterXML` so VM-to-VM TCP traffic works bidirectionally across isolated lab bridges (`corp-vlan*`, `mgmt-net`).
4. **Linux `CIDATA` Seed ISO Attachment on Minimal Cloud Kernels (`hypervisor/domain_xml.go`, `hypervisor/libvirt_test.go`):**
   - Ubuntu 24.04 minimal cloud images (`ubuntu-24.04-minimal-cloudimg-amd64.img`) boot without an initramfs and compile `ahci` as a loadable module (`CONFIG_SATA_AHCI=m`, `CONFIG_VIRTIO_BLK=y`), so PID 1 `cloud-init-generator` (`ds-identify`) ran before `/dev/sr0` appeared on SATA and disabled `cloud-init.target`.
   - Attached Linux `SeedISOPath` as a read-only `virtio-blk` disk (`dev='vdb'`, `bus='virtio'`) and emitted SMBIOS `<sysinfo type='smbios'><system><entry name='serial'>ds=nocloud</entry></system></sysinfo>` (`<smbios mode='sysinfo'/>`) for Linux guests while keeping `cdrom`/`sata` for Windows `autounattend.xml`.
5. **Host Firewall (`ufw`) Advisory in `meteor doctor` (`cli/ops.go`, `cli/cli_test.go`):**
   - Hosts running `ufw` with `Default: deny (incoming)` drop VM-to-host TCP connections on `mbr-*` bridges (ephemeral staging, gRPC C2 `:50051`, SIEM webhook `:8443`).
   - Added non-fatal `[WARN] host-firewall` detection (`detectUFWEnabled("/etc/ufw/ufw.conf")`) in `meteor doctor` (and diagnostic bundle output), covered by `TestDetectUFWEnabled`.

---

## 4. Verification Summary (2026-12-03 Baseline)

- **Live Multi-VM KVM/QEMU E2E (Ubuntu 24.04 Cloud Guests on Isolated `/tmp/meteor-live-e2e`):**
  - Executed with temporary scoped UFW rule on `mbr-abc81046` (removed immediately afterward; zero persistent host firewall or `~/.meteor` changes).
  - `meteor init`, `meteor doctor`, `meteor image import` (SHA-256 verified), and `meteor validate` passed.
  - `meteor apply` booted `target-lin01` and `attacker-bot` via `virtqemud`/`virtnetworkd`/`virtnwfilterd`, applied cloud-init static dual-NIC Netplan configs, completed SSH readiness + SFTP mTLS cert deployment, served `meteor-bot-linux-amd64` over authenticated ephemeral HTTP staging on `10.251.0.1`, and started `meteor-bot.service`.
  - `meteor load` executed a 2-step scenario (`T1046` TCP port probe from `attacker-bot` to `target-lin01` at `192.168.30.10:22` via `{{target_ip}}` interpolation over `corp-vlan30`, followed by `T1033`) over TLS 1.3 mTLS C2 and correlated two TLS 1.3 authenticated Wazuh webhook alerts (`Detection: 100% (2/2) | Mean MTTD: 651ms`).
  - `meteor snapshot create`, `meteor snapshot revert`, `meteor stop`, `meteor destroy`, and `meteor cleanup` completed with zero orphaned domains, networks, or nwfilters.
- **Automated Checks (Post-Final-Edit):**
  - `make check`, `make build-agents`, Windows `cargo clippy --target x86_64-pc-windows-gnu --all-targets -- -D warnings`, `CGO_ENABLED=0 go test -count=1 ./...`, `go test -race -count=1 ./...`, and `cargo test` (`19/19`) all passed.

---

## 5. Full Codebase Re-Audit & Hardening Wave (2026-12-20)

A full Phase 1-5 re-audit against `ROADMAP.md` and `docs/adr/0001-initial-architecture.md` identified remaining infrastructure, provisioning, C2/TUI, template, and toolchain gaps. All findings were resolved across three verified branches merged cleanly into `main`:

1. **Hypervisor, SDN & Image Pipeline (`swarm-fixer-infra-2ed91d77`):**
   - Added pure-Go `LinuxLinkManager` (`orchestrator/internal/adapters/hypervisor/veth.go`) configuring bridge `vlan_filtering 1`, `vlan_default_pvid`, self PVID entries, and deterministic `mv-<hash>a`/`mv-<hash>b` `vEth` pairs with rollback and idempotent teardown.
   - Enforced fail-closed `nwfilter` rules in `RangeEngine.Apply`, `LibvirtAdapter.CreateNetwork`, and `LibvirtAdapter.CreateVM`.
   - Fixed UEFI `DestroyVM` (`DomainUndefineSnapshotsMetadata | DomainUndefineNvram | DomainUndefineTpm` with downgrade ladder), UEFI `pflash` external disk-only `SnapshotCreate`/`SnapshotRevert`, and synchronous `StopVM` shutoff polling.
   - Updated Windows Server 2022 golden builds (`images/iso.go`, `cli/image.go`) to emit `OEMDRV` (`autounattend.xml` + `unattend.xml`), generalize via `sysprep.exe /generalize /oobe /shutdown /quiet`, fail clearly when `OVMF_VARS` is missing, drop `qemu-guest-agent` apt installs from air-gapped Linux `CIDATA`, and add `meteor image seed-iso --range`.
2. **Provisioning, Ephemeral Staging, Telemetry & Templates (`swarm-fixer-provision-0cafc255`):**
   - Fixed `WinRMAdapter` Kerberos (`formatKerberosPrincipal`, AD FQDN `resolveKerberosSPN`, auto-generated `0600` `krb5.conf` with `Close()` cleanup) and wired `--ad-auth ntlm|kerberos` and `--krb5-conf` into `meteor apply`.
   - Locked `SSHAdapter.Upload` SFTP files to `0600` prior to streaming bytes.
   - Added `manifest.json` SHA-256 tracking and fail-closed verification in `staging.ArtifactCache` and `EphemeralServer`, added `meteor artifact put|list|sync` (`cli/artifact.go`), enforced fail-closed `.meteor.yaml` and `cache.List()` error propagation, and added guest-side SHA-256 verification before executing any staged binary/installer.
   - Released `WebhookListener.mu.RLock()` prior to blocking on legacy alert delivery (`telemetry/webhook.go`).
   - Added `templates/three-node-wazuh-lab/scenario.yaml` (Workgroup-safe Windows + Linux ART YAML paired with `attacker-bot` `[attacker, meteor-bot]`) and upgraded `templates/basic-ad-discovery/scenario.yaml` and `templates/ad-domain-recon/scenario.yaml` to valid inline ART YAML.
3. **Rust `meteor-bot`, C2 AttackEngine, Run-Scoped MTTD, TUI & E2E (`swarm-fixer-c2-865b31d0`):**
   - Added ART YAML `elevation_required` and `dependencies` parsing/logging plus empty-ID active-task `Abort` in `agent/src/art.rs`, `agent/src/host.rs`, and `agent/src/scheduler.rs`.
   - Upgraded `AttackEngine` to DAG-level parallel wave dispatch, fail-closed external ART YAML path containment (`EvalSymlinks` + 1 MiB cap), and per-run dispatched task ID tracking.
   - Enforced `ExpectedRuleIDs`, `ExpectedMitreIDs`, and run-scoped MTTD filtering (`SetTaskFilter` / `FilterMTTDRecordsByTaskIDs`) in `engine/mttd.go` and `cli/load.go`.
   - Upgraded Bubble Tea v2 TUI (`internal/tui/model.go`) with queued-vs-running task tracking, per-task `P`/`R`/`x` controls, accurate `+` prioritize targeting, `[C2:OFFLINE]` disconnect handling, and direct headless adapter tests (`internal/adapters/tui/tui_test.go`).
   - Hardened `TestThreeNodeWazuhLabEndToEnd` to validate unmodified `templates/three-node-wazuh-lab/topology.yaml` and `scenario.yaml` (executing `linux-system-info-discovery` on real `meteor-bot`), exercise real staging + PKI + TLS 1.3 mTLS + TLS 1.3 Bearer webhook + live `ControlStream` `Pause -> Prioritize -> Resume` + run-scoped 4-key MTTD + Bubble Tea v2 TUI rendering.
4. **Toolchain, Makefile & Gate Alignment:**
   - Aligned local `mise` `go@1.27.5` binaries (`golangci-lint`, `protoc-gen-go`, `protoc-gen-go-grpc`), added `make stage-artifacts`, aligned `.no-mistakes.yaml` on `agy -p`, and verified full `make check` (`25/25` Rust tests, all 13 Go test packages, `golangci-lint` `0 issues`), `make build-agents`, `make proto` zero-diff, `go test -race -count=1 ./...`, Hexagonal boundary, and `CGO_ENABLED=0` checks.

---

## 6. v0.2 Platform Expansion Integration & Verification (2026-12-20)

All five v0.2 workstreams were independently verified and merged cleanly into `main`, then cross-wired across the CLI, core engine, API server, Makefile, CI, and documentation (see [ADR 0002](./adr/0002-v02-platform-and-adapters.md)):

1. **Multi-Backend Hypervisor Adapters (`swarm-v2-hypervisors-74ff0198`):**
   - Added pure-Go `ProxmoxAdapter` (`/api2/json`), `VMwareAdapter` (`/api/session` + `/api/vcenter/*`), and `OpenTofuAdapter` (pure-Go HCL for `aws`/`gcp`/`azure`) plus `NewHypervisor` factory (`factory.go`), all implementing `ports.HypervisorPort` and `engine.HypervisorInspector`.
   - Cross-wired persistent `--hypervisor libvirt|proxmox|vmware|opentofu` (`METEOR_HYPERVISOR` / `hypervisor.*` Viper config) across `apply`, `stop`, `destroy`, `snapshot`, `doctor`, and `cleanup`.
2. **Built-In Fake Internet Node (`swarm-v2-fakeinet-a9e733b9`):**
   - Added pure-Go RFC 1035 UDP/TCP DNS and INetSim-compatible HTTP/HTTPS responder (`adapters/fakeinet`) with `RangePKI` dynamic SNI TLS, wildcard bind protection, `meteor fakeinet start`, and `templates/airgapped-c2-fakeinet/`.
   - Cross-wired `fake-internet` node role ordering and provisioning in `cli/provision_roles.go`, in-process `meteor load --fake-internet`, and schema/CLI validation tests for `templates/airgapped-c2-fakeinet/`.
3. **Multi-SIEM Telemetry & Purple Team Scoring (`swarm-v2-purple-siem-1cc66936`):**
   - Added `ELKNormalizer` (Kibana Detection Engine + Watcher + ECS + NDJSON), `CustomMappingNormalizer` (JSONPath `FieldMapping` with Splunk/Sentinel presets), Purple Team webhook ingestion (`/api/v1/webhooks/{provider}/triage|contain`), `engine.PurpleTracker`, and `meteor purple scorecard|triage|contain`.
   - Cross-wired `SIEMProvider` attribution in `engine.MTTDCorrelator`, full `domain.MTTDRecord` analyst/provider ingestion in `engine.PurpleTracker`, direct `StatePort.RecordTriage`/`RecordContainment` calls in `cli/purple.go`, and live `SubscribePurpleEvents` -> `PurpleTracker` -> `StatePort` persistence in `cli/load.go`.
4. **Pure-Go PostgreSQL `StatePort` & Multi-User RBAC API Server (`swarm-v2-core-api-adbab245`):**
   - Added pure-Go `pgx/v5` PostgreSQL adapter (`adapters/state/postgres.go`), unified `state.OpenStore`, RBAC (`viewer`/`operator`/`admin`), SHA-256 API tokens, owner-scoped ranges, `adapters/api` REST + RFC 6455 WebSocket (`coder/websocket`) server with `os.OpenRoot` SPA handler, and `meteor serve`.
   - Cross-wired persistent `--state-dsn` (`METEOR_STATE_DSN`) and `--state-key-file` uniformly across all CLI commands (`init`, `apply`, `load`, `stop`, `destroy`, `snapshot`, `doctor`, `cleanup`, `tui`, `serve`, `purple`).
5. **React + TypeScript Web Dashboard & Topology Visualizer (`swarm-v2-dashboard-24140303`):**
   - Added `web/` React 19 + TypeScript + Vite SPA featuring interactive SVG `TopologyVisualizer`, `PurpleScorecard`, `C2Console`, and `AuthGate` with zero mock data (`4 files, 19/19` Vitest tests).
   - Wired `make test-web`, `make build-web`, `make check`, `.github/workflows/ci.yml` (`oven-sh/setup-bun@v2`), and `TestDashboardAndAPILiveE2E` verifying `api.Server` serving the built `web/dist` bundle alongside live REST and RFC 6455 WebSocket streaming.
6. **Full Verification Gate Results:**
   - `make check` (`gofmt`, `go vet`, `golangci-lint` `0 issues`, `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `web` typecheck + `19/19` Vitest + `vite build`, all **16** Go test packages, `25/25` Rust tests, static builds): **PASS**.
   - `make build-agents` (`x86_64-unknown-linux-musl` + `x86_64-pc-windows-gnu`): **PASS**.
   - `make proto`: **PASS (0 diff)**.
   - `CGO_ENABLED=0 go test -count=1 ./...` and `go test -race -count=1 ./...`: **PASS (16/16 packages)**.
   - Hexagonal boundary audit, zero-`cgo` dependency audit, and zero em-dash audit: **PASS (clean)**.
