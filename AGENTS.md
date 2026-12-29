# METEOR - Agent Instructions

**METEOR** (built under the **X-afe** community) is an open-source Cyber Range Orchestrator-as-Code (CROaC) that deploys realistic isolated lab topologies (KVM/QEMU, Proxmox VE, VMware vSphere, and OpenTofu cloud providers), executes modular Atomic Red Team (ART) attack chains via a lightweight Rust agent, and computes automated Purple Team Mean Time to Detect / Triage / Contain (MTTD/MTTT/MTTC) scores from live SIEM telemetry.

This file is the **cross-tool source of truth**. Tool-specific bridges (`GEMINI.md`, `CLAUDE.md`) stay thin and must not duplicate rules.

## Repository Map

| Path | Purpose |
| :--- | :--- |
| `orchestrator/` | Go 1.27+ (`CGO_ENABLED=0`) core engine, Hexagonal ports/adapters, REST/WS API server, CLI, and Bubble Tea v2 TUI |
| `agent/` | Rust (`tokio`, `tonic` v0.14.9, `rustls`, `windows-rs`) `meteor-bot` attack agent |
| `web/` | React 19 + TypeScript + Vite Web Dashboard & interactive SVG Network Topology Visualizer |
| `proto/` | Shared gRPC `.proto` contracts (`meteor.c2.v1.AgentService`) |
| `schemas/` | JSON Schemas validating decoupled `topology.yaml` and `scenario.yaml` files |
| `templates/` | MIT-licensed reference topologies and Atomic Red Team attack scenarios |
| `docs/` | `ROADMAP.md`, `AUDIT-DRIFT-REPORT.md`, and Architecture Decision Records (`docs/adr/`) |
| `.agents/` | Project-local agent rules and skills |
| `Makefile` | Unified build, codegen, lint, test, and check entrypoints |

## Commands

```bash
make check            # Run lint, web checks/build, Go+Rust tests, and static builds
make lint             # Run gofmt/go vet/golangci-lint, cargo fmt/clippy, web typecheck, and JSON Schema checks
make test             # Run Go (CGO_ENABLED=0) and Rust unit/integration tests
make test-web         # Run Web Dashboard TypeScript checks and Vitest suite
make build            # Build static meteor binary and meteor-bot agent
make build-web        # Build production Web Dashboard SPA bundle (web/dist)
make build-agents     # Cross-compile Linux musl and Windows PE meteor-bot binaries
make stage-artifacts  # Build and sync meteor-bot binaries into ~/.meteor/cache/artifacts/
make proto            # Regenerate Go protobuf/gRPC stubs from proto/ (Rust compiles via agent/build.rs)
```

## Toolchain & Architecture Constraints

- **Go Orchestrator (`orchestrator/`):** Always target **Go 1.27+** with **`CGO_ENABLED=0`** (pure-Go `digitalocean/go-libvirt`, Proxmox/VMware REST, OpenTofu HCL, `kdomanski/iso9660`, pure-Go SQLite and PostgreSQL `pgx/v5` via GORM, `coder/websocket`, native `crypto/ssh` + `masterzen/winrm`). Never introduce `cgo` dependencies.
- **Hexagonal Boundaries:** Domain logic in `orchestrator/internal/core/` must depend only on `orchestrator/internal/core/ports/` (`HypervisorPort`, `ProvisionerPort`, `TelemetryPort`, `StatePort`, `AgentC2Port`) and core-local composition interfaces (`AssetPreparer`, `RangeProvisioner`, `HypervisorInspector`), never directly on concrete adapters, CLI, or TUI packages.
- **Rust Agent (`agent/`):** Maintain strict `cargo fmt` and `cargo clippy --all-targets -- -D warnings` cleanliness. Cross-compilation targets are `x86_64-unknown-linux-musl` and `x86_64-pc-windows-gnu`/MSVC.
- **Web Dashboard (`web/`):** React 19 + TypeScript + Vite managed with `bun` (`bun run typecheck`, `bun run test`, `bun run build`). Zero mock data in `web/src/`; `web/node_modules/` and `web/dist/` stay ignored.
- **Atomic `/proto` Updates:** Changes to `proto/meteor/c2/v1/agent.proto` must keep Go (`orchestrator/pkg/c2v1/`) and Rust (`agent/build.rs`) contracts synchronized in the same PR.
- **Security Split:** Ephemeral staging serves only `manifest.json`-tracked, SHA-256 verified (host and guest) non-secret installers on a verified local IP (management bridge IP by default, or `--orchestrator-addr`/`--orchestrator-bind` for remote hypervisors, upgraded to TLS 1.3 via `RangePKI` whenever off the local bridge) with a per-deploy bearer token; mTLS certificates, private keys, and credentials travel strictly over encrypted SSH (`0600` SFTP) and WinRM (NTLM/Kerberos).
- **Dual Licensing:** Core Engine, Agent, Web Dashboard & Proto (`orchestrator/`, `agent/`, `web/`, `proto/`) are licensed under **MPL-2.0**. Community topologies and scenarios (`templates/`) are licensed under **MIT**.
- **Prose & Docs:** Never use em-dashes in docs, comments, or commit messages; use standard hyphens (`-`) or colons (`:`). Keep `docs/` and `docs/adr/` updated when architecture or public ports change.
- **No Secrets:** Never commit `.env` files, private keys, or range credentials.
