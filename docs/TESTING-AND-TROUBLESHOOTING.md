# Testing and Troubleshooting

---

## 1. Running Tests and Quality Gates

### Full CI Check

```bash
make check
```

Runs `lint`, `test-web`, `build-web`, `test`, and `build` in sequence.

### Per-Component Commands

```bash
# Lint everything (gofmt, go vet, golangci-lint, cargo fmt, cargo clippy -D warnings, web typecheck, JSON schemas)
make lint

# Go orchestrator (CGO_ENABLED=0)
cd orchestrator && CGO_ENABLED=0 go test -v ./...
cd orchestrator && CGO_ENABLED=0 go test -run TestName ./internal/core/engine/...

# Rust meteor-bot agent
cd agent && cargo test
cd agent && cargo clippy --all-targets -- -D warnings

# Web Dashboard (React 19 + TypeScript + Vitest)
cd web && bun install --frozen-lockfile && bun run typecheck && bun run test
```

### CI Invariant Checks

Reproduce the two architecture checks enforced in `.github/workflows/ci.yml`:

```bash
# 1. Hexagonal boundary: core must not import adapters, cli, or tui
! grep -rnE "internal/adapters|internal/cli|internal/tui" orchestrator/internal/core --exclude="*_test.go"

# 2. Zero CGO dependencies across the entire Go orchestrator
test -z "$(cd orchestrator && CGO_ENABLED=0 go list -deps -f '{{if .CgoFiles}}{{.ImportPath}}{{end}}' ./...)"
```

---

## 2. Local Web Dashboard Development

Run the API server in one terminal and the Vite dev server in another:

```bash
# Terminal 1: API server on loopback (no auth token needed for local dev)
./bin/meteor serve --listen 127.0.0.1:8080

# Terminal 2: Vite dev server with hot reload
cd web && bun run dev
```

For production-like testing with the compiled SPA embedded:

```bash
make build-web
./bin/meteor serve --listen 127.0.0.1:8080 --web-dir ./web/dist
```

---

## 3. Troubleshooting Runbook

### Start with `meteor doctor`

Always begin with preflight diagnostics:

```bash
./bin/meteor doctor
./bin/meteor doctor --bundle ./diag.tar.gz   # Sanitized support bundle
```

### Libvirt Socket or Permission Errors

- Symptom: `meteor apply` or `meteor doctor` fails connecting to libvirt.
- Fix: Verify `libvirtd` (or modular `virtqemud`/`virtnetworkd`) is running and your user belongs to the `libvirt` and `kvm` groups. You can pass an explicit socket via `--libvirt-socket /run/libvirt/virtqemud-sock` or `METEOR_LIBVIRT_SOCKET`.

### Orphaned `meteor-*` Domains or Networks

- Symptom: Previous failed `apply` or interrupted run left behind libvirt domains or bridges.
- Fix: Inspect first, then force cleanup:

```bash
./bin/meteor cleanup
./bin/meteor cleanup --force
```

### Windows Server 2022 Baseline Note

- METEOR pins **Windows Server 2022** (`win2022-base`) as the supported Windows baseline because Windows Server 2025 exhibits QEMU/UEFI boot-loop regressions under current configurations.
- Always import `virtio-win.iso` with `meteor image import-virtio` before running `meteor image build win2022`.

### WinRM / Kerberos Authentication Failures

- By default `meteor apply` uses `--ad-auth ntlm`.
- When using `--ad-auth kerberos`, ensure the domain controller role (`ad-dc`) completed promotion and reboot, and pass `--krb5-conf <path>` if your environment uses a custom realm/KDC layout.
- Increase `--provision-timeout` (e.g., `10m`) when booting multiple Windows VMs simultaneously on constrained hardware.

### Rust Cross-Compilation Failures

- Symptom: `make build-agents` fails with missing `musl-gcc` or `x86_64-w64-mingw32-gcc`.
- Fix: Install `musl-tools` and `gcc-mingw-w64-x86-64`, and ensure both Rust targets are installed:

```bash
rustup target add x86_64-unknown-linux-musl x86_64-pc-windows-gnu
```

### `meteor serve` Refuses to Bind `0.0.0.0`

- Behavior: Intentional fail-closed guardrail.
- Fix: Pass `--auth-required=true` with `--bootstrap-admin-token <token>` (and ideally `--tls-cert` / `--tls-key`).

### `meteor fakeinet start` Refuses `0.0.0.0` or `::`

- Behavior: Intentional fail-closed guardrail.
- Fix: Bind to a specific management or lab interface IP (`--bind 10.20.0.2`), or explicitly opt in with `--allow-wildcard`.

### PostgreSQL or State Encryption Key Issues

- Verify `METEOR_STATE_DSN` uses a valid `postgres://...` URI and that the database accepts connections.
- When using `--state-key-file` / `METEOR_STATE_KEY_FILE`, the file must contain an exact **32-byte** AES-256-GCM key. Do not rotate or lose the key without migrating encrypted rows.

### `protoc` Missing When Regenerating `/proto`

- `make proto` requires `protoc`, `protoc-gen-go`, and `protoc-gen-go-grpc` on `PATH`.
- The Rust agent compiles `proto/meteor/c2/v1/agent.proto` automatically via `agent/build.rs` during `cargo build`.
