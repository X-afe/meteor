# Contributing to METEOR

Thanks for your interest in improving **METEOR** (built under the **X-afe** community). Contributions of code, bug reports, documentation, and community lab templates are welcome.

---

## 1. Development Environment

Ensure you have the toolchains listed in [docs/GETTING-STARTED.md](./docs/GETTING-STARTED.md):

- Go **1.27.4+** (`CGO_ENABLED=0`)
- Rust stable (`rustfmt`, `clippy`, targets `x86_64-unknown-linux-musl` and `x86_64-pc-windows-gnu`)
- Bun (for `web/`)
- `musl-tools`, `gcc-mingw-w64-x86-64`, `qemu-utils`
- Optional: `golangci-lint`, `protoc` + `protoc-gen-go` + `protoc-gen-go-grpc`

Run `make check && make build-agents` once to confirm a green baseline before editing.

---

## 2. Engineering Rules

1. **Zero `cgo` in Go**: All dependencies in `orchestrator/` must compile with `CGO_ENABLED=0`. Never add `cgo` packages.
2. **Hexagonal Boundaries**: Production code in `orchestrator/internal/core/` must import only `orchestrator/internal/core/ports/` and core-local interfaces (`AssetPreparer`, `RangeProvisioner`, `HypervisorInspector`), never `internal/adapters/*`, `internal/cli`, or `internal/tui`.
3. **Strict Rust Hygiene**: `agent/` must pass `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings`.
4. **No Mock Data in Web UI**: `web/src/` must consume real REST and WebSocket payloads from `meteor serve` (zero hardcoded mock fixtures in production code).
5. **Atomic `/proto` Changes**: Any change to `proto/meteor/c2/v1/agent.proto` must update Go stubs (`make proto` -> `orchestrator/pkg/c2v1/`) and Rust agent code (`agent/build.rs` + `agent/src/`) in the same PR.
6. **Security Split**: Never serve private keys, certificates, or credentials via the ephemeral HTTP staging server. Keep all staging artifacts SHA-256 verified and `manifest.json`-tracked.
7. **Prose Style**: Do not use em-dashes in docs, comments, commit messages, or PR descriptions. Use standard hyphens (`-`) or colons (`:`).
8. **No Secrets**: Never commit `.env` files, private keys, tokens, or lab credentials.
9. **Dual Licensing**:
   - Files in `orchestrator/`, `agent/`, `web/`, and `proto/` are **MPL-2.0** (include `// SPDX-License-Identifier: MPL-2.0` at the top of new Go/Rust/TS files).
   - Files in `templates/` are **MIT** (set `metadata.license: MIT` in YAML manifests).

---

## 3. Common Extension Recipes

### Add a New `HypervisorPort` Adapter

1. Create `orchestrator/internal/adapters/hypervisor/<provider>.go` implementing both `ports.HypervisorPort` and `engine.HypervisorInspector`.
2. Add a `<Provider>Config` struct with `yaml` and `json` tags and enforce fail-closed default-deny egress on created networks/security groups.
3. Register the provider constant and case in `orchestrator/internal/adapters/hypervisor/factory.go` (`ProviderConfig` + `NewHypervisor`).
4. Wire Viper config mapping in `buildHypervisorConfig` inside `orchestrator/internal/cli/lifecycle.go`.
5. Add unit tests using mocked HTTP/command runners and document the `.meteor.yaml` snippet in [docs/DEPLOYMENT.md](./docs/DEPLOYMENT.md).

### Add a New SIEM Webhook Normalizer

1. Add a normalizer implementing the telemetry normalization interface in `orchestrator/internal/adapters/telemetry/normalizers.go` (or reuse `CustomMappingNormalizer` with a new preset for Splunk/Sentinel-style JSON).
2. Wire the provider name into webhook dispatch in `orchestrator/internal/adapters/telemetry/webhook.go` (preserving constant-time Bearer auth before provider lookup).
3. If adding a new `telemetry.provider` enum value, update `schemas/topology.schema.json` and the Go config validator in the same PR.
4. Add fixture-based unit tests in `orchestrator/internal/adapters/telemetry/` and document it in [docs/DEPLOYMENT.md](./docs/DEPLOYMENT.md).

### Evolve the gRPC C2 Contract (`/proto`)

1. Edit `proto/meteor/c2/v1/agent.proto`.
2. Run `make proto` to regenerate `orchestrator/pkg/c2v1/`.
3. Update `orchestrator/internal/adapters/c2/` and `agent/src/` (Rust compiles via `agent/build.rs`).
4. Keep changes backward-compatible where practical and run `make check && make build-agents`.

### Add a Community Template (`templates/`)

1. Create `templates/<template-name>/` with `topology.yaml` and/or `scenario.yaml` using `license: MIT`.
2. Validate strictly with `./bin/meteor validate -t ... -s ...`.
3. Add a row to the template catalog in [docs/AUTHORING-GUIDES.md](./docs/AUTHORING-GUIDES.md).

---

## 4. Issues, Labels, and PR Titles

- Open issues with one of the forms (bug, feature, template, task, spike, decision, docs). Report security flaws [privately](https://github.com/X-afe/meteor/security/advisories/new), never in an issue.
- The **Area** answers (and **Severity** when a bug is first opened without a `severity:*` label) become labels (`.github/workflows/issue-labels.yml`). Body edits never add, overwrite, or remove `priority:*` or `severity:*` labels, and `priority:*` is strictly assigned by maintainers via labels. A new issue keeps `status:triage` until a maintainer sets its `priority:*` label, plus `severity:*` for a bug.
- PRs are squash-merged, so the PR title becomes the commit message. It must follow Conventional Commits: `type(scope): subject`, for example `fix(c2,agent): resume paused tasks`, or GitHub's default `Revert "<title>"`. Use the area names as scopes.
- Labels are listed in `.github/labels.json`. After changing that file, a maintainer applies it (this creates and updates labels, and deletes none):

```bash
jq -r '.[] | [.name, .color, .description] | @tsv' .github/labels.json |
  while IFS=$'\t' read -r name color description; do
    gh label create "$name" --repo X-afe/meteor --color "$color" --description "$description" --force
  done
```

---

## 5. Pull Request Checklist

Before opening a PR:

- [ ] `make check` passes locally with zero errors
- [ ] `make build-agents` succeeds (if `agent/` or `proto/` changed)
- [ ] Hexagonal boundary check and `CGO_ENABLED=0` dependency check pass
- [ ] New/updated YAML templates pass `./bin/meteor validate`
- [ ] Relevant docs in `docs/` (and an ADR in `docs/adr/` for major architectural changes) are updated
- [ ] No stray build artifacts (`web/dist/`, `web/node_modules/`, `.meteor.db`) or secrets are staged
- [ ] SPDX license headers match the monorepo split (MPL-2.0 for core/agent/web/proto, MIT for templates)
