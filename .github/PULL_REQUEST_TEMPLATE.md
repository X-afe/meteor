<!-- Title: type(scope): subject, for example fix(c2,agent): resume paused tasks. It becomes the commit message on main. -->

## What and why

<!-- Short summary. Link the issue: Closes #xx -->

## Areas touched

<!-- engine, hypervisor, provisioner, telemetry, c2, fakeinet, api, cli, agent, web, templates, docs, ci -->

## Evidence

<!-- For each thing this change must do: the test, the command and its result, or the screenshot that shows it. Redact credentials. -->

## Checklist

- [ ] `make check` passes locally (Go `CGO_ENABLED=0`, Rust `fmt`/`clippy`, Web typecheck/tests, JSON schemas)
- [ ] No secrets, private keys, or range credentials included
- [ ] Dual-licensing respected: `orchestrator/`, `agent/`, `web/`, and `proto/` are `MPL-2.0`; `templates/` is `MIT`
- [ ] Documentation updated, and an ADR added if a port, public interface, or the architecture changed

If it applies (delete the other lines):

- [ ] `agent/` or `proto/`: `make build-agents` passes, and Go stubs and Rust code are updated together
- [ ] `schemas/`: the embedded copy in `orchestrator/internal/core/config/schemas/` and the Go validator match
- [ ] `templates/`: `meteor validate` passes and the catalog in `docs/AUTHORING-GUIDES.md` is updated
- [ ] Networking or staging: outbound traffic stays default-deny, and no secret goes through HTTP staging

## Not verified

<!-- What you could not test (no Proxmox or vSphere, no Windows guest, no live SIEM...). Write "nothing" if everything is verified. -->
