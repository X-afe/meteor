## Summary

<!-- Describe what this PR changes and why. Link related issues if applicable. -->

## Type of Change

- [ ] Bug fix
- [ ] New feature
- [ ] Refactor / cleanup
- [ ] Documentation / ADR
- [ ] Community template (`templates/`)
- [ ] CI / tooling / dependencies

## Testing

<!-- Describe how you verified this change (commands run, lab/E2E results). -->

## Checklist

- [ ] `make check` passes locally (Go `CGO_ENABLED=0`, Rust `fmt`/`clippy`, Web typecheck/tests, JSON schemas)
- [ ] No secrets, private keys, or range credentials included
- [ ] Dual-licensing respected: changes in `orchestrator/`, `agent/`, `web/`, and `proto/` are `MPL-2.0`; changes in `templates/` are `MIT`
- [ ] Documentation and/or ADRs updated if public interfaces or architecture changed
