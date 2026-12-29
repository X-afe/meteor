# ADR 0004: Configurable Range Certificate Lifetime and Fail-Fast Expiry

- **Status**: Accepted
- **Date**: 2026-12-29
- **Amends**: ADR 0001 (section 5: Ephemeral Per-Range PKI)

## Context

`meteor apply` previously created each range's ephemeral Root CA and node certificates with a hardcoded 24-hour TTL (`24 * time.Hour`). Neither `LoadRangePKI` nor `issueLeaf` checked whether the CA had expired: once `caCert.NotAfter < now - 5m`, `issueLeaf` clamped `NotAfter` to `caCert.NotAfter` while keeping `NotBefore = now - 5m`, silently signing invalid leaf certificates with `NotAfter < NotBefore`. That broke all three TLS consumers in `meteor load`: C2 mTLS (`:50051`), SIEM webhook TLS (`:8443`), and Fake Internet dynamic SNI HTTPS.

## Decision

Adopt **Options A and B now**, and defer **Option C**:

1. **Fail Fast on Expired CAs (Option A):**
   - Export `pki.ErrCAExpired` and check CA validity in both `LoadRangePKI` and `issueLeaf` before generating keys or signing.
   - Return clear remediation in `meteor load` pointing to `meteor destroy --range <id>` and `meteor apply --cert-ttl ...`.
   - Warn in `meteor load` when the remaining CA lifetime is shorter than `--timeout`.
   - Surface CA expiry status in `meteor doctor` and a new `meteor status` command (supporting `--range` and `--json`).

2. **Configurable Lifetime at `apply` (Option B):**
   - Add `--cert-ttl` (default `24h`, bounded to `5m..720h` / 30 days) on `meteor apply`, with Viper fallback `apply.cert-ttl`.
   - When `meteor load` calls `LoadRangePKI(rangeID, 0, ...)`, inherit the remaining CA lifetime instead of clamping server certs to 24 hours.

3. **Deferred Live Renewal (Option C):**
   - Live certificate rotation is deferred until multi-day running labs become common. Note that rotating *before* CA expiry only reissues leaf certificates over SSH/WinRM, whereas rotating *after* CA expiry requires redistributing `ca.crt` across all VMs and SIEM trust stores.

## Consequences

- **Positive:** Expired ranges fail immediately with actionable messages instead of silently signing invalid leaf certs; multi-day labs can declare an appropriate TTL up to 30 days at `apply` time; operators can inspect CA expiration directly via `meteor status` and `meteor doctor`.
- **Tradeoffs:** Longer TTLs must be chosen at `apply` time until live renewal (Option C) is implemented.
