# Deployment Guide

METEOR supports single-user local KVM/QEMU labs, remote hypervisors (Proxmox VE, VMware vSphere), public cloud labs (OpenTofu on AWS/GCP/Azure), air-gapped C2 simulations with Fake Internet, multi-SIEM Purple Team ingestion, and multi-user PostgreSQL + Web Dashboard deployments.

---

## 1. Configuration Hierarchy

Viper resolves settings in the following order (highest precedence first):

1. CLI flags (e.g., `--hypervisor proxmox`, `--state-dsn ...`)
2. Environment variables with prefix `METEOR_` (`-` and `.` become `_`, e.g., `METEOR_HYPERVISOR`, `METEOR_STATE_DSN`, `METEOR_STATE_KEY_FILE`)
3. `.meteor.yaml` in the current working directory
4. `.meteor.yaml` in `--home-dir` (defaults to `~/.meteor/.meteor.yaml`)

### Global Flags

| Flag | Default | Env Variable | Description |
| :--- | :--- | :--- | :--- |
| `--home-dir` | `~/.meteor` | `METEOR_HOME_DIR` | Golden images, artifact cache, and Unix IPC sockets |
| `--state-db` | `.meteor.db` | `METEOR_STATE_DB` | Local SQLite database path |
| `--state-dsn` | *(empty)* | `METEOR_STATE_DSN` | `postgres://...` or SQLite path (overrides `--state-db`) |
| `--state-key-file` | *(empty)* | `METEOR_STATE_KEY_FILE` | Path to 32-byte AES-256-GCM state encryption key |
| `--hypervisor` | `libvirt` | `METEOR_HYPERVISOR` | `libvirt`, `proxmox`, `vmware`, or `opentofu` (`terraform` alias) |
| `--libvirt-socket` | *(auto-detect)* | `METEOR_LIBVIRT_SOCKET` | Explicit libvirt Unix socket path |
| `-v`, `--verbose` | `false` | `METEOR_VERBOSE` | Verbose diagnostic output |

---

## 2. Hypervisor Backends

Select a backend with `--hypervisor <type>` or `hypervisor.type` in `.meteor.yaml`.

For remote hypervisors (`proxmox`, `vmware`, `opentofu`) where the topology management bridge IP is not assigned to a local interface on the orchestrator host, pass `--orchestrator-addr` (reachable IP or hostname advertised to guests for staging, C2 `50051`, and SIEM webhooks) and, when using a hostname, `--orchestrator-bind` (local interface IP to bind). Ephemeral staging automatically upgrades to **TLS 1.3** using `RangePKI` whenever it leaves the local management bridge (or when `--staging-tls` is set). These values are persisted on the range record and reused by `meteor load`.

```bash
./bin/meteor apply -t topology.yaml \
  --hypervisor proxmox \
  --orchestrator-addr 10.10.0.5
```

### Local KVM/QEMU (`libvirt`)

Auto-detects monolithic or modular libvirt sockets when `socket_path` is omitted.

```yaml
hypervisor:
  type: libvirt
  libvirt:
    socket_path: ""
```

### Proxmox VE (`proxmox`)

Uses the native HTTPS `/api2/json` REST API with `PVEAPIToken` authentication, SDN VNet provisioning, default-deny QEMU firewall rules, and multi-node UPID polling.

```yaml
hypervisor:
  type: proxmox
  proxmox:
    endpoint: "https://pve.lab.internal:8006"
    node: "pve1"
    user: "meteor@pve"
    token_id: "orchestrator"
    token_secret: "<replace-with-token-secret>"
    storage: "local-lvm"
    iso_storage: "local"
    sdn_zone: "meteorz"
    default_bridge: "vmbr0"
    template_vmids:
      ubuntu-24.04-base: 9000
      win2022-base: 9001
    vmid_min: 9000
    vmid_max: 9999
    ca_cert_path: "~/.meteor/certs/pve-ca.pem"
    insecure_skip_verify: false
    request_timeout: 30s
    task_poll_interval: 500ms
    task_timeout: 5m
```

### VMware vSphere (`vmware`)

Uses the native HTTPS `/api/session` and `/api/vcenter/*` REST API with distributed portgroups and automatic session refresh.

```yaml
hypervisor:
  type: vmware
  vmware:
    endpoint: "https://vcenter.lab.internal"
    username: "meteor@vsphere.local"
    password: "<replace-with-password>"
    datacenter: "LabDC"
    cluster: "LabCluster"
    resource_pool: "METEOR"
    folder: "meteor-ranges"
    datastore: "vsanDatastore"
    distributed_switch: "DSwitch-Lab"
    ca_cert_path: "~/.meteor/certs/vcenter-ca.pem"
    insecure_skip_verify: false
    request_timeout: 30s
    stop_poll_interval: 500ms
    stop_timeout: 2m
```

### OpenTofu / Terraform Cloud (`opentofu`)

Generates deterministic pure-Go HCL targeting `aws`, `gcp`, or `azure` with default-deny egress security rules, and invokes the `tofu` (or `terraform`) CLI.

```yaml
hypervisor:
  type: opentofu
  opentofu:
    cloud_provider: "aws"        # aws, gcp, or azure
    binary: "tofu"               # tofu or terraform
    work_dir: "~/.meteor/tofu"
    region: "us-east-1"
    vpc_cidr: "10.0.0.0/16"
    default_image: "ami-0123456789abcdef0"
    image_map:
      ubuntu-24.04-base: "ami-0123456789abcdef0"
      win2022-base: "ami-0fedcba9876543210"
    # GCP only:
    # project_id: "my-gcp-project"
    # zone: "us-central1-a"
    # Azure only:
    # subscription_id: "00000000-0000-0000-0000-000000000000"
    # resource_group: "meteor-rg"
    env: []
```

---

## 3. Active Directory and Windows Provisioning

For Active Directory labs such as `templates/ad-domain-lab/`:

- `ad-dc` / `domain-controller` nodes are promoted first, rebooted, and switched from Workgroup to Domain auth context (`SwitchAuthContext`).
- `ad-member` / `domain-member` nodes are joined to the domain after the DC is ready.
- Choose post-promotion WinRM authentication with `--ad-auth`:
  - `ntlm` (default)
  - `kerberos` (optionally supply `--krb5-conf <path>`; otherwise METEOR auto-generates a `0600` `krb5.conf` pointing at the range's `ad-dc` node)

```bash
./bin/meteor apply \
  -t templates/ad-domain-lab/topology.yaml \
  --ad-auth kerberos
```

For multi-day labs, pass `--cert-ttl` (default `24h`, range `5m`..`720h` / 30 days) to `meteor apply`. Inspect range health and CA expiration anytime with:

```bash
./bin/meteor status
./bin/meteor status --range <range-id> --json
./bin/meteor doctor
```

---

## 4. Air-Gapped C2 with Fake Internet

METEOR includes an INetSim-compatible pure-Go Fake Internet responder (`RFC 1035` UDP/TCP DNS supporting `A`/`AAAA`/`CNAME`/`MX`/`TXT`/`ANY`, plus HTTP/HTTPS with dynamic SNI certificates signed by `RangePKI` or an ephemeral CA).

### Standalone Mode

```bash
./bin/meteor fakeinet start \
  --bind 10.20.0.2 \
  --dns-port 5353 \
  --http-port 8080 \
  --https-port 8443 \
  --sinkhole-ip 10.20.0.2 \
  --log-file ./fakeinet-audit.jsonl
```

Optional flags:

- `--config <yaml-or-json>`: Custom DNS records and HTTP routes
- `--sinkhole-ipv6 <ip>`: Catch-all IPv6 address for unmatched `AAAA` queries
- `--allow-wildcard`: Explicitly permit binding to `0.0.0.0` or `::` (refused by default)
- Set any port flag to `-1` to disable that protocol listener

### In-Process During Scenario Execution

```bash
./bin/meteor load \
  --range <range-id> \
  -s templates/airgapped-c2-fakeinet/scenario.yaml \
  --fake-internet \
  --fake-internet-bind 10.250.0.1
```

Default in-process ports are DNS `5353`, HTTP `8080`, and HTTPS `8444` (chosen to avoid colliding with the SIEM webhook port `8443`).

---

## 5. Multi-SIEM Webhook Ingestion and Purple Team Scoring

The webhook listener enforces TLS 1.3 and constant-time Bearer token authentication on all ingestion routes:

| Method & Path | Purpose |
| :--- | :--- |
| `GET /healthz` | Liveness check |
| `POST /api/v1/webhooks/{provider}` (alias `/webhook/{provider}`) | Normalized SIEM alert ingestion (`wazuh`, `elk`, `custom`) |
| `POST /api/v1/webhooks/{provider}/triage` (alias `/webhook/{provider}/triage`) | Record analyst triage milestone (`MTTT`) |
| `POST /api/v1/webhooks/{provider}/contain` (alias `/webhook/{provider}/contain`) | Record containment milestone (`MTTC`) |

Supported providers configured in `topology.yaml` under `telemetry.provider`:

- **`wazuh`**: Native Wazuh manager webhook integration
- **`elk`**: Kibana Detection Engine (`context.alerts[]` / `context.alert`), Watcher (`hits.hits[]._source`), and NDJSON payloads with ECS `host.ip` filtering
- **`custom`**: Declarative JSONPath `FieldMapping` with built-in presets for **Splunk** and **Microsoft Sentinel**

Compute scorecards or record milestones from the CLI:

```bash
./bin/meteor purple scorecard --range <range-id>
./bin/meteor purple scorecard --range <range-id> --json
./bin/meteor purple triage --range <range-id> --task <task-id> --analyst "soc1" --notes "Escalated"
./bin/meteor purple contain --range <range-id> --task <task-id> --analyst "soc1" --action "kill-process"
```

---

## 6. Multi-User Server Mode (PostgreSQL + Web Dashboard)

Build the Web Dashboard first:

```bash
make build-web
```

### Local Loopback Mode (Single User, SQLite)

```bash
./bin/meteor serve \
  --listen 127.0.0.1:8080 \
  --web-dir ./web/dist
```

### Production Multi-User Mode (PostgreSQL + TLS 1.3 + RBAC)

`meteor serve` refuses to bind a non-loopback address without `--auth-required=true`, validates `Host` headers against the listen address (plus loopback aliases when bound to loopback, and optional `--allowed-hosts`; wildcard binds such as `0.0.0.0` or `::` with `--auth-required=true` only enforce a `Host` allowlist when `--allowed-hosts` is explicitly configured), rejects disallowed cross-origin mutating requests, and requires `Content-Type: application/json` on mutating `/api/` routes.

```bash
export METEOR_STATE_DSN="postgres://meteor:password@db.internal:5432/meteor?sslmode=require"
export METEOR_STATE_KEY_FILE="/etc/meteor/state.key"

./bin/meteor serve \
  --listen 0.0.0.0:8443 \
  --auth-required=true \
  --bootstrap-admin-user admin \
  --bootstrap-admin-token "<strong-random-token>" \
  --web-dir ./web/dist \
  --tls-cert /etc/meteor/server.crt \
  --tls-key /etc/meteor/server.key \
  --allowed-hosts "meteor.internal" \
  --cors-origins "https://meteor.internal"
```

Every `serve` flag can also be set under `serve.*` in `.meteor.yaml`.

### Roles

| Role | Access |
| :--- | :--- |
| `viewer` | Read health, own identity, ranges (owner-scoped for non-admins), topology, MTTD scorecard, logs, and `/ws/events` |
| `operator` | All `viewer` permissions plus triage, containment, and C2 control actions |
| `admin` | All `operator` permissions plus cross-owner range visibility, API token creation (`POST /api/v1/auth/tokens`), and range owner assignment (`PATCH /api/v1/ranges/{id}/owner`) |

### REST and WebSocket API Reference

| Method & Path | Minimum Role | Purpose |
| :--- | :--- | :--- |
| `GET /api/v1/health` | Public | Health check and auth-mode discovery |
| `GET /api/v1/auth/me` | `viewer` | Current authenticated user and role |
| `POST /api/v1/auth/tokens` | `admin` | Create SHA-256 hashed API token for a user |
| `GET /api/v1/ranges` | `viewer` | List deployed ranges (owner-scoped for non-admins) |
| `GET /api/v1/ranges/{id}` | `viewer` | Get range details |
| `GET /api/v1/ranges/{id}/topology` | `viewer` | Get topology graph for SVG visualizer |
| `GET /api/v1/ranges/{id}/mttd` | `viewer` | Get MTTD/MTTT/MTTC scorecard and entries |
| `GET /api/v1/ranges/{id}/logs` | `viewer` | Get execution logs |
| `POST /api/v1/ranges/{id}/triage` | `operator` | Record analyst triage milestone (`MTTT`) |
| `POST /api/v1/ranges/{id}/contain` | `operator` | Record containment milestone (`MTTC`) |
| `POST /api/v1/ranges/{id}/c2/control` | `operator` | Send live C2 control command (pause/resume/prioritize/abort/kill) |
| `PATCH /api/v1/ranges/{id}/owner` | `admin` | Assign or transfer range ownership by `username` or `owner_id` |
| `GET /ws/events` | `viewer` (when auth enabled) | RFC 6455 WebSocket stream of live range, C2, alert, and purple events |

To assign a range owner from the CLI (by username or user ID), pass `--owner <user>` to `meteor apply` or update an existing range with `meteor range set-owner --range <range-id> --owner <user>`.

When `meteor serve` and `meteor load` run on the same host with the same `--home-dir`, `meteor serve` automatically discovers `<home-dir>/run/<range-id>.sock`, attaches the live C2 client, and bridges both C2 agent events and normalized SIEM alerts onto `/ws/events`. Cross-host deployments require sharing state over PostgreSQL and do not yet stream live IPC events across hosts.

---

## 7. Bubble Tea v2 TUI Keybindings

Launch standalone with `./bin/meteor tui --range <range-id>` (alias: `meteor ui`), or embedded with `./bin/meteor load --tui ...`.

| Key | Action |
| :--- | :--- |
| `tab` | Cycle active focus panel |
| `p` | Global pause |
| `r` | Global resume |
| `P` | Pause selected task |
| `R` | Resume selected task |
| `+` | Prioritize queued task |
| `x` | Abort selected task |
| `i` | Ping agent |
| `!` | Global kill switch (abort all) |
| `q` / `ctrl+c` | Quit TUI |
