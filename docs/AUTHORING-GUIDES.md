# Authoring Topologies, Scenarios, and Templates

METEOR decouples **infrastructure (`topology.yaml`)** from **adversary emulation (`scenario.yaml`)** so the same attack chain can target different labs via role/OS selectors. Both files are validated against JSON Schema Draft 2020-12 definitions in `schemas/`.

---

## 1. Validating Your Files

Run schema and semantic validation before deploying:

```bash
./bin/meteor validate \
  -t path/to/topology.yaml \
  -s path/to/scenario.yaml
```

You can also validate either file alone by passing only `-t` or only `-s`.

---

## 2. `topology.yaml` Reference

Schema: [`schemas/topology.schema.json`](../schemas/topology.schema.json) (`additionalProperties: false`).

### Top-Level Fields

| Field | Required | Type / Constraints |
| :--- | :--- | :--- |
| `apiVersion` | Yes | Must be `meteor.x-afe.org/v1alpha1` |
| `kind` | Yes | Must be `Topology` |
| `metadata` | Yes | `name` (req), `license` (req), `description`, `author` |
| `networks` | Yes | Non-empty array of network definitions |
| `nodes` | Yes | Non-empty array of VM node definitions |
| `telemetry` | Yes | `provider` (`wazuh`, `elk`, `custom`), `webhook_port` (`1024-65535`), `webhook_tls` (bool) |

### Network Fields (`networks[]`)

| Field | Required | Description |
| :--- | :--- | :--- |
| `name` | Yes | Unique network identifier referenced by node interfaces |
| `cidr` | Yes | IPv4 CIDR block (min length 7, e.g., `10.250.0.0/24`) |
| `vlan_id` | No | 802.1Q VLAN ID (`1-4094`) |
| `management` | No | Set `true` for the orchestrator management/staging network |
| `egress` | Yes | Must be `deny` (fail-closed outbound isolation) |

### Node Fields (`nodes[]`)

| Field | Required | Description |
| :--- | :--- | :--- |
| `id` | Yes | Unique ID matching `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$` (no `..`) |
| `image` | Yes | Golden image name in `~/.meteor/images/` (e.g., `ubuntu-24.04-base`, `win2022-base`) |
| `vcpu` | Yes | Integer `>= 1` |
| `ram_mb` | Yes | Integer `>= 256` |
| `tpm` | No | Enable virtual TPM device |
| `ad_domain` | No | Active Directory FQDN (e.g., `meteor.local`) |
| `interfaces` | Yes | Non-empty array of `{ network, ip }` (IPv4) |
| `roles` | Yes | Non-empty array of role names (see built-in roles below) |

---

## 3. Built-In Provisioning Roles

During `meteor apply`, nodes are provisioned in dependency order (`siem-wazuh` -> `fake-internet` -> `ad-dc`/`domain-controller` -> `ad-member`/`domain-member` -> all other nodes):

| Role | Guest OS | Action |
| :--- | :--- | :--- |
| `siem-wazuh` | Linux | Configures the Wazuh manager and integrates webhook forwarding to the orchestrator |
| `fake-internet` | Linux | Configures the node to act as an air-gapped Fake Internet DNS/HTTP/HTTPS responder |
| `ad-dc` / `domain-controller` | Windows | Runs staged `ad-dc-setup.ps1`, promotes DC, reboots, and switches WinRM auth context |
| `ad-member` / `domain-member` | Windows | Runs staged `ad-member-join.ps1`, joins domain, reboots, and switches WinRM auth context |
| `meteor-bot` | Linux / Windows | Stages, SHA-256 verifies, and launches the `meteor-bot` gRPC+mTLS agent |
| `wazuh-agent` | Linux / Windows | Installs/configures the Wazuh agent pointing at the `siem-wazuh` node |
| `sysmon` | Windows | Installs/configures Sysmon for rich Windows telemetry |
| `target`, `attacker` | Any | Semantic/selector roles used by `scenario.yaml` to bind attack steps |

---

## 4. `scenario.yaml` Reference

Schema: [`schemas/scenario.schema.json`](../schemas/scenario.schema.json) (`additionalProperties: false`).

### Top-Level Fields

| Field | Required | Description |
| :--- | :--- | :--- |
| `apiVersion` | Yes | Must be `meteor.x-afe.org/v1alpha1` |
| `kind` | Yes | Must be `Scenario` |
| `metadata` | Yes | `name` (req), `license` (req), `description`, `author`, `mitre_tactics[]` |
| `selectors` | Yes | Map of logical target names to `{ role, os? }` (`os`: `windows` or `linux`) |
| `steps` | Yes | Non-empty ordered/DAG array of attack steps |
| `expectations` | Yes | Detection correlation criteria for MTTD scoring |

### Step Fields (`steps[]`)

| Field | Required | Description |
| :--- | :--- | :--- |
| `id` | Yes | Unique step identifier |
| `technique_id` | Yes | MITRE ATT&CK ID matching `^T[0-9]{4}(\.[0-9]{3})?$` |
| `art_test` | No | Human-readable Atomic Red Team test name |
| `target_ref` | Yes | Key defined in `selectors` |
| `executor` | Yes | `powershell`, `command_prompt`, `bash`, or `python` |
| `command` | Yes | Embedded Atomic Red Team YAML payload (supports `input_arguments`, `dependencies`, `elevation_required`, and template variables like `{{target_ip}}`) |
| `delay_sec` | No | Wait before dispatching step (`>= 0`) |
| `timeout_sec` | No | Execution timeout (`>= 1`) |
| `priority` | No | Queue priority (`>= 0`, higher runs sooner) |
| `depends_on` | No | Array of upstream step IDs to form DAG execution waves |

### Expectations Fields (`expectations`)

| Field | Required | Description |
| :--- | :--- | :--- |
| `mttd_window_sec` | Yes | Maximum seconds after execution to correlate an alert (`>= 1`) |
| `match_keys` | Yes | Subset of `target_ip`, `mitre_technique_id`, `time_window`, `command_hash` |
| `expected_rule_ids` | No | Specific SIEM rule IDs expected to fire |
| `expected_mitre_ids` | No | Specific MITRE IDs (`^T[0-9]{4}(\.[0-9]{3})?$`) expected to be observed |

### Minimal Example

```yaml
apiVersion: meteor.x-afe.org/v1alpha1
kind: Scenario
metadata:
  name: custom-discovery
  description: Minimal Linux discovery chain
  author: Your Name
  license: MIT
  mitre_tactics:
    - Discovery
selectors:
  target_linux:
    role: target
    os: linux
steps:
  - id: sysinfo
    technique_id: T1082
    art_test: "System Information Discovery"
    target_ref: target_linux
    executor: bash
    command: |
      attack_technique: T1082
      display_name: "System Information Discovery"
      atomic_tests:
        - name: "System Information Discovery"
          supported_platforms:
            - linux
          executor:
            name: bash
            command: "uname -a && id"
    delay_sec: 2
    timeout_sec: 30
expectations:
  mttd_window_sec: 120
  match_keys:
    - target_ip
    - mitre_technique_id
    - time_window
    - command_hash
```

---

## 5. Included Community Templates (`templates/`, MIT License)

| Template | Type | Description |
| :--- | :--- | :--- |
| `templates/three-node-wazuh-lab/` | Topology + Scenario | Reference 3-node Workgroup lab: `target-win01` (`win2022-base`), `siem-wazuh`, and `attacker-bot` with Windows/Linux ART discovery chain |
| `templates/ad-domain-lab/` | Topology + PS1 scripts | Active Directory lab: `ad-dc01` (`meteor.local`), `ad-ws01` domain member, `siem-wazuh`, and Kali `attacker-bot` (`kali-2025.1-base`) |
| `templates/ad-domain-recon/` | Scenario | Linux `meteor-bot` AD service (`T1046`) and host discovery chain targeting `ad-domain-lab` |
| `templates/basic-ad-discovery/` | Scenario | Domain-joined Windows ART discovery chain (`T1033`, `T1087.002`, etc.) |
| `templates/airgapped-c2-fakeinet/` | Topology + Scenario | Air-gapped 3-node C2 simulation with `fake-inet`, `siem-wazuh`, and `target-linux` running DNS (`T1071.004`) and HTTP (`T1071.001`) beacons |
