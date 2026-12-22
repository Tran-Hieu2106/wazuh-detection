# Configuration B Clean Baseline Window

| Field | Value |
|---|---|
| Configuration | B (Sysmon + 4688 cmdline + PowerShell 4104 + auditd + journald, default rules only) |
| Wazuh version | 4.14.10 |
| Agents active | `000` wazuh01 (Active/Local), `001` lin-ep01 (Active), `002` win-ep01 (Active) |
| SCA | Disabled (`windows` and `linux` groups) |
| Vulnerability detection | Disabled (manager) |
| `logall` / `logall_json` | `no` / `no` |
| Start (UTC) | `2026-12-22T06:51:49Z` |
| Target end (UTC) | `2026-12-23T06:51:49Z` (24h window; documented schedule tradeoff vs 72h) |
| `wazuh01` disk at start | 24G used / 32G free (43% of 59G `/`) |
| Snapshots | `wazuh01`: `04-config-b-frozen`, `lin-ep01`: `03-config-b-auditd`, `win-ep01`: `02-agent-enrolled` |

## Rules during this window
- Do **not** run attack scripts or restart `wazuh-manager` with custom rules under `/var/ossec/etc/rules/`.
- Keep all three VMs running normally/idle; check `df -h /` once midway if convenient.
- After `2026-12-23T06:51:49Z`, record the exact end UTC timestamp, export/copy alerts in this time range from `/var/ossec/logs/alerts/alerts.json` (and rotated daily files under `/var/ossec/logs/alerts/2026/Dec/`) to `eval/results/raw/` (gitignored) for FP counting.
