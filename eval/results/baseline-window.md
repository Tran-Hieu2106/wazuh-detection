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
| Actual checked end (UTC) | `2026-12-23T06:53:07Z` |
| `wazuh01` disk at start / end | 24G used / 32G free (43%) at start; 24G used / 32G free (43%) at end |
| `wazuh01` RAM available at end | 2.3Gi available, 268Ki swap |
| Snapshots | `wazuh01`: `04-config-b-frozen`, `lin-ep01`: `03-config-b-auditd`, `win-ep01`: `02-agent-enrolled` |

## Summary Results (Config B, Default Rules Only)
- **Total alerts:** `2,826` (`level >= 5`: **`943`**; window `2026-12-22T06:51:49.444+0000` → `2026-12-23T06:51:49.001+0000`)
- **By agent (all / `level >= 5`):**
  - `win-ep01`: `2,420` / **`598`** (`level >= 5` = **598 / 24h / host**)
  - `lin-ep01`: `29` / **`6`** (`level >= 5` = **6 / 24h / host** — only unattended `dpkg`: `2904` × 4, `2902` × 2)
  - `wazuh01` (manager): `377` / **`339`** (`2904` × 202, `2902` × 128, `2903` × 7, local SCA × 2)
- **SCA / vuln-detector alerts:** `0` on `win-ep01`, `0` on `lin-ep01`, `10` on manager `000 wazuh01` (local manager SCA; confirmed both endpoint groups stayed clean)
- **Notable default-rule false positives:**
  - `67027` (L3): `1,680` — Security 4688 process creation (~70/h)
  - `2904` / `2902` (L7): `206` / `130` — unattended `dpkg` activity on `wazuh01`
  - `92217` (L6): `176` & `92219` (L6): `154` — Windows Update files in `C:\Windows\SoftwareDistribution\Download\` flagged as DLL hijack/malware drops
  - `92058` (L12): `23` — Application Compatibility Database launched
  - `92206` (L12): `10` — PrintNightmare false positives
  - `750` / `594` / `752` (L5): `99` / `79` / `22` — FIM registry checksum/entry changes
  - `80730` (L3): `23` — auditd SELinux/AppArmor check noise
  - `92200` (L6): `9` — scripting file created under Temp/User folder
  - `19010` (L3): `8` — CIS Ubuntu 24.04 SCA check on `wazuh01` (local manager)

## Rules during this window
- Do **not** run attack scripts or restart `wazuh-manager` with custom rules under `/var/ossec/etc/rules/`.
- Keep all three VMs running normally/idle; check `df -h /` once midway if convenient.
- After `2026-12-23T06:51:49Z`, record the exact end UTC timestamp, export/copy alerts in this time range from `/var/ossec/logs/alerts/alerts.json` (and rotated daily files under `/var/ossec/logs/alerts/2026/Dec/`) to `eval/results/raw/` (gitignored) for FP counting.
