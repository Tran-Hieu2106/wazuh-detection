# Evaluation Chapter (Draft)

> Draft grounded directly in live Wazuh 4.14.10 evaluation artifacts under `eval/results/` and `docs/lab/lab-setup.md`.

## 1. Experimental Design

To separate the contribution of **proper telemetry collection** from the contribution of **custom detection rules**, the evaluation defines three configurations on the same isolated VMware lab (`192.168.56.0/24`, Wazuh `4.14.10`, 2 GB OpenSearch heap):

- **Configuration A (Planned baseline reference):** Default Wazuh installation without Sysmon, 4688 command lines, PowerShell 4104, or custom `auditd` rules.
- **Configuration B (Telemetry + default rules):** `win-ep01` with Sysmon v15.22 (SwiftOnSecurity config), Security Event `4688` with command line, and PowerShell Script Block Logging (`4104`); `lin-ep01` with `auditd` (`agent-config/linux/audit.rules`) and `journald`. SCA disabled on both endpoint groups and vulnerability detection disabled on the manager so agent self-scans do not pollute the baseline.
- **Configuration C (Telemetry + custom ruleset):** Identical telemetry and endpoints as Configuration B, with the custom XML rules deployed to `/var/ossec/etc/rules/`. Evaluated in two documented iterations:
  - **C v1:** 34 core rules across 7 tactic files (`rules/*.xml`).
  - **C v2:** 42 rules (escaped-quote regex fix + 8 zero-FP Security `4688` companion rules).

To guard against overfitting, rules in `docs/rule-catalog.csv` are partitioned into **`dev`** and **`holdout`** splits. Holdout rules are written from generic protocol/behavior primitives rather than scenario-specific strings.

## 2. Test Execution & Dataset

- **Clean baseline (Config B):** Continuous **24-hour** window (`2026-12-22T06:51:49Z` → `2026-12-23T06:51:49Z`) with no attacks executed (`logall=no`, `logall_json=no`). Shortened from 72h to 24h due to laptop runtime and schedule constraints.
- **Attack runs:** Repeatable, benign-payload runners (`attacks/windows/run-all-windows.ps1`, `attacks/linux/run-all-linux.sh`) executing **84 runs** covering **29 core ATT&CK techniques** (3 repetitions for non-disruptive scenarios; 1 repetition for disruptive scenarios `100501`, `100502`, `100721`). Cross-host `T1021.004` (`100613`, accepted SSH login) was additionally verified live 3× in v2.
- **Scoring threshold:** Alerts at **`level >= 5`** matched by UTC timestamp window and exact MITRE technique ID (excluding collateral `92213` on `T1105`) via `eval/score.py`.

## 3. Clean Baseline & False Positive Analysis (RQ2 / RQ3)

| Agent | Total Alerts (24h) | Alerts `level >= 5` (24h) | SCA / Vuln Alerts | Primary Sources of Noise |
|---|---:|---:|---:|---|
| `win-ep01` | 2,420 | **598** | **0** | `92217` (L6, 176×) & `92219` (L6, 154×) Windows Update files; FIM `750`/`594`/`752` (200×); `92058` (L12, 23×) AppCompat; `92206` (L12, 10×) PrintNightmare |
| `lin-ep01` | 29 | **6** | **0** | Unattended `dpkg` only (`2904` × 4, `2902` × 2) |
| `wazuh01` (manager) | 377 | **339** | 10 *(local manager)* | Unattended `dpkg` (`2904` × 202, `2902` × 128, `2903` × 7); local manager SCA (`19011`, `19003`) |
| **Total** | **2,826** | **943** | 10 | `67027` (L3, 1,680×) accounts for 59.4% of total volume (~70/h) |

**Key baseline findings:**
1. **Severity alone is unsafe for Active Response:** Default rule `92213` (level 15) fired repeatedly on benign Edge and PowerShell activity, while `92058` (L12, 23×) and `92206` (L12, 10×) produced 33 high-severity false positives on `win-ep01` in 24 hours.
2. **Windows Update dominates default rule noise:** `330` alerts (`92217` + `92219`) came solely from `C:\Windows\SoftwareDistribution\Download\`.
3. **Zero added noise from v2 custom companion rules:** Testing all 8 Security `4688` companion rules (`100214`, `100311`, `100313`, `100512`, `100624`, `100703`, `100712`, `100723`) against all `1,680` baseline `67027` events yielded **`0` false positives**.
4. **Resource stability (RQ3):** Across the 24h window on a 16 GB host, `wazuh01` (6 GB RAM, 2 GB heap) stayed stable at **`2.2–2.3 GiB` available RAM**, **`0–268 KiB` swap**, and **`24–25 GB` used / `32 GB` free (`43–44%`)** on `/`.

## 4. Detection Results: Config B → Config C v1 → Config C v2 (RQ1 / RQ2)

| Configuration | Runs | TP | TPR | Technique Coverage | Dev Split | Holdout Split |
|---|---:|---:|---:|---:|---:|---:|
| **B** (Default rules) | 84 | 6 | **7.1%** | **2/29 (6.9%)** | 10.0% | 0.0% |
| **C v1** (34 custom rules) | 84 | 54 | **64.3%** | **17/29 (58.6%)** | 50.0% | 80.0% |
| **C v2** (42 custom rules) | 84 | 71 | **84.5%** | **24/29 (82.8%)** | **15/20 (75.0%)** | **10/10 (100.0%)** |

*\*`T1059.001` spans both `dev` (`100201`) and `holdout` (`100202`), so it appears in both split denominators. Bonus live verification: `T1021.004` (`100613`, accepted SSH login) fired **3/3**, bringing live coverage to **25/30 techniques (`83.3%`)**.*

- **Config B baseline (RQ1):** Default Wazuh rules detected only **2 of 29** tested techniques (`T1110.001` via `5710`/`5712` and `T1548.002` via `92305`/`92306`), missing `T1059.001` `-enc` (which landed only on level 4 rule `92027`).
- **Config C v1 → v2 improvement (RQ2):** Adding the custom ruleset raised technique coverage by **+51.7 percentage points** in v1 and **+75.9 percentage points** in v2 (**+77.4 pp TPR** over Config B).
- **Strong generalization:** Holdout coverage reached **10/10 (`100.0%`)**, demonstrating that detection rules generalized cleanly beyond the `dev` split.
- **Detection latency (MTTD):** Mean MTTD was `0.74 s` in Config B and `2.15 s` in Config C v1 (median `0.00 s` due to sub-second event-to-alert processing and timestamp rounding).

## 5. Key Engineering Findings from the v1 → v2 Iteration

1. **Escaped-quote decoding in Wazuh 4.14.10 (`windows_eventchannel`):**
   Wazuh leaves quotes inside `win.eventdata.commandLine` backslash-escaped (e.g., `\"C:\\WINDOWS\\system32\\schtasks.exe\" /create`). Standard PCRE2 expressions like `schtasks(?:\.exe)?["']?\s+` failed silently across both Sysmon EID 1 and Security `4688`. Updating 36 occurrences to `[\\"']*\s+` immediately fixed `100301`/`100311`, `100303`/`100313`, `100502`/`100512`, `100701`/`100703`, and `100721`/`100723` — all verified live in `wazuh01` (`3/3` or `1/1` each).
2. **Alphabetical rule load order:**
   Wazuh loads `/var/ossec/etc/rules/*.xml` alphabetically, so `discovery_lateral.xml` loads before `execution.xml`. Referencing `100203` inside `100604`'s `<if_sid>` triggered warning `(7617)`. Replacing that cross-file dependency with the Security `4688` companion rule `100624` eliminated the shadowing cleanly without load-order coupling.
3. **Dual-telemetry resilience (Sysmon EID 1 + Security `4688`):**
   Several Windows scenarios (`T1047`, `T1053.005`, `T1543.003`, `T1105`, `T1562.001`, `T1490`) were reliably recorded in Security `4688` (`67027`) even when Sysmon EID 1 rule branches differed or missed, making paired rules markedly more resilient.
4. **Windows Defender interaction:**
   During initial script testing, Microsoft Defender flagged benign adversary-emulation patterns (`5:42 PM` / `5:47 PM` UTC), reinforcing the need to keep Defender folder exclusions identical across evaluated configurations.

## 6. Root-Cause Analysis of Remaining 5 Missed Techniques

| Technique | Rule ID | Observed Cause | Category |
|---|---|---|---|
| `T1136.001` | `100304` | `New-LocalUser` returned `Access denied.` in both B and C (Event `4720` never emitted) | Runner / OS policy |
| `T1070.001` | `100501` | `wevtutil cl Security` returned `Access is denied.` in both B and C (Event `1102` never emitted) | Runner / OS protection |
| `T1560` | `100711`/`100712` | `win-ep01` ran the older script executing `Compress-Archive` in-process (updated repo runner spawns child `powershell.exe`) | Runner telemetry |
| `T1547.001` | `100302` | Registry Run key write produced no Sysmon EID 13 alert on `61614/61615` | Sysmon config / routing |
| `T1003.001` | `100111` | `OpenProcess(0x1010)` on `lsass.exe` produced no Sysmon EID 10 alert on `61612` | Sysmon config / routing |

## 7. Threats to Validity & Limitations

- **Lab scale:** Single Windows 11 VM and single Ubuntu 24.04.5 VM generate far less diverse user/application traffic than an enterprise network; real-world FPR will be higher without environment-specific allowlists (CDB lists).
- **Simulated vs. real attacks:** Benign-payload scripted simulations are cleaner than obfuscated real-world intrusions.
- **24-hour baseline:** Shorter than the planned 72 hours due to laptop runtime limits; scheduled weekly/monthly OS jobs may not appear within 24 hours.
- **Endpoint clock drift across VM hibernation:** `win-ep01`'s clock drifted behind `wazuh01` during v2 testing after hibernation; manager receipt timestamps (`alerts.json`) were used as the authoritative window for v2 export.
- **Uncollected Configuration A & deferred cross-host tests:** Configuration A (no Sysmon/auditd) and cross-host RDP/SMB brute-force (`100102`, `100611`, `100612`) remain optional extensions prior to the final defense.
