# Final Evaluation Summary: Config B -> Config C v1 -> Config C v2

## Overall Comparison (29 Core Techniques, 84 Executed Runs, `level >= 5`)

| Config | Runs | TP | TPR | Tech Coverage | Dev Cov | Holdout Cov |
|---|---:|---:|---:|---:|---:|---:|
| **B** (Sysmon + 4688 + PS 4104 + auditd, default rules) | 84 | 6 | **7.1%** | **2/29 (6.9%)** | 10.0% | 0.0% |
| **C v1** (B + 34 custom rules, initial deploy) | 84 | 54 | **64.3%** | **17/29 (58.6%)** | 50.0% | 80.0% |
| **C v2** (B + 42 custom rules, escaped-quote fix + 4688 companions) | 84 | 71 | **84.5%** | **24/29 (82.8%)** | **15/20 (75.0%)** | **10/10 (100.0%)** |

*Notes:* `T1059.001` spans both `dev` (`100201`) and `holdout` (`100202`), so it appears in both split denominators (`15/20` dev, `10/10` holdout). Bonus verified live during v2: **`T1021.004`** (`100613`, SSH accepted login) fired **3/3**; including it brings live coverage to **25/30 techniques (`83.3%`)**.

## 24-Hour Clean Baseline (Config B, `2026-12-22T06:51:49Z` -> `2026-12-23T06:51:49Z`)
- Total alerts: **2,826** (`level >= 5`: **943**)
- Per endpoint (`level >= 5`): `win-ep01` = **598/24h**, `lin-ep01` = **6/24h** (unattended `dpkg` only), manager `wazuh01` = **339/24h** (`dpkg` + local manager SCA)
- SCA/vuln alerts on endpoints: **0** (`win-ep01`), **0** (`lin-ep01`)
- New v2 Security `4688` companion rules (`100214`, `100311`, `100313`, `100512`, `100624`, `100703`, `100712`, `100723`) checked against all 1,680 baseline `67027` events: **0 false positives in 24h**.

## Key Detection-Engineering Findings (v1 -> v2)
1. **Escaped-quote decoding bug in Wazuh 4.14.10:** `windows_eventchannel` JSON keeps quotes inside `win.eventdata.commandLine` backslash-escaped (`\"`), causing standard PCRE2 patterns like `sc\.exe["']?\s+create` to fail silently. Updating 36 occurrences to `[\\"']*\s+` fixed `100301`/`100311`, `100303`/`100313`, `100502`/`100512`, `100701`/`100703`, and `100721`/`100723` simultaneously.
2. **Alphabetical rule load order:** `discovery_lateral.xml` loads before `execution.xml`, so referencing `100203` inside `100604`'s `<if_sid>` triggered warning `(7617)`. Replaced with zero-FP Security `4688` companion rule `100624`.
3. **Remaining 5 missed techniques in the 84-run matrix:**
   - `T1136.001` (`100304`): `New-LocalUser` returned `Access denied` in both B and C (no Event `4720` emitted).
   - `T1070.001` (`100501`): `wevtutil cl Security` returned `Access is denied` in both B and C (no Event `1102` emitted).
   - `T1560` (`100711`/`100712`): runner on `win-ep01` still executed `Compress-Archive` in-process (updated repo script spawns child `powershell.exe`).
   - `T1547.001` (`100302`) and `T1003.001` (`100111`): no Sysmon EID 13 / EID 10 alert reached manager (likely SwiftOnSecurity Sysmon config filtering or Wazuh rule routing; document as future tuning).
4. **Default rule noise:** `92213` (level 15) fired repeatedly as collateral on benign Edge/PowerShell activity; `92217` (176x) and `92219` (154x) fired on Windows Update `SoftwareDistribution\Download\`; `92058` (23x L12) and `92206` (10x L12) fired falsely during the clean baseline.
