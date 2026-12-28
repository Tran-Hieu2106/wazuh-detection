# wazuh-detection

MITRE ATT&CK-mapped custom detection ruleset for **Wazuh 4.14.10** built with a detection-as-code workflow (rules, test cases, repeatable attack runners, automated linter/CI, and quantitative evaluation).

## MVP Evaluation Results (`level >= 5`, 29 Core Techniques, 84 Runs)

| Configuration | Runs | TP | TPR | Technique Coverage | Dev Split | Holdout Split |
|---|---:|---:|---:|---:|---:|---:|
| **B** (Sysmon + 4688 + PS 4104 + auditd, default rules) | 84 | 6 | **7.1%** | **2/29 (6.9%)** | 10.0% | 0.0% |
| **C v1** (B + 34 custom rules, initial deploy) | 84 | 54 | **64.3%** | **17/29 (58.6%)** | 50.0% | 80.0% |
| **C v2** (B + 42 custom rules, `\"` fix + 4688 companions) | 84 | 71 | **84.5%** | **24/29 (82.8%)** | **15/20 (75.0%)** | **10/10 (100.0%)** |

- **Bonus live verification:** `T1021.004` (`100613`, accepted SSH login) fired **3/3** → **25/30 techniques (`83.3%`)**.
- **24h clean baseline (Config B):** `2,826` total alerts (`943` at `level >= 5`: `win-ep01` `598`, `lin-ep01` `6`, manager `wazuh01` `339`; `0` SCA/vuln alerts on endpoints).
- **v2 Security `4688` companion rules:** **`0` false positives** across all `1,680` baseline `67027` events.
- **Note:** `T1059.001` spans both `dev` (`100201`) and `holdout` (`100202`), so it counts in both split columns.

See [eval/results/summary-v2.md](eval/results/summary-v2.md) and [docs/evaluation-chapter.md](docs/evaluation-chapter.md) for the full analysis, and load [eval/results/navigator-config-c-v2.json](eval/results/navigator-config-c-v2.json) into [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) for the heatmap.

## Repository Layout

```text
wazuh-detection/
├── rules/           # 42 custom Wazuh rules (XML, IDs 100101–100723)
├── agent-config/    # Centralized agent.conf (windows/linux), Sysmon config, audit.rules
├── attacks/         # Safe, repeatable Windows (.ps1) & Linux (.sh) scenario runners
├── tests/cases/     # YAML test specifications for each core rule
├── eval/            # score.py (zero-dependency evaluator) & results/ (summary, Navigator JSON)
├── scripts/         # lint_rules.py (CI XML/ID/MITRE validator)
└── docs/            # Outline, rule catalog, lab setup notes, evaluation chapter, slides outline
```

## Quickstart

```powershell
# Validate custom rules (same check run in GitHub Actions)
python scripts/lint_rules.py

# Score exported Wazuh alerts against runs.csv
python eval/score.py `
  --runs eval/results/runs-all.csv `
  --alerts eval/results/raw/config-b-alerts.jsonl eval/results/raw/config-c-alerts.jsonl `
  --baseline eval/results/raw/config-b-baseline-24h.jsonl `
  --baseline-hours 24 --hosts 2 --min-level 5 `
  --out-csv eval/results/technique-breakdown.csv `
  --out-md eval/results/summary.md `
  --navigator-out eval/results/navigator-config-c.json
```

## Lab Environment
- **Host:** Windows 11 laptop, 16 GB RAM, VMware Workstation, host-only `192.168.56.0/24` + NAT
- **VMs:** `wazuh01` (Ubuntu 24.04.5, 6 GB RAM, Wazuh 4.14.10, 2 GB indexer heap), `win-ep01` (Windows 11 Enterprise Eval 26H2, Sysmon v15.22 + Security 4688 cmdline + PS 4104), `lin-ep01` (Ubuntu 24.04.5, `auditd` + `journald`)
- Details: [docs/lab/lab-setup.md](docs/lab/lab-setup.md) and [docs/architecture/network-diagram.md](docs/architecture/network-diagram.md).

## Safety Notice
Attack runners in `attacks/` use benign lab payloads only and are intended strictly for isolated lab networks.
