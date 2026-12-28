# Defense Presentation Slide Outline (12 Slides)

## Slide 1 — Title
- **Title:** Building and Evaluating a MITRE ATT&CK-Mapped Custom Detection Ruleset on Wazuh
- **Subtitle:** Detection-as-Code with Sysmon, Windows Events, and Linux `auditd`
- Student, Advisor, Date

## Slide 2 — Problem Statement
- Default Wazuh ships with thousands of rules, yet coverage of ATT&CK techniques is uneven and unmeasured.
- Example from pilot: default rule `92057` catches `-EncodedCommand`, **misses `-enc`** (only level 4).
- Noisy defaults (e.g., `92213` level 15 on benign Edge/PowerShell) make blind Active Response risky.

## Slide 3 — Objectives & Research Questions
- **RQ1:** What share of attack scenarios do default Wazuh rules detect?
- **RQ2:** How much do custom rules improve coverage/TPR, and what is the false-positive cost?
- **RQ3:** Resource viability on a 16 GB RAM student laptop?
- Contributions: 42 custom ATT&CK rules, detection-as-code Git pipeline, repeatable A/B/C evaluation.

## Slide 4 — Lab Architecture
- *(Insert diagram from `docs/architecture/network-diagram.md`)*
- Host-only `192.168.56.0/24` + NAT (isolated lab):
  - `wazuh01` (Ubuntu 24.04.5, 6 GB RAM, Wazuh `4.14.10`, 2 GB heap)
  - `win-ep01` (Windows 11 Ent Eval 26H2, Sysmon v15.22 + 4688 cmdline + PS 4104)
  - `lin-ep01` (Ubuntu 24.04.5, `auditd` + `journald`)
- SCA off on endpoint groups, vulnerability detection off on manager for clean baselines.

## Slide 5 — Detection-as-Code Pipeline
- Repo structure: `rules/`, `agent-config/`, `attacks/`, `tests/cases/`, `eval/score.py`, `scripts/lint_rules.py`
- GitHub Actions CI validates XML syntax, ID range `100000–120000`, duplicates, descriptions, and `<mitre><id>`.
- `wazuh-analysisd -t` gates every manager deploy.

## Slide 6 — Experimental Design (Configurations & Splits)
- Compare **B** (good telemetry + default rules) vs **C v1** (34 core rules) vs **C v2** (42 rules after iteration).
- `dev` vs `holdout` split across 29 core techniques (84 executed runs, 3× repetitions for non-disruptive tests).
- 24-hour clean baseline for objective FP rate measurement.

## Slide 7 — 24-Hour Clean Baseline & Noise Findings
- Total: **2,826** alerts (**943** at `level >= 5`).
- Endpoint L≥5 noise: `win-ep01` = **598/24h**, `lin-ep01` = **6/24h** (`dpkg` only), `0` endpoint SCA/vuln alerts.
- Default-rule FPs: `92217`/`92219` (330× on Windows Update), `92058` (23× L12), `92206` (10× L12 PrintNightmare).
- Resource stability (RQ3): `2.2–2.3 GiB` RAM available, `0–268 KiB` swap, `43–44%` disk.

## Slide 8 — Main Results: B → C v1 → C v2
- Highlight the progression table:
  - **B:** `7.1%` TPR (`6/84`), **`6.9%` coverage (`2/29`)**, holdout `0.0%`
  - **C v1:** `64.3%` TPR (`54/84`), **`58.6%` coverage (`17/29`)**, holdout `80.0%`
  - **C v2:** **`84.5%` TPR (`71/84`)**, **`82.8%` coverage (`24/29`)**, holdout **`100.0%` (`10/10`)**
- Bonus live `T1021.004` (`100613`): `3/3` → **25/30 (`83.3%`)**.

## Slide 9 — MITRE ATT&CK Navigator Heatmap
- *(Insert screenshot of `eval/results/navigator-config-c-v2.json` loaded in ATT&CK Navigator)*
- Point out green clusters (Execution, Persistence, Defense Evasion, Discovery, Linux) vs red (5 explained misses).

## Slide 10 — Engineering Lessons (v1 → v2)
- **Wazuh `4.14.10` escaped-quote bug:** `win.eventdata.commandLine` keeps `\"`, silently breaking standard `["']?\s+` regexes (fixing 36 occurrences unlocked 5 rules immediately, **`0` FPs** in 24h!).
- **Alphabetical rule load order:** `discovery_lateral.xml` loads before `execution.xml` → warning `(7617)` resolved via `67027` companion `100624`.
- **Dual-telemetry payoff:** Security `4688` (`67027`) + Sysmon EID 1 caught attacks missed by either stream alone.

## Slide 11 — Limitations & Missed Techniques
- 2 permission-blocked (`T1136.001`, `T1070.001`), 1 in-process runner (`T1560`), 2 Sysmon filtering/routing gaps (`T1547.001`, `T1003.001`).
- Lab scale vs enterprise traffic; benign-payload emulation vs real obfuscation; 24h vs 72h baseline; VM clock drift note.

## Slide 12 — Future Work & Demo
- **Months 4–6 roadmap:** Active Response (with allowlists, NOT raw alert level), CDB lists, cross-host RDP/SMB brute-force (`100102`/`100611`/`100612`), Config A measurement, Vulnerability Detection & SCA, public offline dataset replay (Mordor/EVTX-ATTACK-SAMPLES).
- Short video demo: multi-step attack chain lighting up custom rules on the Wazuh Dashboard.
