# Graduation Project Outline

**Working title:** Building and Evaluating a MITRE ATT&CK-Mapped Custom Detection Ruleset on Wazuh Using Sysmon and Operating System Logs

| | |
|---|---|
| **Student** | Randall — Cyber Security, Hanoi University of Science and Technology |
| **Advisor** | [TBD] |
| **Date / version** | 2026-11-05 · draft v0.1 |
| **Repository** | `wazuh-detection` (private until history is scanned for secrets) |

> **Format note:** if the faculty requires an official outline template, keep this content and map it into the required headings. Items marked **[TBD]** are open decisions or facts still to be filled in.

---

## 1. Context and problem statement

Wazuh ships with a large default ruleset, but in practice that ruleset does not cover MITRE ATT&CK techniques evenly. Many alerts are generic, and it is hard to say which techniques the deployment detects and which it misses.

Sysmon and operating-system logs are rich in detail, but they only have defensive value when they are (1) collected with the right configuration, (2) parsed correctly, and (3) covered by rules that exploit them. Small and mid-size organizations often lack dedicated detection engineers to write, test and maintain such rules.

**Problem addressed.** This project builds and evaluates a custom Wazuh detection ruleset, mapped to MITRE ATT&CK and based on Sysmon and OS logs. The ruleset is validated with simulated attack scenarios and measured quantitatively against Wazuh's default rules.

The claim being tested is not that default Wazuh "does not work". It is that its coverage on a defined attack set is unmeasured and uneven, and that proper log collection plus a systematic custom ruleset can improve it at a measurable cost.

## 2. Objectives and contributions

### 2.1 Objectives

| # | Objective | Measurable output |
|---|---|---|
| 1 | Deploy Wazuh (manager, indexer, dashboard) and agents on Windows and Linux | Agents active on the dashboard |
| 2 | Collect Sysmon, Windows Security/PowerShell and Linux (auditd, auth, syslog) logs through centralized `agent.conf` per agent group | Verified pipeline per log source |
| 3 | Build custom decoders and rules mapped to ATT&CK via `<mitre>` tags | 30–50 documented rules |
| 4 | Build attack scenarios (Atomic Red Team plus custom scripts) | 30–50 repeatable scenarios |
| 5 | Evaluate quantitatively | Coverage, TPR, FPR, MTTD and performance tables |
| 6 | Configure alerting, ATT&CK dashboards and basic Active Response | 2–3 automated responses |

### 2.2 Contributions

1. A custom Wazuh ruleset with documentation, ATT&CK mapping, and a test scenario attached to each rule.
2. A **detection-as-code** workflow: rules managed in Git, repeatable tests, automated coverage reporting.
3. A **comparison of default versus custom rules** on the same attack set, with the effect of log collection separated from the effect of the rules (see section 9).

## 3. Research questions and hypotheses

| RQ | Question | Hypothesis | Metrics |
|---|---|---|---|
| RQ1 | What share of the test scenarios do Wazuh's default rules detect? | Detection is partial, and improves substantially once Sysmon collection is added | ATT&CK coverage, TPR |
| RQ2 | How much do custom rules raise coverage and TPR, and what do they cost in false positives? | Custom rules improve coverage and TPR, with a measurable false-positive trade-off | Coverage, TPR, FPR, precision/recall/F1 |
| RQ3 | What does increasing rules and log sources cost in resources? | Resource use grows with rules and sources but remains viable at lab scale | EPS, CPU/RAM, ingest latency, disk per day |

## 4. Scope

| In scope (MVP) | Out of scope (deferred to months 4–6 or later) |
|---|---|
| Wazuh all-in-one: manager, indexer, dashboard, agents | Suricata / Zeek as log sources (optional extension in month 5) |
| Sysmon, Windows Security and PowerShell logs, auditd, auth.log/syslog, FIM | MISP, Kafka, heavy SOAR |
| 1 Wazuh server, 1–2 Windows and 1–2 Linux endpoints | HA / clustered deployments |
| Custom decoders and rules, attack scenarios, evaluation, basic Active Response | Machine-learning detection (only if time remains) |

**Environment limits:** a laptop with 16 GB RAM; the Wazuh VM plus at most 2 endpoint VMs run at once; logs and datasets are stored on an external 1 TB HDD. The lab network is isolated (host-only), and attack scenarios never run on a production or campus network.

## 5. Background and related work

This section will be completed during the literature review (weeks 1–4). Planned topics, with sources to be located and verified:

- SIEM and XDR concepts and open-source SIEM comparisons (Wazuh, Elastic, Security Onion) **[TBD]**
- The MITRE ATT&CK framework and its use for measuring detection coverage **[TBD]**
- Detection engineering practice and Sigma as a vendor-neutral rule format **[TBD]**
- Evaluation of detection rules with adversary emulation (Atomic Red Team, Caldera) **[TBD]**
- Windows event telemetry: Sysmon event IDs, Security and PowerShell logging **[TBD]**

## 6. System architecture

### 6.1 Overview

```
┌──────────────────── Lab network (host-only, isolated) ────────────────────┐
│                                                                           │
│  [Windows endpoint]                    [Ubuntu endpoint]                  │
│   Sysmon + Wazuh agent                  auditd + Wazuh agent              │
│   Security / PowerShell logs            auth.log, syslog, cron, FIM       │
│         │                                      │                          │
│         └───────── logs (agent → manager, encrypted) ──────────┘          │
│                                ▼                                          │
│   ┌──────── Wazuh server (Ubuntu, all-in-one, 6–8 GB RAM) ──────────┐     │
│   │ Manager: decoders → rules (default + custom) → alerts           │     │
│   │ Indexer (OpenSearch) → Dashboard (MITRE ATT&CK module)          │     │
│   │ Active Response · Integrations · Wazuh API                      │     │
│   └─────────────────────────────────────────────────────────────────┘     │
│                                ▲                                          │
│   [Kali / attacker VM: Atomic Red Team, Hydra, Caldera (optional)]        │
└───────────────────────────────────────────────────────────────────────────┘
        Outside the lab: Git repo (rules, configs, scenarios) · external HDD
```

The network diagram (`docs/architecture/network-diagram.md`) gives the IP plan.

### 6.2 Wazuh components used

| Component | Role in the project |
|---|---|
| Agent (Windows/Linux) | Log collection (eventchannel, localfile, auditd), FIM, command monitoring |
| Manager (analysisd) | Decoder and rule engine; correlation (`if_matched_sid`, `frequency`, `timeframe`) |
| Indexer (OpenSearch) | Storage and querying of alerts and logs |
| Dashboard | MITRE ATT&CK module, custom dashboards, saved searches |
| Custom rules and decoders | Custom rule files, decoder files, CDB lists for IOCs and allowlists |
| `wazuh-logtest` | Fast testing of decoders and rules without running a real attack |
| Active Response | Basic automated responses (e.g. blocking a brute-force source IP) |
| Wazuh API and indexer API | Automated extraction of alerts for coverage, TPR and MTTD |

### 6.3 Resource plan (16 GB host)

| Component | RAM |
|---|---|
| Wazuh server all-in-one (indexer heap limited to 2–3 GB) | 6–8 GB |
| Windows endpoint | 3–4 GB |
| Linux endpoint | 1–2 GB |
| Kali attacker (powered on only during attacks) | 2 GB |
| Host | remainder |

Exact requirements depend on the Wazuh version and agent count and will be checked against the official documentation during installation. Operating-system versions, hypervisor and install dates are recorded in `docs/lab/lab-setup.md` **[TBD]**. The Windows evaluation edition lasts about 90 days, so the Windows endpoint is rebuilt from the ISO plus setup scripts whenever required (see section 14).

## 7. Data sources

| Group | Source | Purpose |
|---|---|---|
| Sysmon | `Microsoft-Windows-Sysmon/Operational` (EIDs 1, 3, 7, 8, 10, 11, 12/13/14, 22, …) | Main behavioral source on Windows |
| Windows logs | Security (4624/4625/4688/4697/4698/4720/1102, …), PowerShell Operational (4103/4104), System | Logons, process creation, services, scheduled tasks, log clearing |
| Linux logs | auditd (execve, sensitive file changes), `auth.log`/`secure`, syslog/journald, cron | SSH, sudo, persistence, account changes |
| FIM / SCA | Wazuh File Integrity Monitoring and Security Configuration Assessment | File and registry changes, misconfiguration |
| Attack data | Atomic Red Team, Caldera (optional), Hydra, custom scripts | Generating events labeled with ATT&CK techniques |
| Public datasets (offline) | OTRF Security-Datasets, EVTX-ATTACK-SAMPLES | Rule testing by replay, independent of the lab |
| Clean baseline | 24–72 h of normal lab activity | Measuring false positives |

During rule development, full raw logging (archives / `logall_json`) is enabled to obtain material for decoders and rules, then disabled or rotated to save disk space.

## 8. Detection engineering methodology

### 8.1 Process for each ATT&CK technique

1. **Select the technique** and identify which log holds its evidence (e.g. Sysmon EID 1 for process execution).
2. **Run the attack scenario** on the lab machine and collect raw logs.
3. **Analyze the logs** to find distinctive fields (image, commandLine, parentImage, targetFilename, …).
4. **Write the decoder (if needed) and rule**, tagging it with `<mitre><id>`.
5. **Test with `wazuh-logtest`** using sample logs, both malicious and benign.
6. **Re-run the real attack** to confirm the alert appears on the dashboard.
7. **Check false positives** on baseline logs; add exclusions or allowlists as needed.
8. **Commit to Git** with documentation: rule ID, technique, log source, scenario, known limitations.

### 8.2 Starting point: survey of default rules

Before writing custom rules, the default rules (especially the Sysmon, Windows and Linux groups) are surveyed to learn what is already covered and avoid duplication. The result is the baseline coverage report (week 5).

### 8.3 Rule ID convention (custom range 100000–120000)

| ID range | Tactics |
|---|---|
| 100100–100199 | Initial Access / Credential Access (brute force, anomalous logons) |
| 100200–100299 | Execution |
| 100300–100399 | Persistence |
| 100400–100499 | Privilege Escalation |
| 100500–100599 | Defense Evasion |
| 100600–100699 | Discovery / Lateral Movement |
| 100700–100799 | Command and Control / Exfiltration / Impact |

### 8.4 Illustrative rule (to be verified)

The parent rule ID and field names below must be verified with `wazuh-logtest` on the Wazuh version actually deployed.

```xml
<group name="local,sysmon,attack,">
  <!-- T1059.001: PowerShell run with a Base64-encoded command -->
  <rule id="100210" level="10">
    <if_sid>61603</if_sid> <!-- Sysmon Event 1: process creation -->
    <field name="win.eventdata.image" type="pcre2">(?i)\\powershell\.exe$</field>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)\s-(e|enc|encodedcommand)\s</field>
    <description>PowerShell executed with an encoded command</description>
    <mitre>
      <id>T1059.001</id>
    </mitre>
  </rule>
</group>
```

### 8.5 Rule quality principles

- One rule describes one clear behavior, with a description an analyst can understand.
- Prefer **behavioral** detection (parent–child process chains, distinctive command lines, LSASS access) over file-name matching.
- Severity (`level`) reflects risk; correlation rules (e.g. repeated failures followed by success) use `frequency` and `timeframe`.
- Every rule has a test scenario and a recorded limitation (how an attacker could evade it).
- Sigma rules serve as a **logic reference**, translated manually or semi-automatically, since Sigma and Wazuh rule structures differ and each translated rule needs review.

## 9. Attack scenarios and experimental design

### 9.1 Scenario set (about 35 techniques, adjustable after the default-rule survey)

Main tools: Atomic Red Team (Invoke-AtomicRedTeam), Hydra, and manual commands.

| Tactic | Techniques | Main log source |
|---|---|---|
| Credential Access / Initial Access | T1110.001 SSH brute force; T1110 RDP / Windows logon brute force; T1078 valid-account logon at unusual time/source | auth.log, Security 4625/4624 |
| Execution | T1059.001 PowerShell (encoded, download cradle); T1059.003 cmd; T1047 WMI; T1204 user-executed malicious file; T1059.004 unusual Linux shell | Sysmon EID 1, PowerShell 4104, auditd |
| Persistence | T1053.005 scheduled task; T1547.001 Run key; T1543.003 new service; T1136.001 local account creation; T1053.003 cron; T1098.004 SSH authorized_keys | Sysmon EID 12/13, Security 4698/4697/4720, auditd, FIM |
| Privilege Escalation | T1548.002 UAC bypass; T1548.003 unusual sudo | Sysmon, auth.log |
| Defense Evasion | T1070.001 clearing event logs; T1562.001 disabling Defender/firewall; T1218 LOLBins (rundll32, mshta, regsvr32, certutil); T1070.003 clearing command history; T1036 process-name masquerading | Security 1102, Sysmon EID 1/13, FIM |
| Credential Access (dumping) | T1003.001 LSASS access; T1003.008 reading `/etc/shadow`; T1552 credentials in files | Sysmon EID 10, auditd, FIM |
| Discovery | T1082/T1087/T1057/T1083 system and account discovery commands (whoami, net user, systeminfo, …); T1046 internal port scan | Sysmon EID 1, auditd |
| Lateral Movement | T1021.001 RDP; T1021.002 SMB/admin shares; T1021.004 SSH | Security 4624 (logon types 3/10), Sysmon EID 3, auth.log |
| Command and Control | T1105 tool transfer (certutil, curl, wget, bitsadmin); T1071 unusual outbound connections | Sysmon EID 1/3/22, auditd |
| Exfiltration / Collection | T1560 archiving data (zip/rar/tar) | Sysmon EID 1/11, auditd |
| Impact | T1490 deleting shadow copies (vssadmin/wbadmin); T1489 stopping important services | Sysmon EID 1, Security 7036/4689 |

**Multi-step chain (final demo):** SSH brute force → successful logon → persistence (cron / authorized_keys) → discovery → tool download → credential dump → lateral movement to Windows. The goal is to show Wazuh detecting each step and correlating by host and user.

**Safety:** scenarios run only in the isolated lab network, VMs are snapshotted before each run, and no real malware samples leave the lab.

### 9.2 Three-configuration design

The same scenario set runs in three configurations:

| Config | Description |
|---|---|
| **A. Baseline** | Wazuh with default rules, no advanced Sysmon configuration |
| **B. Sysmon + default rules** | Sysmon and good log collection, no custom rules |
| **C. Full** | Sysmon plus the project's custom ruleset |

Comparing A → B → C separates the contribution of **correct log collection** from the contribution of the **custom rules**.

## 10. Evaluation plan

| Metric | How it is measured |
|---|---|
| ATT&CK coverage | Techniques detected ÷ techniques tested, shown as an ATT&CK Navigator matrix |
| TPR (detection rate) | Runs with a correct alert ÷ total runs (each scenario run at least 3 times) |
| ATT&CK mapping accuracy | Alerts carrying the correct technique ID versus the scenario that was run |
| FPR / alert noise | False alerts over 24–72 h of clean baseline; alerts per day per host |
| Precision / Recall / F1 | From TP, FP, FN across all experiments |
| MTTD | Alert time minus event timestamp (from the log) |
| Performance | EPS, ingest latency, CPU/RAM of manager and indexer, disk per day, by number of rules and agents |
| Reproducibility | Time to rebuild the lab from scripts; number of manual steps |

**Data collection:** the Wazuh server API (rules, agents, logtest) and the indexer REST API / `alerts.json` (alerts), driven by Python scripts in `eval/` that match scenarios to alerts by time, host and technique ID, and generate result tables and the coverage matrix. Clocks on all VMs are set to UTC and checked before every measured run so that MTTD is valid.

**Threats to validity**

- Atomic Red Team scenarios are cleaner and easier to recognize than real attacks.
- A small lab does not reproduce production false-positive rates.
- Rules written after viewing the scenario's own logs risk **overfitting**.
  *Mitigation:* split scenarios into a **development set** and an **independent test set** (write rules on one group of variants, test on others), and test on public datasets.

## 11. Detection-as-code workflow

Rules, decoders, tests and evaluation code are version-controlled in Git, so every result can be reproduced.

```
wazuh-detection/
├── rules/            # custom rules split by tactic (e.g. 100200-execution.xml)
├── decoders/         # custom decoders
├── lists/            # CDB lists (allowlists, IOCs)
├── agent-config/     # agent.conf per group (windows, linux), Sysmon configuration
├── attacks/          # attack scenarios, each tagged with a technique ID
├── tests/            # sample logs + expected results for wazuh-logtest
├── eval/             # scripts: alert extraction, coverage / TPR / MTTD
├── deploy/           # Ansible / scripts to rebuild the lab
└── docs/             # rule ↔ ATT&CK catalog, architecture, lab notes, worklog
```

- A linter checks rule XML, unique IDs in the custom range, and the presence of descriptions and `<mitre>` tags.
- A test runner checks each rule against its malicious and benign samples using Wazuh's logtest.
- `docs/rule-catalog.csv` is the single source of truth for the ATT&CK matrix: rule ID, technique, tactic, log source, scenario, test case, false-positive notes, evasion notes, status, and development/holdout split.
- Commit messages follow a `feat(rule): <id> <name> [<technique>]` convention, which also produces the changelog.

## 12. Expected deliverables

1. A stable Wazuh lab collecting Sysmon and OS logs from Windows and Linux, with scripts to rebuild it.
2. 30–50 custom rules, documented, mapped to ATT&CK, and managed in Git.
3. 30–50 repeatable attack scenarios with expected results.
4. An evaluation report comparing configurations A, B and C on coverage, TPR, FPR, MTTD and performance.
5. An ATT&CK dashboard, alerting, and 2–3 automated responses through Active Response.
6. The thesis report, slides, a demo video of the multi-step scenario, and a public GitHub repository (after a secrets scan).

## 13. Timeline

### 13.1 Months 1–3

| Week | Work | Output |
|---|---|---|
| 1 | Confirm scope, find advisor; read Wazuh documentation (architecture, decoders, rule syntax, ATT&CK module); create repo; collect learning material | Outline, repo, reference table |
| 2 | Build the lab: virtual network, Ubuntu (Wazuh), Windows, Linux VMs; clean snapshots; network diagram | Working lab, network diagram |
| 3 | Install Wazuh all-in-one; deploy Windows/Linux agents; verify connectivity; agent groups | Agents visible on dashboard |
| 4 | Install and configure Sysmon; collect Security/PowerShell logs; auditd and auth/syslog on Linux; centralized `agent.conf` per group; enable raw log storage | **Milestone 1:** complete Sysmon + OS log pipeline |
| 5 | Survey default rules; set up the `wazuh-logtest` workflow; collect 24–72 h clean baseline; run scenarios against default rules (configs A/B) | Coverage report v0 (baseline) |
| 6 | Rule batch 1: Initial/Credential Access and Execution (brute force, PowerShell, WMI, cmd, …) | 10–12 rules + scenarios |
| 7 | Rule batch 2: Persistence, Privilege Escalation, Defense Evasion | 10–12 rules + scenarios |
| 8 | Rule batch 3: Credential dumping, Discovery, Lateral Movement, C2, Impact; false-positive tuning | **Milestone 2:** ≥ 30 rules, coverage v1, Navigator matrix |
| 9 | ATT&CK dashboard; saved searches; alerting (email/Slack or script); FIM for important directories and registry | Dashboard and alerting |
| 10 | Active Response: block brute-force IPs, lock accounts / isolate per scenario; assess risk of false blocking | 2–3 automated responses |
| 11 | Full A/B/C evaluation: every scenario at least 3 runs, baseline logs, EPS and resource measurement; automated `eval/` scripts | TPR/FPR/MTTD/performance tables |
| 12 | Package the MVP: Ansible/scripts to rebuild the lab, README, demo video, draft Architecture and Evaluation chapters, advisor meeting | **Milestone 3: MVP v1.0**, repo, draft report |

If work slips by more than one week, drop the third Active Response or lower-priority techniques first. The evaluation is never cut.

### 13.2 Months 4–6

| Month | Content |
|---|---|
| 4: Expand and tune | Grow to 50+ rules (more tactics and variants); multi-step correlation rules; CDB allowlists/IOCs; noise reduction; update rules for new Wazuh versions |
| 5: Advanced Wazuh features | Vulnerability Detection and SCA (CIS benchmarks); VirusTotal integration; Suricata as an optional extra log source; automated coverage reporting via the Wazuh API; advanced attack variants (evasion, obfuscation) to test rule robustness; optional simple anomaly detection |
| 6: Finalize and defend | Re-run the full evaluation for v2 and compare v1 → v2; finish report, slides and video; clean the repo and reproducibility docs; defense preparation |

**Periodic update cycle:** every two weeks, pick one new ATT&CK technique group (or one real-world attack report), then write rules, test, and record a changelog entry, mirroring a real SOC detection-engineering lifecycle.

## 14. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Not enough RAM when running several VMs | Limit indexer heap; run Kali only during attacks; use offline datasets and replay |
| Rules produce many false positives | Test against clean baseline from the start; allowlists/CDB; iterative tuning |
| Rules overfit the scenarios | Separate development and independent test sets; validate on public datasets |
| Logs do not parse; rules are "silent" | Always test with `wazuh-logtest`; keep sample logs in `tests/`; re-run tests after every upgrade |
| Scope too broad | Stay on the core (Sysmon + OS logs + rules + scenarios + evaluation); extensions go to months 4–6 |
| Reconfiguration effort | Ansible/scripts and snapshots from the start |
| Safety incidents during attacks | Isolated lab network; snapshot before each run; no real malware outside a sandbox |
| Windows evaluation edition expires (~90 days) | Scripted rebuild from ISO; keep ISO and checksum on the external HDD; rebuild before the measured evaluation phase; ask the university about licensed access **[TBD]** |
| Lab needed for a follow-on project after February 2027 | Keep the repo and setup scripts as the durable base, not the VM images |

## 15. References (starter list, to be verified before citing)

Verify every item, and add the literature-review sources from section 5.

- Wazuh documentation (architecture, ruleset, decoders, rules syntax, `wazuh-logtest`, MITRE ATT&CK module, Active Response, API reference)
- MITRE ATT&CK knowledge base and ATT&CK Navigator
- Microsoft Sysinternals — Sysmon documentation
- Sysmon configurations: SwiftOnSecurity/sysmon-config, olafhartong/sysmon-modular
- Atomic Red Team and Invoke-AtomicRedTeam
- SigmaHQ rule repository and specification
- OTRF Security-Datasets
- EVTX-ATTACK-SAMPLES
- **[TBD]** peer-reviewed papers from the literature review

## Appendix A: Open items

- [ ] Advisor name and meeting schedule
- [ ] Faculty outline template (if any) and required length
- [ ] Hypervisor, Windows and Ubuntu versions (record in `docs/lab/lab-setup.md`)
- [ ] Windows licensing options from the university
- [ ] Final scenario list after the default-rule survey (week 5)
- [ ] Development / holdout split assigned for every scenario
