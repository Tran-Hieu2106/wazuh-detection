# Baseline: default Wazuh rules observed (Wazuh 4.14.10)

Observed in alerts.json on wazuh01. Descriptions marked (truncated) were cut off in screenshots; confirm them in /var/ossec/ruleset/rules/.

## Windows (win-ep01, Sysmon + Security 4688 + PowerShell 4104)

| Rule | Level | ATT&CK | Description | Observed cause |
|---|---|---|---|---|
| 92057 | 12 | T1059.001 | Powershell.exe spawned a powershell process which executed a base64 encoded command | -EncodedCommand, -e, and via cmd.exe (fires on the cmd.exe event); NOT -enc |
| 92027 | 4 | T1059.001 | Powershell process spawned powershell instance | -enc variant (generic, only level 4) |
| 92032 | 3 | T1087, T1059.003 | (description not captured) | cmd.exe launched by PowerShell in the via-cmd run |
| 92031 | 3 | - | Discovery activity executed | whoami, net user |
| 92033 | 3 | - | Discovery activity spawned via powershell execution | whoami, net user from PowerShell |
| 92213 | 15 | T1105 | Executable file dropped in folder commonly used by malware | Collateral on every encoded-PowerShell run (PowerShell __PSScriptPolicyTest_*.ps1 in user Temp) and Edge component unpacking DLLs in Temp |
| 92205 | 9 | T1105 | Powershell process created an executable file in W... (truncated) | Agent SCA scan, 2026-12-06 09:19 |
| 92066 | 4 | T1059.001 | SecEdit.exe ... (truncated) | Agent SCA scan, secedit /export |
| 67027 | 3 | - | A process was created. | Every Security 4688 event (about 20-100 per hour during testing) |
| 19007 / 19008 / 19009 | 7 / 3 / 3 | - | SCA check results (family inferred, descriptions not captured) | First SCA scan 2026-12-06 09:18-09:19 (about 480 alerts) |
| 61104, 60642 | 3 | - | (not identified) | Not investigated |

Rule 92057 regex (0800-sysmon_id_1.xml): parentImage must match powershell.exe; commandLine must match
`powershell\.exe.+\-\b(encodedcommand|e|ea|ec|encodeda|encode|en|enco)\b`. The list omits -enc, -encod, -encoded, -encodedc and longer prefixes.

## Linux (lin-ep01, auth.log and syslog)

| Rule | Level | Description |
|---|---|---|
| 5402 | 3 | Successful sudo to ROOT executed. |
| 5501 / 5502 | 3 | PAM: Login session opened / closed. |
| 2902 | 7 | New dpkg (Debian Package) installed. |
| 2904 | 7 | Dpkg (Debian Package) half configured. |
| (TBD) | | Failed SSH login as a non-existent user: rule ID not yet recorded |

## Notes
- Agent SCA, FIM and rootcheck scans run at every agent start and generate alerts from the agent's own activity. SCA is disabled in the windows group; vulnerability detection is disabled on the manager.
- Rule 92213 at level 15 fires on benign Edge and PowerShell activity: do not use alert level alone as an Active Response trigger.