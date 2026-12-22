# Attack Scenario Runners (`attacks/`)

Isolated-lab only. Every script logs UTC `start_utc` and `end_utc` rows to `runs.csv` so [score.py](file:///c:/dev/wazuh-detection/eval/score.py) can match runs to Wazuh alerts automatically.

## 1. Windows (`win-ep01`, elevated PowerShell)

Copy `attacks/windows/run-all-windows.ps1` to `C:\Tools\run-all-windows.ps1`, then:

```powershell
# Safe dry run first
C:\Tools\run-all-windows.ps1 -Config B -DryRun

# Full safe suite (3 runs per scenario)
C:\Tools\run-all-windows.ps1 -Config B -Runs 3

# Destructive / disruptive scenarios (100501, 100502, 100721) — run LAST before reverting snapshot
C:\Tools\run-all-windows.ps1 -Config B -Only 100502,100721,100501 -Runs 1 -IncludeDestructive
```

Repeat with `-Config C` after deploying `rules/*.xml` to `wazuh01` and restarting `wazuh-manager`.

## 2. Linux (`lin-ep01`)

```bash
chmod +x ~/run-all-linux.sh
~/run-all-linux.sh --config B --dry-run
~/run-all-linux.sh --config B --runs 3
```

Repeat with `--config C` after deploying `rules/*.xml`.

## 3. Cross-Host Scenarios (run from Kali or `lin-ep01` → `win-ep01` `192.168.56.21`)

- **`100102` (`T1110` Windows RDP/network brute force):** run 6 failed RDP/SMB auth attempts (e.g. `hydra` or `xfreerdp` / `smbclient -U baduser%wrong //192.168.56.21/C$`) and append the UTC window to `runs.csv`.
- **`100611` (`T1021.001` RDP logon type 10):** connect via RDP to `192.168.56.21` (requires Remote Desktop enabled on `win-ep01`).
- **`100612` (`T1021.002` SMB logon type 3):** authenticate to `\\192.168.56.21\C$` with a valid local user account.
- **`100613` (`T1021.004` SSH lateral movement):** SSH into `192.168.56.31` with a valid user and record the UTC window.

## 4. Merge Runs & Score

Pull `C:\Tools\runs.csv` (from `win-ep01`) and `~/runs.csv` (from `lin-ep01`) into `eval/results/runs-all.csv` (same header!), export `alerts.json` for Config B and Config C to `eval/results/raw/`, then run [eval/score.py](file:///c:/dev/wazuh-detection/eval/score.py).
