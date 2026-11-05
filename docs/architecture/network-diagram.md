# Network diagram

```mermaid
flowchart LR
  subgraph HOST["Host: Windows 11 laptop (16 GB). VMs on internal SSD, external HDD = datasets and backups"]
    subgraph LAB["Host-only network 192.168.56.0/24 (isolated)"]
      WZ["wazuh01 .10<br/>Manager + Indexer + Dashboard<br/>API 55000, indexer 9200"]
      WIN["win-ep01 .21<br/>Sysmon + Security/PowerShell logs<br/>Wazuh agent"]
      LIN["lin-ep01 .31<br/>auditd + auth/syslog + FIM<br/>Wazuh agent"]
      KALI["kali01 .50 (on demand)<br/>Hydra / attack scripts"]
    end
    NAT["NAT adapter (updates only)"]
  end
  WIN -- "1514/tcp events, 1515 enroll" --> WZ
  LIN -- "1514/tcp events, 1515 enroll" --> WZ
  KALI -. "brute force" .-> LIN
  KALI -. "RDP/SMB tests" .-> WIN
  WZ --- NAT
  BROWSER["Host browser"] -- "https://192.168.56.10" --> WZ
  GIT[("Git repo: rules, tests, eval")] -. "deploy scripts" .-> WZ
```

## IP plan

| Host | IP | Role |
|---|---|---|
| host (hypervisor) | 192.168.56.1 | Reaches the dashboard in a browser |
| wazuh01 | 192.168.56.10 | Wazuh all-in-one |
| win-ep01 | 192.168.56.21 | Windows endpoint |
| lin-ep01 | 192.168.56.31 | Linux endpoint |
| kali01 | 192.168.56.50 | Attacker, on demand |

## Notes
- The host-only network has no gateway and no internet access.
- Each VM's NAT adapter is used only for updates and is disabled during attack runs.
- Host-only gateway IP depends on the hypervisor (often .1); adjust if different.