# Lab setup notes

Record every decision and version here. This file is the basis for the reproducibility claim in the thesis.
Never write passwords, API keys or tokens in this file (use a password manager).
Last updated: 2026-12-22

## Host
- Machine: laptop, Windows 11, 16 GB RAM, internal SSD
- Hypervisor: VMware Workstation (25H2 or later)
- VM storage: C:\Users\Admin\Documents\Virtual Machines (internal SSD); ISOs, backups and datasets: external HDD (path: [TBD])
- Free space on C: on 2026-11-22: 53.1 GB (plan: at least 80 GB free before building the Windows VM)
- Hyper-V / WSL2 / Memory Integrity enabled on host: [TBD]

## Network
- Host-only network (VMnet1): 192.168.56.0/24, DHCP disabled, no gateway
- Second adapter per VM: NAT (VMnet8), guest range 192.168.255.0/24, used for updates only
- All VMs on UTC
- Only the NAT interface has a default route

## Virtual machines

| VM | OS | Host-only IP | RAM | vCPU | Disk | Role |
|---|---|---|---|---|---|---|
| wazuh01 | Ubuntu Server 24.04.5 LTS | 192.168.56.10 (ens32) | 6 GB | 3 | 60 GB thin (59 GB root) | Wazuh all-in-one |
| lin-ep01 | Ubuntu Server 24.04.5 LTS | 192.168.56.31 (ens34) | 1.5 GB | 2 | 25 GB thin | Linux endpoint, Wazuh agent 001 |
| win-ep01 | Windows 11 Enterprise Evaluation 26H2 (build 26300.9974) | 192.168.56.21 | 4 GB | 2 | 64 GB thin | Windows endpoint, Wazuh agent 002 (group windows) |
| attacker | [TBD] | [TBD] | [TBD] | [TBD] | [TBD] | Exists; powered off, to be documented |

## Software versions
- Wazuh (manager, indexer, dashboard, agent): 4.14.10
- Wazuh indexer: OpenSearch 2.19.6
- Filebeat (bundled by Wazuh): 7.10.2
- Wazuh requirements page lists Ubuntu 24.04 as supported for the server (checked Nov 2026)
- Components held with apt-mark hold (manager, indexer, dashboard, filebeat, agent) so versions stay matched
- Sysmon and config: Sysmon v15.22 with SwiftOnSecurity config (see agent-config/sysmon/README.md)
- Atomic Red Team / Invoke-AtomicRedTeam: [TBD]

## Wazuh server configuration
- Indexer heap: -Xms2g / -Xmx2g (set in /etc/wazuh-indexer/jvm.options; backup in the home folder)
- vm.max_map_count=262144, vm.swappiness=10, 4 GB swap file
- Idle measurements after restart: heap.current 293 MB of 2 GB (14%), cluster green (1 node), java process about 2.4 GB resident, about 2.9 GiB memory available, swap not in use
- Vulnerability detection: DISABLED for the MVP (enabled=no in ossec.conf, confirmed); planned for re-enabling in month 5
  - The feed it had already downloaded uses about 13 GB under /var/ossec/queue/vd and was left in place
  - Keep this setting identical across configurations A, B and C
- Agent groups: linux, windows

## Agents
- 001 lin-ep01, group linux, version 4.14.10, active
- 002 win-ep01, group windows, version 4.14.10, active
- First default-rule alerts observed from lin-ep01: 5402 (sudo to root, level 3), 5501 and 5502 (PAM session opened/closed, level 3), 2902 and 2904 (dpkg installed / half configured, level 7)
- Failed-SSH test (user nosuchuser): raw log lines confirmed in auth.log; alert rule ID: [TBD]

## Windows evaluation edition
- ISO file: 26300.9457.260913-1737.26h2_ge_release_svc_refresh_CLIENTENTERPRISEEVAL_OEMRET_x64FRE_en-us.iso
- ISO SHA-256: [TBD]
- Install date: 2026-12-04
- Expiry date (slmgr /xpr): 2027-03-05
- Rearm count (slmgr /dlv): 2
- Rebuild plan: reinstall from the ISO and re-run the setup scripts; keep the ISO and its checksum on the external HDD

## Snapshots

| VM | Snapshot | Meaning |
|---|---|---|
| wazuh01 | 00-clean-os | Ubuntu 24.04.5, updated, static IP, UTC, before Wazuh |
| wazuh01 | 02-wazuh-installed | Wazuh 4.14.10 all-in-one, heap 2 GB, vulnerability detection off |
| wazuh01 | 03-windows-agent-enrolled | Configuration B (default rules only) after win-ep01 enrollment |
| wazuh01 | 04-config-b-frozen | Configuration B frozen (2026-12-22, powered off): linux/windows agent.conf SCA off, auditd collection active, default rules only |
| lin-ep01 | 02-agent-enrolled | Ubuntu 24.04.5, Wazuh agent 001 enrolled in group linux |
| lin-ep01 | 03-config-b-auditd | Configuration B frozen (2026-12-22, powered off): auditd installed with wazuh-detection.rules, SCA disabled, journald active |
| win-ep01 | 00-clean-os | Windows 11 Enterprise Evaluation, before Sysmon |
| win-ep01 | 02-agent-enrolled | Sysmon v15.22, Wazuh agent 002 enrolled in group windows |
| all | 01-network-ok | Reserved for when all three VMs exist and every VM can reach every other |

## Verification checklist
- [x] wazuh01 and lin-ep01 reach each other over the host-only network
- [x] Host can ping and SSH to both Ubuntu VMs
- [x] Package updates work through the NAT adapter
- [x] Clocks on UTC and synchronized
- [x] Agent active in the dashboard; alerts reach the manager
- [x] win-ep01 built and enrolled
- [ ] Host keeps at least 2 GB RAM free with all VMs running

## Rebuild checklist (for the Windows endpoint)
1. Create the VM (UEFI, Secure Boot, TPM, host-only + NAT adapters)
2. Install Windows from the evaluation ISO, set IP, UTC, firewall rule for ping
3. Install Sysmon with the project configuration
4. Install the Wazuh agent (4.14.10, same as the manager) into group windows
5. Run the verification checklist, then snapshot

## Known issues
- The first Wazuh install attempt was interrupted when the host C: drive filled up; reverted to 00-clean-os and reinstalled
- Vulnerability detection had written about 15 GB (feed plus temporary files) before it was disabled
- Git Bash fails with a fork error on the host; plain git works in PowerShell
- The Windows 11 evaluation ISO download was first blocked by a Microsoft "high demand" page; downloaded later
- Advisor email sent (awaiting reply)
## Update 2026-12-07: Windows endpoint and collection
- win-ep01: Windows 11 Enterprise Evaluation 26H2, build 26300.9974 (ISO base 26300.9457), installed 2026-12-04, expires 2027-03-05, remaining rearm count 2; TPM present and ready, Secure Boot on; preview update KB5132057 deliberately skipped; adapters: Ethernet0 host-only 192.168.56.21, Ethernet1 NAT
- Sysmon v15.22 with SwiftOnSecurity config (SHA-256 in agent-config/sysmon/README.md)
- Wazuh agent 002 (4.14.10), group windows; windows group agent.conf: SCA disabled, Sysmon and PowerShell/Operational channels collected
- Audit settings: Security 4688 with command line, PowerShell Script Block Logging (see agent-config/windows/README.md)
- Alert volume 2026-12-07: / on wazuh01 25 GB used and 32 GB free, 2.1 Gi RAM available, swap unused; rule 67027 about 20-100 per hour on win-ep01
- Snapshots: win-ep01 00-clean-os (Windows only, before Sysmon) and 02-agent-enrolled; wazuh01 00-clean-os, 02-wazuh-installed, 03-windows-agent-enrolled (configuration B: default rules only)
- Known issue: default rule 92213 (level 15) fires on benign Edge and PowerShell activity

## Update 2026-12-22: Configuration B frozen and clean baseline started
- `lin-ep01` (`001`, group `linux`): `auditd` installed with `agent-config/linux/audit.rules`; `journald` collects auth/sudo/SSH/syslog (no duplicate `auth.log`/`syslog` in `agent.conf`); `agent-config/linux/agent.conf` verified active (`Analyzing file: '/var/log/audit/audit.log'`, `SCA disabled`)
- Configuration B snapshots (powered off): `lin-ep01` `03-config-b-auditd`, `wazuh01` `04-config-b-frozen` (`win-ep01` `02-agent-enrolled`)
- Both agents `001 lin-ep01` and `002 win-ep01` verified `Active` after reboot
- Clean baseline (24h, default rules only, `logall=no`, `logall_json=no`, SCA off, vulnerability detection off): started **`2026-12-22T06:51:49Z`**, ended **`2026-12-23T06:51:49Z`** (`2,826` alerts total, `943` at level >= 5: `win-ep01` 2,420, `wazuh01` 377, `lin-ep01` 29; see `eval/results/baseline-window.md`)
- Note: 10 SCA alerts observed during baseline (e.g. rule `19010` CIS Ubuntu 24.04), likely from manager `000 wazuh01` itself (only `windows`/`linux` agent groups disabled SCA)