# Lab setup notes

Record every decision and version here. This file is the basis for the reproducibility claim in the thesis.
Never write passwords, API keys or tokens in this file (use a password manager).

## Host
- Machine: laptop, Windows 11, 16 GB RAM, internal SSD
- Hypervisor and version: [TBD]
- VM storage: internal SSD (path: [TBD]); ISOs, backups and datasets: external HDD (path: [TBD])
- Hyper-V / WSL2 / Memory Integrity enabled on host: [TBD]

## Network
- Host-only network: 192.168.56.0/24, DHCP disabled, no gateway
- Second adapter per VM: NAT, for updates only (disable during attack runs)
- All VMs on UTC

## Virtual machines

| VM | OS and version | IP | RAM | vCPU | Disk | Installed on | Notes |
|---|---|---|---|---|---|---|---|
| wazuh01 | Ubuntu Server [TBD] | 192.168.56.10 | 6 GB | 3 | [TBD] | [TBD] | Wazuh all-in-one |
| win-ep01 | Windows 11 Enterprise Evaluation, build [TBD] | 192.168.56.21 | 4 GB | 2 | [TBD] | [TBD] | Sysmon + Wazuh agent |
| lin-ep01 | Ubuntu Server [TBD] | 192.168.56.31 | 1.5 GB | 1-2 | [TBD] | [TBD] | auditd + Wazuh agent |
| kali01 | Kali [TBD] | 192.168.56.50 | 2 GB | 2 | [TBD] | [TBD] | Powered on only during attacks |

## Windows evaluation edition
- Install date: [TBD]
- Expiry date (`slmgr /xpr`): [TBD]
- Rearm count (`slmgr /dlv`): [TBD]
- Rebuild plan: reinstall from the ISO and re-run the setup scripts; ISO and checksum kept on the external HDD

## Software versions
- Wazuh (manager, indexer, dashboard, agents - must match): [TBD]
- Indexer heap: -Xms/-Xmx [TBD]
- Sysmon and config: [TBD]
- Atomic Red Team / Invoke-AtomicRedTeam: [TBD]

## Snapshots

| VM | Snapshot | Date | Meaning |
|---|---|---|---|
| all | 00-clean-os | [TBD] | Fresh install, updates, static IP, UTC |
| all | 01-network-ok | [TBD] | Connectivity and clock checks pass |

## Verification checklist
- [ ] Every VM can ping every other VM
- [ ] SSH from the host to the Ubuntu VMs works
- [ ] Package updates work through the NAT adapter
- [ ] Clocks agree within a couple of seconds (UTC)
- [ ] Host keeps at least 2 GB RAM free with all VMs running

## Rebuild checklist (for the Windows endpoint)
1. Create the VM (UEFI, Secure Boot, TPM, host-only + NAT adapters)
2. Install Windows from the evaluation ISO, set IP, UTC, firewall rule for ping
3. Install Sysmon with the project configuration
4. Install the Wazuh agent (same version as the manager) into group `windows`
5. Run the verification checklist, then snapshot

## Known issues
- [TBD]