# Linux endpoint logging settings (configuration B)

Applies to `lin-ep01` (Ubuntu Server 24.04.5 LTS, Wazuh agent 001, group `linux`).

## 1. Install and configure `auditd` on `lin-ep01`

Copy `audit.rules` from this folder to `/etc/audit/rules.d/wazuh-detection.rules`, then run:

```bash
sudo apt-get update && sudo apt-get install -y auditd audispd-plugins
sudo cp audit.rules /etc/audit/rules.d/wazuh-detection.rules
sudo chmod 640 /etc/audit/rules.d/wazuh-detection.rules
sudo augenrules --load
sudo systemctl enable --now auditd
sudo auditctl -l
```

To also catch non-root users modifying `~/.ssh/authorized_keys` or `~/.bash_history`, add explicit watches for your lab user (replacing `<user>`):

```bash
echo "-w /home/<user>/.ssh/ -p wa -k ssh_keys" | sudo tee -a /etc/audit/rules.d/wazuh-detection.rules
echo "-w /home/<user>/.bash_history -p wa -k history_mod" | sudo tee -a /etc/audit/rules.d/wazuh-detection.rules
sudo augenrules --load
```

## 2. Deploy centralized `agent.conf` on `wazuh01`

Before pushing `agent.conf` to `/var/ossec/etc/shared/linux/agent.conf`:

1. `lin-ep01`'s `/var/ossec/etc/ossec.conf` already collects `journald` (which covers SSH, `sudo`, PAM, and syslog), `dpkg.log`, and `active-responses.log` — do **not** add `/var/log/auth.log` or `/var/log/syslog` to `agent.conf` or those alerts will be duplicated. Also confirm `/var/log/audit/audit.log` is not already in `ossec.conf`.
2. Copy `agent.conf` to `wazuh01`:
   ```bash
   sudo cp agent.conf /var/ossec/etc/shared/linux/agent.conf
   sudo chown wazuh:wazuh /var/ossec/etc/shared/linux/agent.conf
   sudo chmod 640 /var/ossec/etc/shared/linux/agent.conf
   ```
3. Restart or wait for agent sync (`sudo systemctl restart wazuh-agent` on `lin-ep01` applies it immediately).

## 3. Verify pipeline before freezing Configuration B

On `lin-ep01`:
```bash
whoami
sudo cat /etc/shadow > /dev/null
ls /var/log/audit/audit.log
sudo tail -n 5 /var/log/audit/audit.log
```

On `wazuh01`:
- Confirm `auditd` events reach `/var/ossec/logs/archives/archives.json` (or `alerts.json` for default rules).
- Confirm SCA scans are disabled (`<sca><enabled>no</enabled></sca>`) on both `windows` and `linux` groups.
- Take Configuration B snapshots of `lin-ep01` (e.g. `03-config-b-auditd`) and `wazuh01` (if updated), record them in `docs/lab/lab-setup.md`, and start the clean baseline window (24–72h).

## Notes
- `history -c` is a shell builtin and does not trigger `execve`; only direct file operations on `.bash_history` appear in `auditd`.
- Keep `agent.conf` and `audit.rules` identical between Configurations B and C so only custom rules change.
- Check for noisy `execve_cmd` events during the clean baseline before enabling custom Discovery rules.
