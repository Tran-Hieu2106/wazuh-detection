#!/usr/bin/env bash
# Safe, repeatable Linux lab attack scenario runner for wazuh-detection core rules.
# Appends UTC start/end timestamps to ~/runs.csv for eval/score.py.
#
# Usage:
#   ./run-all-linux.sh --config C --runs 3
#   ./run-all-linux.sh --config C --only 100112,100305 --runs 1
#   ./run-all-linux.sh --config C --dry-run

set -u

CONFIG="C"
RUNS=1
ONLY=""
DRY_RUN=0
HOST_NAME="lin-ep01"
CSV_PATH="${HOME}/runs.csv"
TARGET_WIN="192.168.56.21"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --config) CONFIG="$2"; shift 2 ;;
    --runs) RUNS="$2"; shift 2 ;;
    --only) ONLY="$2"; shift 2 ;;
    --csv) CSV_PATH="$2"; shift 2 ;;
    --host) HOST_NAME="$2"; shift 2 ;;
    --target-win) TARGET_WIN="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [[ ! -f "$CSV_PATH" ]]; then
  echo "run_id,scenario,technique,rule_id,config,host,start_utc,end_utc,notes" > "$CSV_PATH"
fi

should_run() {
  local rid="$1"
  [[ -z "$ONLY" ]] && return 0
  [[ ",$ONLY," == *",$rid,"* ]]
}

run_scenario() {
  local rid="$1" tech="$2" name="$3" cmd="$4"
  should_run "$rid" || return 0
  for ((i=1; i<=RUNS; i++)); do
    local ts run_id start end note=""
    ts="$(date -u +%Y%m%dT%H%M%S)"
    run_id="${CONFIG}-${rid}-r${i}-${ts}"
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "[DRY] ${run_id} | ${tech} | ${name}"
      continue
    fi
    echo "[RUN] ${run_id} | ${tech} | ${name}"
    start="$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"
    if ! bash -c "$cmd"; then
      note="nonzero-exit"
    fi
    end="$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"
    echo "${run_id},${name},${tech},${rid},${CONFIG},${HOST_NAME},${start},${end},${note}" >> "$CSV_PATH"
    sleep 3
  done
}

# 100101 - SSH brute force (self-loop against localhost sshd, 6 attempts)
run_scenario "100101" "T1110.001" "ssh-bruteforce-localhost" \
  'for k in 1 2 3 4 5 6; do ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=2 nosuchlabuser@127.0.0.1 true 2>/dev/null || true; done'

# 100206 - Unusual shell / base64 decode / python pty pattern
run_scenario "100206" "T1059.004" "python-pty-echo-pattern" \
  'printf "bGFiLXRlc3QK" | base64 -d >/dev/null'

# 100305 - Cron job created then removed
run_scenario "100305" "T1053.003" "cron-d-add-remove" \
  'echo "# wazuh-lab-100305" | sudo tee /etc/cron.d/wazuh-lab-test >/dev/null && sudo rm -f /etc/cron.d/wazuh-lab-test'

# 100306 - SSH authorized_keys touched then restored
run_scenario "100306" "T1098.004" "authorized-keys-modify" \
  'mkdir -p "$HOME/.ssh" && touch "$HOME/.ssh/authorized_keys" && cp "$HOME/.ssh/authorized_keys" /tmp/ak.bak && echo "# wazuh-lab-100306" >> "$HOME/.ssh/authorized_keys" && mv /tmp/ak.bak "$HOME/.ssh/authorized_keys"'

# 100402 - Unusual sudo spawning shell
run_scenario "100402" "T1548.003" "sudo-bin-bash" \
  'sudo /bin/bash -c "echo lab-100402 >/dev/null"'

# 100506 - Shell history truncation pattern on temp file named .bash_history
run_scenario "100506" "T1070.003" "truncate-bash-history-tmp" \
  'touch /tmp/.bash_history && truncate -s 0 /tmp/.bash_history && rm -f /tmp/.bash_history'

# 100112 - Read /etc/shadow with cat
run_scenario "100112" "T1003.008" "cat-etc-shadow" \
  'sudo cat /etc/shadow >/dev/null'

# 100605 - Local port scan with nc -zv (safe, loopback only)
run_scenario "100605" "T1046" "nc-port-scan-localhost" \
  'nc -zv -w1 127.0.0.1 22 80 443 2>/dev/null || true'

# 100613 - Accepted SSH login (triggers when logging in via SSH; placeholder note)
echo "[INFO] 100613 (T1021.004) triggers on any accepted SSH login (e.g., ssh <user>@192.168.56.31); record it manually or run from host/Kali."
echo "Done. Run log written to $CSV_PATH"
