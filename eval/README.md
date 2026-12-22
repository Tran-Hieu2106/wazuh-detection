# Evaluation Pipeline (`eval/`)

`score.py` is zero-dependency Python 3 (stdlib only). It matches executed attack runs against exported Wazuh `alerts.json` files to compute:
- **ATT&CK coverage** (overall, `dev` split, and `holdout` split)
- **TPR** across repeated runs (aim for `>= 3` runs per scenario)
- **MTTD** (median & mean seconds between `start_utc`/`event_utc` and first matching alert at `level >= 5`)
- **Baseline alert rate / FP** per 24h per host (from `--baseline`)
- **MITRE ATT&CK Navigator v4.5 JSON layer** (`--navigator-out`)

## Example Usage

After exporting alerts from `wazuh01` to `eval/results/raw/` (gitignored):

```powershell
python eval/score.py `
  --runs eval/results/runs-all.csv `
  --alerts eval/results/raw/config-b-alerts.jsonl eval/results/raw/config-c-alerts.jsonl `
  --baseline eval/results/raw/config-b-baseline-24h.jsonl `
  --baseline-hours 24 `
  --hosts 2 `
  --min-level 5 `
  --out-csv eval/results/technique-breakdown.csv `
  --out-md eval/results/summary.md `
  --navigator-out eval/results/navigator-config-c.json
```

Load `eval/results/navigator-config-c.json` into https://mitre-attack.github.io/attack-navigator/ to generate the coverage heatmap for the thesis report and slides.
