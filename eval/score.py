#!/usr/bin/env python3
"""Evaluate Wazuh detection performance across configurations A / B / C.

Zero external dependencies (Python 3 stdlib only).

Reads:
  --alerts     One or more Wazuh alerts files (.json, .jsonl, .gz)
  --runs       CSV of attack runs (supports both legacy and runner schemas)
  --catalog    docs/rule-catalog.csv (for technique names, core/stretch, dev/holdout split)
  --baseline   Optional clean baseline alerts JSONL for FPR / alert-rate calculation
  --baseline-hours  Active hours covered by the baseline file (default: 24.0)
  --hosts      Number of monitored endpoint hosts for FPR/24h/host (default: 2)
  --window-sec Match tolerance in seconds after end_utc (default: 120)

Outputs:
  - Printed A / B / C summary table (coverage, dev vs holdout, TPR, MTTD, FPR)
  --out-csv        Per-technique breakdown CSV
  --out-md         Markdown summary report table
  --navigator-out  MITRE ATT&CK Navigator v4.5 JSON layer (for the selected --nav-config)
"""
from __future__ import annotations

import argparse
import collections
import csv
import datetime as dt
import gzip
import json
import os
import statistics
import sys
from typing import Dict, Iterable, List, Optional, Tuple


def parse_utc(ts: str) -> Optional[dt.datetime]:
    """Parse ISO-8601 timestamps from Wazuh (+0000 / Z) or PowerShell (.o)."""
    if not ts:
        return None
    s = ts.strip()
    if not s or s.startswith("<"):
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    elif len(s) >= 5 and s[-5] in ("+", "-") and s[-3] != ":":
        s = s[:-2] + ":" + s[-2:]
    # Trim fractional seconds beyond 6 digits (PowerShell emits 7 digits)
    if "." in s:
        head, tail = s.split(".", 1)
        tz_pos = max(tail.find("+"), tail.find("-"))
        if tz_pos != -1:
            frac, tz = tail[:tz_pos], tail[tz_pos:]
            s = f"{head}.{frac[:6].ljust(6, '0')}{tz}"
        else:
            s = f"{head}.{tail[:6].ljust(6, '0')}"
    try:
        parsed = dt.datetime.fromisoformat(s)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def iter_alerts(paths: Iterable[str]) -> Iterable[dict]:
    seen_ids = set()
    for path in paths:
        if not path or not os.path.exists(path):
            print(f"[warn] alert file not found: {path}", file=sys.stderr)
            continue
        opener = gzip.open if path.endswith(".gz") else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                eid = ev.get("id")
                if eid:
                    if eid in seen_ids:
                        continue
                    seen_ids.add(eid)
                yield ev


def alert_techniques(ev: dict) -> List[str]:
    rule = ev.get("rule", {})
    mitre = rule.get("mitre", {})
    ids = mitre.get("id", []) if isinstance(mitre, dict) else []
    if isinstance(ids, str):
        return [ids]
    return list(ids)


def load_catalog(path: str) -> Dict[str, dict]:
    by_rule = {}
    with open(path, encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            by_rule[row["rule_id"].strip()] = row
    return by_rule


def load_runs(path: str, config_filter: Optional[str] = None) -> List[dict]:
    rows = []
    with open(path, encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            cfg = (row.get("config") or "").strip().upper()
            if config_filter and cfg != config_filter.upper():
                continue
            rid = (row.get("run_id") or "").strip()
            if not rid or "discarded" in (row.get("notes") or "").lower():
                continue
            start_dt = parse_utc(row.get("start_utc", ""))
            end_dt = parse_utc(row.get("end_utc", "")) or start_dt
            if not start_dt:
                print(f"[warn] skipping run {rid}: invalid start_utc={row.get('start_utc')!r}", file=sys.stderr)
                continue
            rows.append({
                "run_id": rid,
                "config": cfg or "UNKNOWN",
                "technique": (row.get("technique") or "").strip(),
                "rule_id": (row.get("rule_id") or "").strip(),
                "scenario": (row.get("scenario") or "").strip(),
                "host": (row.get("host") or "").strip().lower(),
                "start_dt": start_dt,
                "end_dt": end_dt,
                "event_dt": parse_utc(row.get("event_utc", "")),
                "alert_dt": parse_utc(row.get("alert_utc", "")),
                "manual_rule_ids": (row.get("rule_ids") or "").strip(),
            })
    return rows


def match_run_to_alerts(
    run: dict,
    alerts: List[Tuple[dt.datetime, dict]],
    window_sec: int,
    min_level: int,
) -> dict:
    start_w = run["start_dt"] - dt.timedelta(seconds=5)
    end_w = run["end_dt"] + dt.timedelta(seconds=window_sec)
    tech = run["technique"]
    target_rule = run["rule_id"]
    target_host = run["host"]

    matched_exact = []
    matched_custom = []
    matched_any_mitre = []

    for ts, ev in alerts:
        if ts < start_w or ts > end_w:
            continue
        if target_host:
            agent_name = (ev.get("agent", {}).get("name") or "").lower()
            if agent_name and agent_name != target_host:
                continue
        rule = ev.get("rule", {})
        lvl = int(rule.get("level", 0) or 0)
        rid = str(rule.get("id", ""))
        mitre_ids = alert_techniques(ev)
        if lvl < min_level:
            continue
        if target_rule and rid == target_rule:
            matched_custom.append((ts, rid, lvl, mitre_ids))
        if tech and tech in mitre_ids:
            matched_exact.append((ts, rid, lvl, mitre_ids))
        elif tech and any(m.startswith(tech.split(".")[0]) for m in mitre_ids):
            matched_any_mitre.append((ts, rid, lvl, mitre_ids))

    hits = matched_exact or matched_custom
    # Fallback to manually recorded legacy alerts if no JSONL alerts provided
    if not hits and run["manual_rule_ids"] and not alerts:
        detected = "TP" in run["manual_rule_ids"]
        mttd = None
        if run["event_dt"] and run["alert_dt"]:
            mttd = (run["alert_dt"] - run["event_dt"]).total_seconds()
        elif run["alert_dt"]:
            mttd = (run["alert_dt"] - run["start_dt"]).total_seconds()
        return {
            "detected": detected,
            "mttd_sec": mttd,
            "matched_rules": [run["manual_rule_ids"]],
            "mitre_exact": detected,
            "custom_hit": False,
        }

    detected = len(hits) > 0
    mttd = None
    if detected:
        first_ts = min(h[0] for h in hits)
        ref_ts = run["event_dt"] or run["start_dt"]
        mttd = max(0.0, (first_ts - ref_ts).total_seconds())
    return {
        "detected": detected,
        "mttd_sec": mttd,
        "matched_rules": sorted({h[1] for h in hits}),
        "mitre_exact": len(matched_exact) > 0,
        "custom_hit": len(matched_custom) > 0,
        "parent_mitre_only": (not detected and len(matched_any_mitre) > 0),
    }


def score_baseline(paths: List[str], hours: float, hosts: int, min_level: int) -> dict:
    total = 0
    high_lvl = 0
    by_rule = collections.Counter()
    by_agent = collections.Counter()
    custom_fp = 0
    for ev in iter_alerts(paths):
        r = ev.get("rule", {})
        lvl = int(r.get("level", 0) or 0)
        rid = str(r.get("id", ""))
        total += 1
        by_agent[ev.get("agent", {}).get("name", "unknown")] += 1
        by_rule[rid] += 1
        if lvl >= min_level:
            high_lvl += 1
            if rid.isdigit() and 100000 <= int(rid) <= 120000:
                custom_fp += 1
    scale = (24.0 / hours) if hours > 0 else 0.0
    per_host = scale / max(1, hosts)
    return {
        "hours": hours,
        "hosts": hosts,
        "total_alerts": total,
        "alerts_ge_min_level": high_lvl,
        "custom_alerts_ge_min_level": custom_fp,
        "alerts_per_24h_per_host": round(high_lvl * per_host, 2),
        "custom_fp_per_24h_per_host": round(custom_fp * per_host, 2),
        "by_agent": dict(by_agent),
        "top_rules": by_rule.most_common(10),
    }


def build_navigator_layer(
    name: str,
    tech_stats: Dict[str, dict],
    catalog_by_tech: Dict[str, List[dict]],
) -> dict:
    techniques = []
    for tech, st in sorted(tech_stats.items()):
        tpr = st["tpr"]
        if tpr >= 0.99:
            color = "#2e7d32"  # green: 100% detected
        elif tpr > 0:
            color = "#f9a825"  # amber: partial
        else:
            color = "#c62828"  # red: missed
        split = "/".join(sorted({r["split"] for r in catalog_by_tech.get(tech, [])}))
        techniques.append({
            "techniqueID": tech,
            "score": round(tpr * 100, 1),
            "color": color,
            "comment": f"TPR={tpr:.2f} ({st['tp']}/{st['runs']}), split={split}, rules={','.join(st['rules'])}",
            "enabled": True,
        })
    return {
        "name": name,
        "versions": {"attack": "15", "navigator": "4.9.5", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Wazuh detection evaluation layer: {name}",
        "techniques": techniques,
        "gradient": {
            "colors": ["#c62828", "#f9a825", "#2e7d32"],
            "minValue": 0,
            "maxValue": 100,
        },
        "legendItems": [
            {"label": "Detected (100%)", "color": "#2e7d32"},
            {"label": "Partial (>0%, <100%)", "color": "#f9a825"},
            {"label": "Missed (0%)", "color": "#c62828"},
        ],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Score Wazuh A/B/C detection runs.")
    ap.add_argument("--alerts", nargs="*", default=[], help="Alerts JSON/JSONL/GZ files")
    ap.add_argument("--runs", required=True, help="CSV file of executed attack runs")
    ap.add_argument("--catalog", default="docs/rule-catalog.csv", help="Path to rule-catalog.csv")
    ap.add_argument("--config", default=None, help="Filter runs to one config (A, B, or C)")
    ap.add_argument("--baseline", nargs="*", default=[], help="Clean baseline alerts JSONL/GZ files")
    ap.add_argument("--baseline-hours", type=float, default=24.0)
    ap.add_argument("--hosts", type=int, default=2)
    ap.add_argument("--window-sec", type=int, default=120)
    ap.add_argument("--min-level", type=int, default=5, help="Minimum alert level counted as detection (default: 5)")
    ap.add_argument("--out-csv", default=None, help="Write per-technique CSV breakdown")
    ap.add_argument("--out-md", default=None, help="Write Markdown summary report")
    ap.add_argument("--navigator-out", default=None, help="Write ATT&CK Navigator v4.5 JSON")
    ap.add_argument("--nav-config", default="C", help="Config to export in Navigator layer (default: C)")
    args = ap.parse_args()

    catalog = load_catalog(args.catalog) if os.path.exists(args.catalog) else {}
    catalog_by_tech: Dict[str, List[dict]] = collections.defaultdict(list)
    for r in catalog.values():
        catalog_by_tech[r["technique"].strip()].append(r)

    runs = load_runs(args.runs, args.config)
    if not runs:
        print("No valid runs found.", file=sys.stderr)
        return 1

    alerts: List[Tuple[dt.datetime, dict]] = []
    for ev in iter_alerts(args.alerts):
        ts = parse_utc(ev.get("timestamp", ""))
        if ts:
            alerts.append((ts, ev))
    alerts.sort(key=lambda x: x[0])

    # Evaluate grouped by config
    by_config: Dict[str, List[Tuple[dict, dict]]] = collections.defaultdict(list)
    for run in runs:
        res = match_run_to_alerts(run, alerts, args.window_sec, args.min_level)
        by_config[run["config"]].append((run, res))

    baseline_stats = None
    if args.baseline:
        baseline_stats = score_baseline(args.baseline, args.baseline_hours, args.hosts, args.min_level)

    summary_rows = []
    detail_rows = []
    nav_tech_stats: Dict[str, dict] = {}

    for cfg in sorted(by_config.keys()):
        pairs = by_config[cfg]
        tp_runs = sum(1 for _, res in pairs if res["detected"])
        fn_runs = len(pairs) - tp_runs
        mttds = [res["mttd_sec"] for _, res in pairs if res["mttd_sec"] is not None]

        tech_map: Dict[str, dict] = {}
        for run, res in pairs:
            t = run["technique"]
            entry = tech_map.setdefault(t, {"runs": 0, "tp": 0, "mttds": [], "rules": set(), "splits": set()})
            entry["runs"] += 1
            if res["detected"]:
                entry["tp"] += 1
            if res["mttd_sec"] is not None:
                entry["mttds"].append(res["mttd_sec"])
            entry["rules"].update(res["matched_rules"])
            if run["rule_id"] in catalog:
                entry["splits"].add(catalog[run["rule_id"]]["split"])
            elif t in catalog_by_tech:
                entry["splits"].update(c["split"] for c in catalog_by_tech[t])

        tech_detected = sum(1 for v in tech_map.values() if v["tp"] > 0)
        tech_total = len(tech_map)
        dev_techs = [v for v in tech_map.values() if "dev" in v["splits"]]
        hold_techs = [v for v in tech_map.values() if "holdout" in v["splits"]]
        dev_cov = (sum(1 for v in dev_techs if v["tp"] > 0) / len(dev_techs)) if dev_techs else 0.0
        hold_cov = (sum(1 for v in hold_techs if v["tp"] > 0) / len(hold_techs)) if hold_techs else 0.0

        summary = {
            "config": cfg,
            "runs": len(pairs),
            "tp_runs": tp_runs,
            "fn_runs": fn_runs,
            "tpr": tp_runs / len(pairs),
            "tech_detected": tech_detected,
            "tech_total": tech_total,
            "coverage": tech_detected / tech_total if tech_total else 0.0,
            "dev_coverage": dev_cov,
            "holdout_coverage": hold_cov,
            "mttd_median": statistics.median(mttds) if mttds else None,
            "mttd_mean": statistics.mean(mttds) if mttds else None,
        }
        if baseline_stats:
            fp_count = baseline_stats["custom_alerts_ge_min_level"] if cfg == "C" else baseline_stats["alerts_ge_min_level"]
            prec = tp_runs / (tp_runs + fp_count) if (tp_runs + fp_count) > 0 else 0.0
            rec = summary["tpr"]
            f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
            summary.update({"fp_baseline": fp_count, "precision": prec, "f1": f1})
        summary_rows.append(summary)

        for tech, v in sorted(tech_map.items()):
            row = {
                "config": cfg,
                "technique": tech,
                "split": "/".join(sorted(v["splits"])) or "unknown",
                "runs": v["runs"],
                "tp": v["tp"],
                "tpr": round(v["tp"] / v["runs"], 3),
                "mttd_median_sec": round(statistics.median(v["mttds"]), 2) if v["mttds"] else "",
                "rules": ";".join(sorted(v["rules"])),
            }
            detail_rows.append(row)
            if cfg == args.nav_config.upper():
                nav_tech_stats[tech] = {
                    "runs": v["runs"],
                    "tp": v["tp"],
                    "tpr": v["tp"] / v["runs"],
                    "rules": sorted(v["rules"]),
                }

    # Print Markdown-friendly table
    lines = [
        "| Config | Runs | TP | TPR | Tech Coverage | Dev Cov | Holdout Cov | Median MTTD (s) | Mean MTTD (s) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for s in summary_rows:
        m_med = f"{s['mttd_median']:.2f}" if s["mttd_median"] is not None else "n/a"
        m_avg = f"{s['mttd_mean']:.2f}" if s["mttd_mean"] is not None else "n/a"
        lines.append(
            f"| {s['config']} | {s['runs']} | {s['tp_runs']} | {s['tpr']*100:.1f}% "
            f"| {s['tech_detected']}/{s['tech_total']} ({s['coverage']*100:.1f}%) "
            f"| {s['dev_coverage']*100:.1f}% | {s['holdout_coverage']*100:.1f}% | {m_med} | {m_avg} |"
        )
    if baseline_stats:
        lines.append("")
        lines.append(
            f"Baseline ({baseline_stats['hours']}h, {baseline_stats['hosts']} hosts, level >= {args.min_level}): "
            f"total={baseline_stats['total_alerts']}, >=min_level={baseline_stats['alerts_ge_min_level']} "
            f"({baseline_stats['alerts_per_24h_per_host']}/24h/host), "
            f"custom_rules={baseline_stats['custom_alerts_ge_min_level']} "
            f"({baseline_stats['custom_fp_per_24h_per_host']}/24h/host)"
        )
    report = "\n".join(lines)
    print(report)

    if args.out_csv:
        os.makedirs(os.path.dirname(os.path.abspath(args.out_csv)), exist_ok=True)
        with open(args.out_csv, "w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=["config", "technique", "split", "runs", "tp", "tpr", "mttd_median_sec", "rules"])
            writer.writeheader()
            writer.writerows(detail_rows)

    if args.out_md:
        os.makedirs(os.path.dirname(os.path.abspath(args.out_md)), exist_ok=True)
        with open(args.out_md, "w", encoding="utf-8") as f:
            f.write(report + "\n")

    if args.navigator_out:
        os.makedirs(os.path.dirname(os.path.abspath(args.navigator_out)), exist_ok=True)
        layer = build_navigator_layer(
            f"Wazuh Config {args.nav_config.upper()} Coverage",
            nav_tech_stats,
            catalog_by_tech,
        )
        with open(args.navigator_out, "w", encoding="utf-8") as f:
            json.dump(layer, f, indent=2)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
