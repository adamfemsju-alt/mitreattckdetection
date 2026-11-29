#!/usr/bin/env python3
"""Data files for the coverage dashboard, built from the coverage views and rule CSVs.

Reads coverage/<tactic>.md, coverage/<tactic>.csv and the rule CSV of each tactic, and
writes five files to dashboard/ (or --out-dir):

  tactics.csv       one row per tactic: strategies, analytics and rules, covered and total
  platforms.csv     one row per tactic x platform: analytics with a rule, of all analytics
  sources.csv       one row per tactic x source: number of rules
  strategies.csv    one row per tactic x detection strategy: rules, analytics with a rule,
                    platforms without a rule, status (Full / Delvis / Ingen regel)
  unique_rules.csv  one row per source: unique rule ids over all tactics

Tactics are taken in ATT&CK kill-chain order from data/attack_enterprise.json; a tactic
is included when its coverage view exists.

  python scripts/dashboard_data.py
"""

from __future__ import annotations

import argparse
import collections
import csv
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES_CSV = "MITRE ATT&CK Detection Rules - {}.csv"

STATUS_FULL, STATUS_PARTIAL, STATUS_NONE = "Full", "Delvis", "Ingen regel"


def read_csv(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8-sig") as fh:
        return list(csv.DictReader(fh))


def write_csv(path: Path, rows: list[dict], fields: list[str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def summary_numbers(md: str, path: Path) -> dict:
    def grab(pattern: str) -> tuple[int, int]:
        m = re.search(pattern, md)
        if not m:
            raise SystemExit(f"{path}: summary line not found ({pattern})")
        return int(m[1]), int(m[2])

    s = grab(r"Detection strategies with at least one rule: \*\*(\d+) of (\d+)\*\*")
    a = grab(r"Analytics \(strategy x platform\) with at least one rule: \*\*(\d+) of (\d+)\*\*")
    r = grab(r"Rules that map to an? .+? strategy: (\d+) of (\d+)")
    return dict(strategies=s[1], strategies_covered=s[0], analytics=a[1], analytics_covered=a[0],
                rules=r[1], rules_mapped=r[0])


def platform_rows(md: str, tactic: str) -> list[dict]:
    section = md.split("## Per platform", 1)[-1].split("\n## ", 1)[0]
    rows = []
    for m in re.finditer(r"^\| ([^|]+?) \| (\d+) of (\d+) \| \d+ \|$", section, re.M):
        rows.append(dict(tactic=tactic, platform=m[1], analytics=int(m[3]), covered=int(m[2])))
    return rows


def strategy_rows(cov: list[dict], tactic: str) -> list[dict]:
    by_key: dict[tuple[str, str], dict] = {}
    for r in cov:
        key = (r["Technique ID"], r["Detection Strategy ID"])
        e = by_key.setdefault(key, dict(
            tactic=tactic, technique_id=r["Technique ID"], technique=r["Technique Name"],
            strategy_id=r["Detection Strategy ID"], strategy=r["Detection Strategy"],
            rules=int(r["Rules (strategy)"] or 0), analytics=0, analytics_covered=0, missing=[]))
        if r["Analytic ID"]:
            e["analytics"] += 1
            if r["Status"] == "Covered":
                e["analytics_covered"] += 1
            else:
                e["missing"].append(r["Platform"])
    out = []
    for e in by_key.values():
        if e["rules"] == 0:
            status = STATUS_NONE
        elif e["analytics_covered"] == e["analytics"]:
            status = STATUS_FULL
        else:
            status = STATUS_PARTIAL
        missing = e.pop("missing")
        out.append({**e, "platforms_missing": ", ".join(missing), "status": status})
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--coverage-dir", type=Path, default=ROOT / "coverage")
    ap.add_argument("--rules-dir", type=Path, default=ROOT)
    ap.add_argument("--attack-json", type=Path, default=ROOT / "data" / "attack_enterprise.json")
    ap.add_argument("--out-dir", type=Path, default=ROOT / "dashboard")
    args = ap.parse_args()

    tactics_meta = json.loads(args.attack_json.read_text(encoding="utf-8"))["tactics"]
    tactics, platforms, sources, strategies = [], [], [], []
    unique: dict[str, str] = {}

    for t in tactics_meta:
        md_path = args.coverage_dir / f"{t['short']}.md"
        cov_path = args.coverage_dir / f"{t['short']}.csv"
        rules_path = args.rules_dir / RULES_CSV.format(t["name"])
        if not (md_path.exists() and cov_path.exists() and rules_path.exists()):
            continue
        md = md_path.read_text(encoding="utf-8")
        tactics.append(dict(order=len(tactics) + 1, tactic=t["name"], tactic_id=t["id"], **summary_numbers(md, md_path)))
        platforms += platform_rows(md, t["name"])
        strategies += strategy_rows(read_csv(cov_path), t["name"])
        rules = read_csv(rules_path)
        for source, n in sorted(collections.Counter(r["Source"] for r in rules).items()):
            sources.append(dict(tactic=t["name"], source=source, rules=n))
        for r in rules:
            unique[r["Rule ID"]] = r["Source"]

    if not tactics:
        print("No coverage views found.", file=sys.stderr)
        return 1

    args.out_dir.mkdir(parents=True, exist_ok=True)
    write_csv(args.out_dir / "tactics.csv", tactics,
              ["order", "tactic", "tactic_id", "strategies", "strategies_covered", "analytics",
               "analytics_covered", "rules", "rules_mapped"])
    write_csv(args.out_dir / "platforms.csv", platforms, ["tactic", "platform", "analytics", "covered"])
    write_csv(args.out_dir / "sources.csv", sources, ["tactic", "source", "rules"])
    write_csv(args.out_dir / "strategies.csv", strategies,
              ["tactic", "technique_id", "technique", "strategy_id", "strategy", "rules", "analytics",
               "analytics_covered", "platforms_missing", "status"])
    counts = collections.Counter(unique.values())
    write_csv(args.out_dir / "unique_rules.csv",
              [dict(source=s, rules=n) for s, n in sorted(counts.items(), key=lambda x: (-x[1], x[0]))],
              ["source", "rules"])
    print(f"{len(tactics)} tactics, {len(strategies)} strategy rows, {len(unique)} unique rules -> {args.out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
