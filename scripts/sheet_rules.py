#!/usr/bin/env python3
"""Per-tactic rule lists in ATT&CK order, for one spreadsheet tab per tactic.

Reads the rule CSV of each tactic and writes dashboard/rules/<tactic>.csv (or --out-dir),
one row per rule and technique of that tactic, sorted by technique, sub-technique,
source and title:

  Technique ID, Technique, Sub-technique ID, Sub-technique, Detection strategies,
  Platforms, Rule, Source, Severity, Log source, Rule link

A rule that covers several techniques of the tactic gets one row per technique. Rules
with no technique of the tactic are listed last, with the technique columns empty.

  python scripts/sheet_rules.py
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from attack_mapping import split_ids  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
RULES_CSV = "MITRE ATT&CK Detection Rules - {}.csv"
FIELDS = ["Technique ID", "Technique", "Sub-technique ID", "Sub-technique", "Detection strategies",
          "Platforms", "Rule", "Source", "Severity", "Log source", "Rule link"]


def tech_sort(tid: str) -> tuple:
    if not tid:
        return (1, 0, 0)
    base, _, sub = tid[1:].partition(".")
    return (0, int(base), int(sub or 0))


def tactic_rows(rules: list[dict], short: str, attack: dict) -> list[dict]:
    techniques, strategies = attack["techniques"], attack["detection_strategies"]
    out = []
    for r in rules:
        rule_dets = split_ids(r["Detection Strategy IDs"])
        techs = [t for t in split_ids(r["Technique IDs"]) if short in techniques.get(t, {}).get("tactics", [])]
        for tid in techs or [""]:
            parent, _, sub = tid.partition(".")
            dets = [d for d in rule_dets if tid and tid in strategies.get(d, {}).get("techniques", [])]
            out.append({
                "Technique ID": parent,
                "Technique": techniques.get(parent, {}).get("name", ""),
                "Sub-technique ID": tid if sub else "",
                "Sub-technique": techniques[tid]["name"] if sub else "",
                "Detection strategies": "; ".join(f"{d} {strategies[d]['name']}" for d in dets),
                "Platforms": r["Mapped Platforms"],
                "Rule": r["Title"],
                "Source": r["Source"],
                "Severity": r["Severity"],
                "Log source": r["Platform / Log Source"],
                "Rule link": r["Source URL"],
            })
    out.sort(key=lambda x: (tech_sort(x["Technique ID"]), tech_sort(x["Sub-technique ID"] or x["Technique ID"]),
                            x["Source"], x["Rule"].lower()))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rules-dir", type=Path, default=ROOT)
    ap.add_argument("--attack-json", type=Path, default=ROOT / "data" / "attack_enterprise.json")
    ap.add_argument("--out-dir", type=Path, default=ROOT / "dashboard" / "rules")
    args = ap.parse_args()

    attack = json.loads(args.attack_json.read_text(encoding="utf-8"))
    args.out_dir.mkdir(parents=True, exist_ok=True)
    total = 0
    for t in attack["tactics"]:
        path = args.rules_dir / RULES_CSV.format(t["name"])
        if not path.exists():
            continue
        with path.open(newline="", encoding="utf-8-sig") as fh:
            rows = tactic_rows(list(csv.DictReader(fh)), t["short"], attack)
        with (args.out_dir / f"{t['short']}.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=FIELDS, lineterminator="\n")
            w.writeheader()
            w.writerows(rows)
        total += len(rows)
    print(f"{total} rows -> {args.out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
