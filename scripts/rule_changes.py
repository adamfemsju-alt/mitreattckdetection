#!/usr/bin/env python3
"""Rolling log of rule changes for the spreadsheet: dashboard/changes.csv.

Compares the rule CSVs in the working tree with the same files at a git ref (default HEAD,
i.e. the last committed version before this run) using the same diff as change_email.py:
a rule is keyed on Source + Rule ID, with the Source URL as fallback, and mapping columns
and Ingested At do not count as changes. Each new, modified or removed rule is added to
dashboard/changes.csv with today's date. Rows older than --days are dropped, and a row that
is already in the log for the same date is not added again.

Columns: Date, Status (New / Modified / Removed), Tactics, Technique IDs, Rule, Source,
Severity, Changed fields, Priority technique, Rule link. Newest first.

  python scripts/rule_changes.py              # after the rule CSVs were updated, before commit
  python scripts/rule_changes.py --days 60
"""

from __future__ import annotations

import argparse
import csv
import subprocess
import sys
from datetime import date, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from change_email import diff, techs  # noqa: E402
from priority import PRIORITY_CSV, covers, load_priority  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
RULES_CSV = "MITRE ATT&CK Detection Rules - {}.csv"
FIELDS = ["Date", "Status", "Tactics", "Technique IDs", "Rule", "Source", "Severity", "Changed fields",
          "Priority technique", "Rule link"]
STATUS_ORDER = {"New": 0, "Modified": 1, "Removed": 2}


def read_rows(text: str) -> list[dict]:
    return list(csv.DictReader(text.lstrip("﻿").splitlines()))


def key(r: dict) -> tuple[str, str]:
    return (r.get("Source", "").strip(), r.get("Rule ID", "").strip())


def load_side(tactics: list[dict], rules_dir: Path, ref: str | None) -> tuple[dict, dict]:
    """Rules keyed on (Source, Rule ID), and the tactic names each rule is listed under."""
    rules, where = {}, {}
    for t in tactics:
        name = RULES_CSV.format(t["name"])
        if ref:
            res = subprocess.run(["git", "show", f"{ref}:{name}"], cwd=rules_dir, capture_output=True, text=True)
            if res.returncode != 0:
                continue
            rows = read_rows(res.stdout)
        else:
            path = rules_dir / name
            if not path.exists():
                continue
            rows = read_rows(path.read_text(encoding="utf-8-sig"))
        for r in rows:
            k = key(r)
            if not k[1]:
                continue
            rules[k] = r
            where.setdefault(k, []).append(t["name"])
    return rules, where


def main() -> int:
    import json

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rules-dir", type=Path, default=ROOT)
    ap.add_argument("--base-ref", default="HEAD", help="git ref with the previous rule CSVs")
    ap.add_argument("--attack-json", type=Path, default=ROOT / "data" / "attack_enterprise.json")
    ap.add_argument("--priority", type=Path, default=PRIORITY_CSV)
    ap.add_argument("--out", type=Path, default=ROOT / "dashboard" / "changes.csv")
    ap.add_argument("--days", type=int, default=30, help="keep this many days of changes")
    ap.add_argument("--date", default=date.today().isoformat())
    args = ap.parse_args()

    tactics = json.loads(args.attack_json.read_text(encoding="utf-8"))["tactics"]
    old, old_where = load_side(tactics, args.rules_dir, args.base_ref)
    new, new_where = load_side(tactics, args.rules_dir, None)
    added, changed, removed = diff(old, new)
    prio = load_priority(args.priority)

    def row(status: str, r: dict, where: dict, fields: list[str]) -> dict:
        ids = techs(r)
        hits = [f"#{p['rank']} {p['technique_id']}" for p in prio if covers(p["technique_id"], ids)]
        return {"Date": args.date, "Status": status, "Tactics": ", ".join(where.get(key(r), [])),
                "Technique IDs": ", ".join(ids), "Rule": r.get("Title", ""), "Source": r.get("Source", ""),
                "Severity": r.get("Severity", ""), "Changed fields": ", ".join(fields),
                "Priority technique": ", ".join(hits), "Rule link": r.get("Source URL", "")}

    today = [row("New", r, new_where, []) for r in added]
    today += [row("Modified", r, new_where, [f[0] for f in fields]) for r, fields in changed]
    today += [row("Removed", r, old_where, []) for r in removed]

    log = []
    if args.out.exists():
        with args.out.open(newline="", encoding="utf-8") as fh:
            log = list(csv.DictReader(fh))
    cutoff = (date.fromisoformat(args.date) - timedelta(days=args.days - 1)).isoformat()
    seen = {(r["Date"], r["Status"], r["Source"], r["Rule link"], r["Rule"]) for r in log}
    log += [r for r in today if (r["Date"], r["Status"], r["Source"], r["Rule link"], r["Rule"]) not in seen]
    log = [r for r in log if r["Date"] >= cutoff]
    # Newest date first; within a date New, Modified, Removed; then source and rule name.
    log.sort(key=lambda r: (STATUS_ORDER.get(r["Status"], 9), r["Source"], r["Rule"].lower()))
    log.sort(key=lambda r: r["Date"], reverse=True)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS, lineterminator="\n")
        w.writeheader()
        w.writerows(log)
    print(f"{len(added)} new, {len(changed)} modified, {len(removed)} removed today; "
          f"{len(log)} rows in the last {args.days} days -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
