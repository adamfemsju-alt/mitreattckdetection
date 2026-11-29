#!/usr/bin/env python3
"""Coverage counting only the rules that are deployed in your SIEM.

Reads deployed/deployed_rules.csv (Source, Rule ID, Title, Notes; see deployed/README.md),
matches it against each tactic's rule CSV and writes:

  coverage/deployed/<tactic>.csv / .md   coverage view built from deployed rules only
  dashboard/deployed_tactics.csv         public vs deployed coverage per tactic
  deployed/match_report.csv              how many rule rows each list entry matched

Does nothing when the list is empty.

  python scripts/deployed_coverage.py
"""

from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

from attack_mapping import ROOT, Mapper
from coverage import COLUMNS, build, markdown, read_rows

RULES_CSV = "MITRE ATT&CK Detection Rules - {}.csv"


def norm(s: str) -> str:
    return " ".join((s or "").split()).casefold()


def load_list(path: Path) -> list[dict]:
    if not path.exists():
        return []
    out = []
    for r in read_rows(path):
        e = {"source": norm(r.get("Source", "")), "id": norm(r.get("Rule ID", "")), "title": norm(r.get("Title", "")),
             "raw": r}
        if e["id"] or e["title"]:
            out.append(e)
    return out


def matches(entry: dict, row: dict) -> bool:
    if entry["source"] and entry["source"] != norm(row.get("Source", "")):
        return False
    if entry["id"]:
        return entry["id"] == norm(row.get("Rule ID", ""))
    return entry["title"] == norm(row.get("Title", ""))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--list", type=Path, default=ROOT / "deployed" / "deployed_rules.csv")
    ap.add_argument("--rules-dir", type=Path, default=ROOT)
    ap.add_argument("--attack-data", type=Path, default=ROOT / "data" / "attack_enterprise.json")
    ap.add_argument("--out-dir", type=Path, default=ROOT / "coverage" / "deployed")
    ap.add_argument("--dashboard-dir", type=Path, default=ROOT / "dashboard")
    ap.add_argument("--report", type=Path, default=ROOT / "deployed" / "match_report.csv")
    args = ap.parse_args()

    entries = load_list(args.list)
    if not entries:
        print(f"No deployed rules listed in {args.list}; nothing to do.")
        return 0

    mapper = Mapper(path=args.attack_data)
    by_id = {e["id"]: [] for e in entries if e["id"]}
    by_title = {e["title"]: [] for e in entries if not e["id"]}
    hits = [0] * len(entries)
    summary = []
    args.out_dir.mkdir(parents=True, exist_ok=True)

    for t in mapper.attack["tactics"]:
        path = args.rules_dir / RULES_CSV.format(t["name"])
        if not path.exists() or not mapper.tactic_strategies(t["short"]):
            continue
        rows = read_rows(path)
        index_id, index_title = {}, {}
        for r in rows:
            index_id.setdefault(norm(r.get("Rule ID", "")), []).append(r)
            index_title.setdefault(norm(r.get("Title", "")), []).append(r)
        deployed, seen = [], set()
        for i, e in enumerate(entries):
            cands = index_id.get(e["id"], []) if e["id"] else index_title.get(e["title"], [])
            for r in cands:
                if matches(e, r):
                    hits[i] += 1
                    k = (r.get("Source"), r.get("Rule ID"))
                    if k not in seen:
                        seen.add(k)
                        deployed.append(r)

        pub_cov, _ = build(rows, mapper, t["short"])
        cov, table = build(deployed, mapper, t["short"])
        with (args.out_dir / f"{t['short']}.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=COLUMNS, lineterminator="\r\n")
            w.writeheader()
            w.writerows(table)
        md = markdown(deployed, mapper, t["short"], cov, table, path.name)
        md = md.replace("# Detection coverage:", "# Deployed detection coverage:", 1).replace(
            "by `scripts/coverage.py`. Refreshed together with the rules CSV.",
            "by `scripts/deployed_coverage.py`, counting only the rules listed in `deployed/deployed_rules.csv`.", 1)
        (args.out_dir / f"{t['short']}.md").write_text(md, encoding="utf-8")

        def counts(c):
            return (sum(1 for x in c.values() if x["rules"]), len(c),
                    sum(1 for x in c.values() for k in x["analytics"].values() if k),
                    sum(len(x["analytics"]) for x in c.values()))
        ps, n_s, pa, n_a = counts(pub_cov)
        ds, _, da, _ = counts(cov)
        summary.append(dict(order=len(summary) + 1, tactic=t["name"], tactic_id=t["id"], strategies=n_s,
                            strategies_public=ps, strategies_deployed=ds, analytics=n_a, analytics_public=pa,
                            analytics_deployed=da, rules_public=len(rows), rules_deployed=len(deployed)))
        print(f"{t['short']}: {ds}/{n_s} strategies with a deployed rule (public: {ps}), {len(deployed)} deployed rules")

    args.dashboard_dir.mkdir(parents=True, exist_ok=True)
    with (args.dashboard_dir / "deployed_tactics.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(summary[0].keys()), lineterminator="\n")
        w.writeheader()
        w.writerows(summary)
    with args.report.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["Source", "Rule ID", "Title", "Notes", "Matched rule rows"])
        for e, n in zip(entries, hits):
            r = e["raw"]
            w.writerow([r.get("Source", ""), r.get("Rule ID", ""), r.get("Title", ""), r.get("Notes", ""), n])
    missing = sum(1 for n in hits if n == 0)
    print(f"{len(entries)} list entries, {missing} matched no rule (see {args.report})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
