#!/usr/bin/env python3
"""Fill deployed/deployed_rules.csv from a SIEM's rule export.

  python scripts/import_deployed.py --format elastic  export.ndjson
  python scripts/import_deployed.py --format splunk   savedsearches.conf
  python scripts/import_deployed.py --format sentinel analytics_rules.json
  python scripts/import_deployed.py --format csv      rules.csv --title-column "Rule name"

Formats:
  elastic   Kibana > Security > Rules > Export (NDJSON). Matched on rule_id, which is the
            Rule ID of Elastic detection-rules; other rules fall back to their name.
  splunk    savedsearches.conf from the app or $SPLUNK_HOME/etc/apps/*/local. Only enabled
            correlation searches are taken; "ESCU - <name> - Rule" is reduced to <name>.
  sentinel  Analytics rules exported as an ARM template (JSON). Matched on displayName,
            which is the Sigma or vendor rule title when rules were converted from them.
  csv       Any CSV with one rule per row: --title-column (required) and optionally
            --id-column. Use this for QRadar, Google SecOps, CrowdStrike, Cortex XSIAM,
            Sumo Logic, Exabeam or Securonix exports.

Matching by title only works when the rule keeps its original name in the SIEM. Check
deployed/match_report.csv after the next run of scripts/deployed_coverage.py.

By default new rules are added to the list and existing lines are kept; --replace
starts the list over.
"""

from __future__ import annotations

import argparse
import configparser
import csv
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIELDS = ["Source", "Rule ID", "Title", "Notes"]


def from_elastic(path: Path, siem: str) -> list[dict]:
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        if "rule_id" not in r:  # the export ends with a summary object
            continue
        if r.get("enabled") is False:
            continue
        immutable = r.get("immutable") or r.get("rule_source", {}).get("type") == "external"
        out.append({"Source": "Elastic Detection Rules" if immutable else "",
                    "Rule ID": r["rule_id"] if immutable else "", "Title": r.get("name", ""),
                    "Notes": f"{siem} export"})
    return out


def from_splunk(path: Path, siem: str) -> list[dict]:
    cp = configparser.RawConfigParser(strict=False, interpolation=None)
    cp.optionxform = str
    cp.read_string(re.sub(r"\\\n", " ", path.read_text(encoding="utf-8", errors="replace")))
    out = []
    for name in cp.sections():
        sec = cp[name]
        if sec.get("disabled", "0").strip() in ("1", "true"):
            continue
        if sec.get("action.correlationsearch.enabled", sec.get("action.notable", "1")).strip() in ("0", "false"):
            continue
        title = re.sub(r"^ESCU - ", "", name)
        title = re.sub(r" - Rule$", "", title).strip()
        out.append({"Source": "", "Rule ID": "", "Title": title, "Notes": f"{siem}: {name}"})
    return out


def from_sentinel(path: Path, siem: str) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    res = data.get("resources", data if isinstance(data, list) else [data])
    out = []
    for r in res:
        p = r.get("properties", r)
        name = p.get("displayName")
        if not name or p.get("enabled") is False:
            continue
        out.append({"Source": "", "Rule ID": "", "Title": name, "Notes": f"{siem} analytics rule"})
    return out


def from_csv(path: Path, siem: str, title_col: str, id_col: str | None) -> list[dict]:
    with path.open(newline="", encoding="utf-8-sig") as fh:
        rows = list(csv.DictReader(fh))
    if rows and title_col not in rows[0]:
        raise SystemExit(f"Column {title_col!r} not in {path}; columns: {', '.join(rows[0])}")
    return [{"Source": "", "Rule ID": (r.get(id_col) or "").strip() if id_col else "",
             "Title": (r.get(title_col) or "").strip(), "Notes": f"{siem} export"} for r in rows if (r.get(title_col) or "").strip()]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("export", type=Path)
    ap.add_argument("--format", required=True, choices=["elastic", "splunk", "sentinel", "csv"])
    ap.add_argument("--siem", default="", help="name written to Notes (default: the format)")
    ap.add_argument("--title-column")
    ap.add_argument("--id-column")
    ap.add_argument("--list", type=Path, default=ROOT / "deployed" / "deployed_rules.csv")
    ap.add_argument("--replace", action="store_true", help="replace the list instead of adding to it")
    args = ap.parse_args()
    siem = args.siem or args.format
    if args.format == "elastic":
        new = from_elastic(args.export, siem)
    elif args.format == "splunk":
        new = from_splunk(args.export, siem)
    elif args.format == "sentinel":
        new = from_sentinel(args.export, siem)
    else:
        if not args.title_column:
            ap.error("--title-column is required for --format csv")
        new = from_csv(args.export, siem, args.title_column, args.id_column)

    existing = []
    if args.list.exists() and not args.replace:
        with args.list.open(newline="", encoding="utf-8-sig") as fh:
            existing = list(csv.DictReader(fh))
    key = lambda r: ((r.get("Source") or "").lower(), (r.get("Rule ID") or "").lower(), (r.get("Title") or "").lower())  # noqa: E731
    seen = {key(r) for r in existing}
    added = [r for r in new if key(r) not in seen and not seen.add(key(r))]
    args.list.parent.mkdir(parents=True, exist_ok=True)
    with args.list.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        w.writerows(existing + added)
    print(f"{len(new)} rules read from {args.export}, {len(added)} added, {len(existing) + len(added)} in {args.list}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
