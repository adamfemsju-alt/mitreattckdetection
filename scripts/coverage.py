#!/usr/bin/env python3
"""Coverage view: which ATT&CK detection strategies and analytics (per platform) of a
tactic have detection rules in the CSV, and where the gaps are.

Writes two files to coverage/ (or --out-dir):
  <tactic>.csv  one row per analytic (strategy x platform) with rule counts
  <tactic>.md   matrix strategy x platform, list of gaps and mapping statistics

  python scripts/coverage.py                                   # Command and Control
  python scripts/coverage.py --tactic exfiltration --csv exfil.csv
"""

from __future__ import annotations

import argparse
import collections
import csv
import sys
from pathlib import Path

from attack_mapping import OS_PLATFORMS, PLATFORM_ORDER, ROOT, Mapper, normalize_log_source, rule_key, strategy_coverage

DEFAULT_CSV = ROOT / "MITRE ATT&CK Detection Rules - Command and Control.csv"
DET_URL = "https://attack.mitre.org/detectionstrategies/{}"
COLUMNS = ["Technique ID", "Technique Name", "Detection Strategy ID", "Detection Strategy", "Analytic ID",
           "Platform", "Analytic Data Components", "Rules (analytic)", "Rules (strategy)", "Rules by Source", "Status"]


def read_rows(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8-sig") as fh:
        return list(csv.DictReader(fh))


def platform_of(mapper: Mapper, an: str) -> str:
    return ", ".join(mapper.analytics[an]["platforms"])


def build(rows, mapper: Mapper, tactic: str):
    cov = strategy_coverage(rows, mapper, tactic)
    by_key = {rule_key(r): r for r in rows}
    dc_names = mapper.attack.get("data_components", {})
    table = []
    for det, c in cov.items():
        s = mapper.strategies[det]
        tech = ", ".join(s["techniques"])
        tname = ", ".join(mapper.techniques[t]["name"] for t in s["techniques"])
        for an, keys in sorted(c["analytics"].items(), key=lambda kv: [PLATFORM_ORDER.index(p) if p in PLATFORM_ORDER else 99
                                                                      for p in mapper.analytics[kv[0]]["platforms"]]):
            src = collections.Counter(by_key[k]["Source"] for k in keys)
            table.append({
                "Technique ID": tech,
                "Technique Name": tname,
                "Detection Strategy ID": det,
                "Detection Strategy": s["name"],
                "Analytic ID": an,
                "Platform": platform_of(mapper, an),
                "Analytic Data Components": ", ".join(dc_names.get(d, d) for d in mapper.analytics[an]["data_components"]),
                "Rules (analytic)": len(keys),
                "Rules (strategy)": len(c["rules"]),
                "Rules by Source": "; ".join(f"{k}: {v}" for k, v in sorted(src.items())),
                "Status": "Covered" if keys else ("Gap (strategy covered)" if c["rules"] else "Gap"),
            })
    return cov, table


def markdown(rows, mapper: Mapper, tactic: str, cov, table, csv_name: str) -> str:
    tid, tname = next(((t["id"], t["name"]) for t in mapper.attack["tactics"] if t["short"] == tactic), ("", tactic))
    platforms = [p for p in PLATFORM_ORDER if any(p in mapper.analytics[a]["platforms"] for c in cov.values() for a in c["analytics"])]
    n_det = len(cov)
    n_det_cov = sum(1 for c in cov.values() if c["rules"])
    n_an = sum(len(c["analytics"]) for c in cov.values())
    n_an_cov = sum(1 for c in cov.values() for k in c["analytics"].values() if k)
    in_tactic = set().union(*(c["rules"] for c in cov.values())) if cov else set()

    L = [f"# Detection coverage: {tname} ({tid})", "",
         f"Built from `{csv_name}` and MITRE ATT&CK Enterprise v{mapper.version} by `scripts/coverage.py`. "
         "Refreshed together with the rules CSV.", "",
         f"- Detection strategies with at least one rule: **{n_det_cov} of {n_det}**",
         f"- Analytics (strategy x platform) with at least one rule: **{n_an_cov} of {n_an}**",
         f"- Rules that map to a {tname} strategy: {len(in_tactic)} of {len(rows)}", ""]

    L += ["## Per platform", "", "| Platform | Analytics with rules | Gaps |", "|---|---|---|"]
    for p in platforms:
        ans = [(a, k) for c in cov.values() for a, k in c["analytics"].items() if p in mapper.analytics[a]["platforms"]]
        L.append(f"| {p} | {sum(1 for _, k in ans if k)} of {len(ans)} | {sum(1 for _, k in ans if not k)} |")
    L.append("")

    L += ["## Matrix", "",
          "Number of rules per analytic. **0** is a gap; a blank cell means ATT&CK has no analytic for that platform. "
          "The Strategy column counts every rule for the technique, also rules that could not be tied to a platform. "
          "Rules from network sensors (proxy, DNS, flow, web/WAF logs) count for every platform whose analytic uses that data, "
          "so those columns can be high for network-observable techniques.", "",
          "| Technique | Detection strategy | " + " | ".join(platforms) + " | Strategy |",
          "|---|---|" + "---|" * len(platforms) + "---|"]
    for det, c in cov.items():
        s = mapper.strategies[det]
        cells = []
        for p in platforms:
            ans = [a for a in c["analytics"] if p in mapper.analytics[a]["platforms"]]
            if not ans:
                cells.append("")
            else:
                n = len(set().union(*(c["analytics"][a] for a in ans)))
                cells.append(str(n) if n else "**0**")
        techs = ", ".join(f"{t} {mapper.techniques[t]['name']}" for t in s["techniques"])
        total = len(c["rules"])
        L.append(f"| {techs} | [{det}]({DET_URL.format(det)}) {s['name']} | " + " | ".join(cells)
                 + f" | {total if total else '**0**'} |")
    L.append("")

    gaps = [d for d, c in cov.items() if not c["rules"]]
    L += ["## Gaps", "", "### Strategies without any rule", ""]
    L += [f"- [{d}]({DET_URL.format(d)}) {mapper.strategies[d]['name']} ({', '.join(mapper.strategies[d]['techniques'])})"
          for d in gaps] or ["None."]
    L += ["", "### Platforms without a rule, for strategies that have rules", ""]
    partial = []
    for d, c in cov.items():
        if not c["rules"]:
            continue
        miss = [f"{platform_of(mapper, a)} ({a})" for a, k in c["analytics"].items() if not k]
        if miss:
            partial.append(f"- [{d}]({DET_URL.format(d)}) {', '.join(mapper.strategies[d]['techniques'])}: {', '.join(miss)}")
    L += partial or ["None."]
    L.append("")

    # Mapping quality
    basis = collections.Counter()
    unknown = collections.Counter()
    for r in rows:
        m = mapper.map_row(r)
        basis[m["Mapping Basis"]] += 1
        for u in normalize_log_source(r.get("Platform / Log Source", ""), r.get("Source", "")).unknown:
            unknown[(r["Source"], u)] += 1
    L += ["## How rules were mapped", "",
          "See `scripts/attack_mapping.py` for the method and the log source table.", "",
          "| Mapping basis | Rules |", "|---|---|"]
    for b in ["platform+data component", "platform", "data component", "technique only", "no strategy"]:
        if basis.get(b):
            L.append(f"| {b} | {basis[b]} |")
    L += ["", "- *platform+data component*: the rule's OS and log source match the analytic.",
          "- *platform*: the OS matches, but the log source is not one the analytic lists.",
          "- *data component*: a network sensor (proxy, DNS, flow, ...) whose data the analytic uses.",
          "- *technique only*: the platform could not be tied to an analytic (e.g. cloud/SaaS or no OS given); "
          "the rule counts for the strategy only.",
          "- *no strategy*: the rule has no technique ID.", ""]
    if unknown:
        L += ["Log source values that are not recognised (extend `LOG_SOURCE_RULES`):", ""]
        L += [f"- {s}: `{u}` ({n})" for (s, u), n in sorted(unknown.items())]
        L.append("")
    return "\n".join(L)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--csv", type=Path, default=DEFAULT_CSV, help="rules CSV")
    ap.add_argument("--tactic", default="command-and-control", help="ATT&CK tactic short name")
    ap.add_argument("--attack-data", type=Path, default=ROOT / "data" / "attack_enterprise.json")
    ap.add_argument("--out-dir", type=Path, default=ROOT / "coverage")
    args = ap.parse_args()

    mapper = Mapper(path=args.attack_data)
    if not mapper.tactic_strategies(args.tactic):
        print(f"No detection strategies for tactic {args.tactic!r}", file=sys.stderr)
        return 1
    rows = read_rows(args.csv)
    cov, table = build(rows, mapper, args.tactic)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    out_csv = args.out_dir / f"{args.tactic}.csv"
    with out_csv.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=COLUMNS, lineterminator="\r\n")
        w.writeheader()
        w.writerows(table)
    out_md = args.out_dir / f"{args.tactic}.md"
    out_md.write_text(markdown(rows, mapper, args.tactic, cov, table, args.csv.name), encoding="utf-8")
    covered = sum(1 for c in cov.values() if c["rules"])
    print(f"{args.tactic}: {covered}/{len(cov)} strategies covered -> {out_csv}, {out_md}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
