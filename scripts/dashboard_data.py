#!/usr/bin/env python3
"""Data files for the coverage dashboard, built from the coverage views and rule CSVs.

Reads coverage/<tactic>.md, coverage/<tactic>.csv and the rule CSV of each tactic, and
writes five files to dashboard/ (or --out-dir):

  tactics.csv       one row per tactic: strategies, analytics and rules, covered and total
  platforms.csv     one row per tactic x platform: analytics with a rule, of all analytics
  sources.csv       one row per tactic x source: number of rules
  strategies.csv    one row per tactic x detection strategy: rules, analytics with a rule,
                    platforms without a rule, status (Full / Partial / No rule)
  unique_rules.csv  one row per source: unique rule ids over all tactics
  priority.csv      one row per prioritized technique (data/priority_techniques.csv):
                    rules, rules per source, analytics with a rule, platforms without a
                    rule, rules ingested in the last 7 days, deployed rules, status

and, from data/siem_support.csv (which rule sources each SIEM can run, natively or by
converting Sigma rules with a pySigma backend):

  siems.csv           one row per SIEM: how it gets rules, number of usable rules
  siem_tactics.csv    one row per SIEM x tactic: strategies and analytics with a usable rule
  siem_platforms.csv  one row per SIEM x tactic x platform: analytics with a usable rule
  siem_strategies.csv one row per tactic x strategy: usable rules and analytics with a rule,
                      two columns per SIEM (rules__<key>, covered__<key>)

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
from datetime import date, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from attack_mapping import PLATFORM_ORDER, Mapper, rule_key, strategy_coverage  # noqa: E402
from priority import covers, load_priority, rule_techs  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
RULES_CSV = "MITRE ATT&CK Detection Rules - {}.csv"

STATUS_FULL, STATUS_PARTIAL, STATUS_NONE = "Full", "Partial", "No rule"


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


def priority_rows(prio: list[dict], techniques: dict, tactic_names: dict, rules: dict, cov: list[dict],
                  deployed: list[dict], today: date) -> list[dict]:
    """One row per prioritized technique, over the rules and coverage views of all tactics.

    rules: {rule key: row} over all tactics; cov: all coverage CSV rows.
    """
    from deployed_coverage import matches  # local import: only needed here

    since = (today - timedelta(days=7)).isoformat()
    out = []
    for p in prio:
        t = p["technique_id"]
        hits = [r for r in rules.values() if covers(t, rule_techs(r))]
        by_source = collections.Counter(r["Source"] for r in hits)
        analytics: dict[str, dict] = {}
        for r in cov:
            tid = r["Technique ID"]
            if r["Analytic ID"] and (tid == t or tid.startswith(t + ".")):
                a = analytics.setdefault(r["Analytic ID"], dict(tid=tid, platform=r["Platform"], covered=False))
                a["covered"] |= r["Status"] == "Covered"
        missing = [a["platform"] if a["tid"] == t else f"{a['platform']} ({a['tid']})"
                   for a in analytics.values() if not a["covered"]]
        covered = sum(1 for a in analytics.values() if a["covered"])
        focus = [f"{s}: {sum(1 for r in hits if covers(s, rule_techs(r)))}" for s in p["focus"]]
        no_rule_focus = [s for s in p["focus"] if not any(covers(s, rule_techs(r)) for r in hits)]
        if not hits:
            status = STATUS_NONE
        elif covered == len(analytics) and not no_rule_focus:
            status = STATUS_FULL
        else:
            status = STATUS_PARTIAL
        info = techniques.get(t, {})
        out.append(dict(
            rank=p["rank"], technique_id=t, technique=info.get("name") or p.get("technique", ""), group=p.get("group", ""),
            tactics=", ".join(tactic_names.get(x, x) for x in info.get("tactics", [])),
            rules=len(hits), rules_by_source="; ".join(f"{s}: {n}" for s, n in sorted(by_source.items())),
            focus_rules="; ".join(focus), analytics=len(analytics), analytics_covered=covered,
            platforms_missing=", ".join(missing),
            rules_ingested_7d=sum(1 for r in hits if (r.get("Ingested At") or "")[:10] >= since),
            deployed_rules=sum(1 for r in hits if any(matches(e, r) for e in deployed)) if deployed else "",
            status=status, sources=p.get("sources", ""), note=p.get("note", "")))
    return out


PRIORITY_FIELDS = ["rank", "technique_id", "technique", "group", "tactics", "rules", "rules_by_source", "focus_rules",
                   "analytics", "analytics_covered", "platforms_missing", "rules_ingested_7d", "deployed_rules",
                   "status", "sources", "note"]


def siem_key(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")


def load_siems(path: Path) -> list[dict]:
    siems: dict[str, dict] = {}
    for r in read_csv(path):
        e = siems.setdefault(r["SIEM"], {"siem": r["SIEM"], "key": siem_key(r["SIEM"]), "rules": [], "how": []})
        if r["Source"]:
            e["rules"].append((r["Source"], r["Log source contains"].strip().lower()))
            e["how"].append(f"{r['Source']}{' (' + r['Log source contains'].strip(' /') + ')' if r['Log source contains'] else ''}: "
                            f"{'native' if r['How'] == 'native' else 'Sigma conversion'} ({r['Note']})")
        else:
            e["how"].append(r["Note"])
    return list(siems.values())


def usable(siem: dict, row: dict) -> bool:
    for source, contains in siem["rules"]:
        if row["Source"] == source and (not contains or contains in row.get("Platform / Log Source", "").lower()):
            return True
    return False


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--coverage-dir", type=Path, default=ROOT / "coverage")
    ap.add_argument("--rules-dir", type=Path, default=ROOT)
    ap.add_argument("--attack-json", type=Path, default=ROOT / "data" / "attack_enterprise.json")
    ap.add_argument("--out-dir", type=Path, default=ROOT / "dashboard")
    ap.add_argument("--siems", type=Path, default=ROOT / "data" / "siem_support.csv")
    ap.add_argument("--priority", type=Path, default=ROOT / "data" / "priority_techniques.csv")
    ap.add_argument("--deployed", type=Path, default=ROOT / "deployed" / "deployed_rules.csv")
    args = ap.parse_args()

    attack = json.loads(args.attack_json.read_text(encoding="utf-8"))
    tactics_meta = attack["tactics"]
    all_rules: dict[tuple[str, str], dict] = {}
    all_cov: list[dict] = []
    tactics, platforms, sources, strategies = [], [], [], []
    unique: dict[str, str] = {}
    siems = load_siems(args.siems) if args.siems.exists() else []
    mapper = Mapper(path=args.attack_json) if siems else None
    siem_tac, siem_plat, siem_strat = [], [], []
    siem_unique = {s["key"]: set() for s in siems}

    for t in tactics_meta:
        md_path = args.coverage_dir / f"{t['short']}.md"
        cov_path = args.coverage_dir / f"{t['short']}.csv"
        rules_path = args.rules_dir / RULES_CSV.format(t["name"])
        if not (md_path.exists() and cov_path.exists() and rules_path.exists()):
            continue
        md = md_path.read_text(encoding="utf-8")
        tactics.append(dict(order=len(tactics) + 1, tactic=t["name"], tactic_id=t["id"], **summary_numbers(md, md_path)))
        platforms += platform_rows(md, t["name"])
        cov_rows = read_csv(cov_path)
        all_cov += cov_rows
        strategies += strategy_rows(cov_rows, t["name"])
        rules = read_csv(rules_path)
        for r in rules:
            all_rules.setdefault(rule_key(r), r)
        for source, n in sorted(collections.Counter(r["Source"] for r in rules).items()):
            sources.append(dict(tactic=t["name"], source=source, rules=n))
        for r in rules:
            unique[r["Rule ID"]] = r["Source"]
        if siems:
            cov = strategy_coverage(rules, mapper, t["short"])
            plats = [p for p in PLATFORM_ORDER
                     if any(p in mapper.analytics[a]["platforms"] for c in cov.values() for a in c["analytics"])]
            allowed = {s["key"]: {rule_key(r) for r in rules if usable(s, r)} for s in siems}
            strat_rows = {}
            for e in strategies:
                if e["tactic"] == t["name"]:
                    strat_rows[e["strategy_id"]] = {"tactic": t["name"], "strategy_id": e["strategy_id"]}
            for sm in siems:
                ok = allowed[sm["key"]]
                siem_unique[sm["key"]] |= {k[1] for k in ok}
                sc = ac = an = 0
                for det, c in cov.items():
                    hit = bool(c["rules"] & ok)
                    acov = sum(1 for k in c["analytics"].values() if k & ok)
                    sc += hit
                    ac += acov
                    an += len(c["analytics"])
                    if det in strat_rows:
                        strat_rows[det][f"rules__{sm['key']}"] = len(c["rules"] & ok)
                        strat_rows[det][f"covered__{sm['key']}"] = acov
                siem_tac.append(dict(siem=sm["siem"], order=len(tactics), tactic=t["name"], strategies=len(cov),
                                     strategies_covered=sc, analytics=an, analytics_covered=ac,
                                     rules=sum(1 for r in rules if rule_key(r) in ok)))
                for p in plats:
                    ans = [k for c in cov.values() for a, k in c["analytics"].items() if p in mapper.analytics[a]["platforms"]]
                    siem_plat.append(dict(siem=sm["siem"], tactic=t["name"], platform=p, analytics=len(ans),
                                          covered=sum(1 for k in ans if k & ok)))
            siem_strat += list(strat_rows.values())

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
    prio = load_priority(args.priority)
    if prio:
        from deployed_coverage import load_list
        write_csv(args.out_dir / "priority.csv",
                  priority_rows(prio, attack["techniques"], {t["short"]: t["name"] for t in tactics_meta},
                                all_rules, all_cov, load_list(args.deployed), date.today()),
                  PRIORITY_FIELDS)
    if siems:
        write_csv(args.out_dir / "siems.csv",
                  [dict(order=i + 1, siem=sm["siem"], key=sm["key"], usable_rules=len(siem_unique[sm["key"]]),
                        rule_sources="; ".join(sm["how"])) for i, sm in enumerate(siems)],
                  ["order", "siem", "key", "usable_rules", "rule_sources"])
        write_csv(args.out_dir / "siem_tactics.csv", siem_tac,
                  ["siem", "order", "tactic", "strategies", "strategies_covered", "analytics", "analytics_covered", "rules"])
        write_csv(args.out_dir / "siem_platforms.csv", siem_plat, ["siem", "tactic", "platform", "analytics", "covered"])
        cols = ["tactic", "strategy_id"] + [f"{p}__{sm['key']}" for sm in siems for p in ("rules", "covered")]
        write_csv(args.out_dir / "siem_strategies.csv", siem_strat, cols)
    print(f"{len(tactics)} tactics, {len(strategies)} strategy rows, {len(unique)} unique rules -> {args.out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
