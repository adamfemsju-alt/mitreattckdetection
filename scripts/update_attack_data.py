#!/usr/bin/env python3
"""Hämtar MITRE ATT&CK Enterprise (STIX) och sparar en kompakt version i
data/attack_enterprise.json:

- taktiker (i matrisordning) och tekniker med namn och taktiker,
- detection strategies (DET####) med vilka tekniker de upptäcker och vilka analyser de har,
- analyser (AN####) med plattformar, data components och loggkällor,
- data components (DC####) med namn.

Körs automatiskt av GitHub Action före regeluppdateringen.

  python scripts/update_attack_data.py                       # ladda ner från GitHub
  python scripts/update_attack_data.py --stix enterprise-attack.json   # använd lokal fil
"""
import argparse, json, pathlib, sys, urllib.request

URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
OUT = pathlib.Path(__file__).resolve().parent.parent / "data" / "attack_enterprise.json"


def ext_id(o):
    return next((r["external_id"] for r in o.get("external_references", [])
                 if r.get("source_name") == "mitre-attack" and r.get("external_id")), None)


def compact(objs):
    live = [o for o in objs if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    by_id = {o["id"]: o for o in live}
    tactic_by_id = {o["id"]: o for o in live if o["type"] == "x-mitre-tactic"}
    matrix = next(o for o in live if o["type"] == "x-mitre-matrix")
    tactics = [{"id": ext_id(tactic_by_id[i]), "name": tactic_by_id[i]["name"],
                "short": tactic_by_id[i]["x_mitre_shortname"]} for i in matrix["tactic_refs"]]

    techniques = {}
    for o in live:
        if o["type"] != "attack-pattern" or not ext_id(o):
            continue
        techniques[ext_id(o)] = {
            "name": o["name"],
            "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", []) if p["kill_chain_name"] == "mitre-attack"],
        }

    data_components = {ext_id(o): o["name"] for o in live if o["type"] == "x-mitre-data-component" and ext_id(o)}

    analytics = {}
    for o in live:
        if o["type"] != "x-mitre-analytic" or not ext_id(o):
            continue
        dcs, logs = [], []
        for ref in o.get("x_mitre_log_source_references", []):
            dc = by_id.get(ref.get("x_mitre_data_component_ref"))
            if dc and ext_id(dc) not in dcs:
                dcs.append(ext_id(dc))
            if ref.get("name") and ref["name"] not in logs:
                logs.append(ref["name"])
        analytics[ext_id(o)] = {"platforms": o.get("x_mitre_platforms", []), "data_components": dcs, "log_sources": logs}

    detects = {}
    for r in live:
        if r["type"] == "relationship" and r["relationship_type"] == "detects":
            src, tgt = by_id.get(r["source_ref"]), by_id.get(r["target_ref"])
            if src and tgt and tgt["type"] == "attack-pattern":
                detects.setdefault(r["source_ref"], set()).add(ext_id(tgt))

    strategies = {}
    for o in live:
        if o["type"] != "x-mitre-detection-strategy" or not ext_id(o):
            continue
        ans = [ext_id(by_id[a]) for a in o.get("x_mitre_analytic_refs", []) if a in by_id]
        strategies[ext_id(o)] = {
            "name": o["name"],
            "techniques": sorted(t for t in detects.get(o["id"], ()) if t in techniques),
            "analytics": sorted(a for a in ans if a in analytics),
        }

    version = next((o.get("x_mitre_version") for o in objs if o["type"] == "x-mitre-collection"), "?")
    return {"version": version, "tactics": tactics, "techniques": techniques,
            "detection_strategies": strategies, "analytics": analytics, "data_components": data_components}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--stix", type=pathlib.Path, help="lokal enterprise-attack.json (annars hämtas den)")
    ap.add_argument("--out", type=pathlib.Path, default=OUT)
    args = ap.parse_args()
    if args.stix:
        objs = json.loads(args.stix.read_text(encoding="utf-8"))["objects"]
    else:
        with urllib.request.urlopen(URL, timeout=300) as r:
            objs = json.load(r)["objects"]
    data = compact(objs)
    args.out.write_text(json.dumps(data, ensure_ascii=False, indent=0, sort_keys=True) + "\n", encoding="utf-8")
    print(f"ATT&CK v{data['version']}: {len(data['tactics'])} taktiker, {len(data['techniques'])} tekniker, "
          f"{len(data['detection_strategies'])} detection strategies, {len(data['analytics'])} analyser -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
