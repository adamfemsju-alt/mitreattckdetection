#!/usr/bin/env python3
"""Hämtar MITRE ATT&CK Enterprise (STIX) och sparar en kompakt mappning
teknik -> taktiker till data/attack_enterprise.json. Kör vid ny ATT&CK-version."""
import json, pathlib, urllib.request

URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
OUT = pathlib.Path(__file__).resolve().parent.parent / "data" / "attack_enterprise.json"


def ext_id(o):
    return next(r["external_id"] for r in o["external_references"] if r.get("source_name") == "mitre-attack")


def main():
    with urllib.request.urlopen(URL) as r:
        objs = json.load(r)["objects"]
    live = [o for o in objs if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    by_id = {o["id"]: o for o in live if o["type"] == "x-mitre-tactic"}
    matrix = next(o for o in live if o["type"] == "x-mitre-matrix")
    tactics = [{"id": ext_id(by_id[i]), "name": by_id[i]["name"], "short": by_id[i]["x_mitre_shortname"]}
               for i in matrix["tactic_refs"]]
    techniques = {}
    for o in live:
        if o["type"] != "attack-pattern":
            continue
        techniques[ext_id(o)] = {
            "name": o["name"],
            "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", []) if p["kill_chain_name"] == "mitre-attack"],
        }
    version = next((o.get("x_mitre_version") for o in objs if o["type"] == "x-mitre-collection"), "?")
    OUT.write_text(json.dumps({"version": version, "tactics": tactics, "techniques": techniques},
                              ensure_ascii=False, indent=0, sort_keys=True))
    print(f"ATT&CK v{version}: {len(tactics)} taktiker, {len(techniques)} tekniker -> {OUT}")


if __name__ == "__main__":
    main()
