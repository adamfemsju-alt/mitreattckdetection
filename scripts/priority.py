"""Prioritized ATT&CK techniques (data/priority_techniques.csv) and helpers to count their rules.

A rule counts for a priority technique when one of its Technique IDs is the technique or
one of its sub-techniques (T1566 counts T1566.004). Used by dashboard_data.py and change_email.py.
"""

from __future__ import annotations

import csv
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PRIORITY_CSV = ROOT / "data" / "priority_techniques.csv"
TECH_RE = re.compile(r"T\d{4}(?:\.\d{3})?")


def load_priority(path: Path = PRIORITY_CSV) -> list[dict]:
    if not Path(path).exists():
        return []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        rows = [r for r in csv.DictReader(fh) if (r.get("technique_id") or "").strip()]
    for r in rows:
        r["technique_id"] = r["technique_id"].strip()
        r["focus"] = [s for s in TECH_RE.findall(r.get("focus_subtechniques") or "")]
    return sorted(rows, key=lambda r: int(r.get("rank") or 999))


def covers(tech: str, ids) -> bool:
    """True when one of ids is tech or a sub-technique of it."""
    return any(i == tech or i.startswith(tech + ".") for i in ids)


def rule_techs(row: dict) -> list[str]:
    return TECH_RE.findall(row.get("Technique IDs", "") or "")


def rules_for(tech: str, rules) -> list:
    """Rules (rows, or (key, row) pairs from dict.items()) that cover tech."""
    out = []
    for r in rules:
        row = r[1] if isinstance(r, tuple) else r
        if covers(tech, rule_techs(row)):
            out.append(r)
    return out
