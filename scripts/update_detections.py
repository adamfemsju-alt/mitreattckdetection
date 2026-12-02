#!/usr/bin/env python3
"""Refresh the MITRE ATT&CK detection-rule CSV from public source repositories.

For every source repository the script:
  1. makes a shallow clone (or reuses an existing checkout given with --sources-dir),
  2. parses each rule file and extracts title, techniques, tactics, severity,
     platform/log source, creation date and a URL to the rule,
  3. keeps the rules that belong to the selected ATT&CK tactic (Command and
     Control by default): either the rule itself declares the tactic, or one of
     its techniques belongs to that tactic in the ATT&CK knowledge base,
  4. merges the result with the existing CSV on (Source, Rule ID). New and
     changed rows get a fresh "Ingested At" timestamp, unchanged rows keep
     theirs, and rules that disappeared upstream are dropped.

Usage:
    python scripts/update_detections.py                    # clone + update CSV
    python scripts/update_detections.py --dry-run          # only print summary
    python scripts/update_detections.py --sources-dir /tmp/src --attack-json ea.json
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Iterator

import yaml

from attack_mapping import MAPPING_COLUMNS, Mapper

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CSV = REPO_ROOT / "MITRE ATT&CK Detection Rules - Command and Control.csv"
ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)

COLUMNS = [
    "Rule ID",
    "Title",
    "Source",
    "Technique IDs",
    "Technique Names",
    "Severity",
    "Platform / Log Source",
    "Created",
    "Source URL",
    "Ingested At",
    *MAPPING_COLUMNS,
]
# The mapping columns are derived from ATT&CK (see attack_mapping.py) and are filled in
# for every row on each run, so a new ATT&CK release does not bump "Ingested At".
COMPARE_COLUMNS = [c for c in COLUMNS if c != "Ingested At" and c not in MAPPING_COLUMNS]

# Tactic short names as used in ATT&CK kill_chain_phases, with ids and display names.
TACTICS = {
    "command-and-control": ("TA0011", "Command and Control"),
    "exfiltration": ("TA0010", "Exfiltration"),
    "initial-access": ("TA0001", "Initial Access"),
    "execution": ("TA0002", "Execution"),
    "persistence": ("TA0003", "Persistence"),
    "privilege-escalation": ("TA0004", "Privilege Escalation"),
    "defense-evasion": ("TA0005", "Defense Evasion"),
    "stealth": ("TA0005", "Stealth"),
    "defense-impairment": ("TA0112", "Defense Impairment"),
    "credential-access": ("TA0006", "Credential Access"),
    "discovery": ("TA0007", "Discovery"),
    "lateral-movement": ("TA0008", "Lateral Movement"),
    "collection": ("TA0009", "Collection"),
    "impact": ("TA0040", "Impact"),
    "reconnaissance": ("TA0043", "Reconnaissance"),
    "resource-development": ("TA0042", "Resource Development"),
}

TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(text).lower()).strip("-")


def tactic_aliases(short: str) -> set[str]:
    """All spellings that identify one tactic: short name, TA id, display name."""
    tid, name = TACTICS.get(short, ("", short))
    return {slug(short), slug(tid), slug(name), slug(short.replace("-", " "))}


# --------------------------------------------------------------------------- #
# ATT&CK knowledge base
# --------------------------------------------------------------------------- #
class Attack:
    def __init__(self, path: Path | None):
        if path is None:
            print("Downloading ATT&CK STIX data ...", file=sys.stderr)
            with urllib.request.urlopen(ATTACK_URL, timeout=300) as resp:
                data = json.load(resp)
        else:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        self.names: dict[str, str] = {}
        self.tactics: dict[str, set[str]] = {}
        for obj in data["objects"]:
            if obj.get("type") != "attack-pattern":
                continue
            ext = [
                r["external_id"]
                for r in obj.get("external_references", [])
                if r.get("source_name") == "mitre-attack" and "external_id" in r
            ]
            if not ext:
                continue
            tid = ext[0].upper()
            current = not obj.get("revoked") and not obj.get("x_mitre_deprecated")
            # Prefer the non-revoked/non-deprecated object if several share an id.
            if tid in self.names and not current:
                continue
            self.names[tid] = obj["name"]
            self.tactics[tid] = {
                p["phase_name"]
                for p in obj.get("kill_chain_phases", [])
                if p.get("kill_chain_name") == "mitre-attack"
            }

    def name(self, tid: str) -> str:
        return self.names.get(tid, "")

    def in_tactic(self, tid: str, tactic: str) -> bool:
        return tactic in self.tactics.get(tid, set())


# --------------------------------------------------------------------------- #
# Rule model
# --------------------------------------------------------------------------- #
@dataclass
class Rule:
    rule_id: str
    title: str
    techniques: list[str]
    tactics: set[str]  # slugged tactic names/ids declared by the rule
    severity: str
    platform: str
    created: str
    url: str
    extra: dict = field(default_factory=dict)


def uniq(items: Iterable[str]) -> list[str]:
    seen: list[str] = []
    for i in items:
        if i and i not in seen:
            seen.append(i)
    return seen


def techniques_from(values: Iterable) -> list[str]:
    out = []
    for v in values or []:
        out.extend(m.upper() for m in TECH_RE.findall(str(v)))
    return uniq(out)


def as_list(v) -> list:
    if v is None:
        return []
    if isinstance(v, list):
        return v
    return [v]


SEVERITY_MAP = {
    "informational": "Info",
    "info": "Info",
    "low": "Low",
    "medium": "Medium",
    "moderate": "Medium",
    "high": "High",
    "critical": "Critical",
}


def norm_severity(v) -> str:
    if v is None:
        return ""
    return SEVERITY_MAP.get(str(v).strip().lower(), str(v).strip().title())


def load_yaml(path: Path):
    try:
        with path.open(encoding="utf-8") as fh:
            return yaml.safe_load(fh)
    except Exception as exc:  # noqa: BLE001 - malformed upstream files are skipped
        print(f"  skip {path}: {exc}", file=sys.stderr)
        return None


# --------------------------------------------------------------------------- #
# Source collectors
# --------------------------------------------------------------------------- #
@dataclass
class Source:
    name: str
    repo: str
    branch: str
    paths: list[str]  # sparse checkout paths
    collect: Callable[[Path, "Source"], Iterator[Rule]]

    def url(self, root: Path, path: Path) -> str:
        rel = path.relative_to(root).as_posix()
        return f"https://github.com/{self.repo}/blob/{self.branch}/{rel}"


def sigma_files(root: Path, src: Source) -> list[Path]:
    """Sigma rule files: everything under rules/ for SigmaHQ, or every */sigma/
    folder below the source's paths (ThreatDefence keeps one per framework)."""
    if src.repo == "SigmaHQ/sigma":
        return sorted((root / "rules").rglob("*.yml"))
    files: set[Path] = set()
    for top in src.paths:
        for path in (root / top).rglob("*.yml"):
            if "sigma" in path.relative_to(root).parts:
                files.add(path)
    return sorted(files)


def collect_sigma(root: Path, src: Source) -> Iterator[Rule]:
    for path in sigma_files(root, src):
        doc = load_yaml(path)
        if not isinstance(doc, dict) or "id" not in doc or "title" not in doc:
            continue
        tags = [str(t).lower() for t in as_list(doc.get("tags"))]
        attack_tags = [t[len("attack."):] for t in tags if t.startswith("attack.")]
        techniques = techniques_from(t for t in attack_tags if TECH_RE.fullmatch(t))
        tactics = {slug(t) for t in attack_tags if not TECH_RE.fullmatch(t)}
        ls = doc.get("logsource") or {}
        platform = " / ".join(
            str(ls[k]) for k in ("product", "service", "category") if ls.get(k)
        )
        created = doc.get("date") or ""
        yield Rule(
            rule_id=str(doc["id"]),
            title=str(doc["title"]),
            techniques=techniques,
            tactics=tactics,
            severity=norm_severity(doc.get("level")),
            platform=platform,
            created=str(created).replace("/", "-"),
            url=src.url(root, path),
        )


def collect_elastic(root: Path, src: Source) -> Iterator[Rule]:
    for path in sorted((root / "rules").rglob("*.toml")):
        try:
            doc = tomllib.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            print(f"  skip {path}: {exc}", file=sys.stderr)
            continue
        rule = doc.get("rule") or {}
        meta = doc.get("metadata") or {}
        if "rule_id" not in rule:
            continue
        techniques: list[str] = []
        tactics: set[str] = set()
        for threat in as_list(rule.get("threat")):
            tac = threat.get("tactic") or {}
            if tac.get("name"):
                tactics.add(slug(tac["name"]))
            if tac.get("id"):
                tactics.add(slug(tac["id"]))
            for tech in as_list(threat.get("technique")):
                techniques.append(str(tech.get("id", "")).upper())
                for sub in as_list(tech.get("subtechnique")):
                    techniques.append(str(sub.get("id", "")).upper())
        tags = [str(t) for t in as_list(rule.get("tags"))]
        for t in tags:
            if t.lower().startswith("tactic:"):
                tactics.add(slug(t.split(":", 1)[1]))
        platform = ", ".join(
            t.split(":", 1)[1].strip()
            for t in tags
            if t.split(":", 1)[0].strip() in ("Domain", "OS")
        )
        yield Rule(
            rule_id=str(rule["rule_id"]),
            title=str(rule.get("name", "")),
            techniques=uniq(techniques),
            tactics=tactics,
            severity=norm_severity(rule.get("severity")),
            platform=platform,
            created=str(meta.get("creation_date", "")),
            url=src.url(root, path),
        )


def collect_splunk(root: Path, src: Source) -> Iterator[Rule]:
    for path in sorted((root / "detections").rglob("*.yml")):
        doc = load_yaml(path)
        if not isinstance(doc, dict) or "id" not in doc or "name" not in doc:
            continue
        tags = doc.get("tags") or {}
        mitre = doc.get("mitre_attack_id") or tags.get("mitre_attack_id")
        platform = doc.get("security_domain") or tags.get("security_domain") or ""
        yield Rule(
            rule_id=str(doc["id"]),
            title=str(doc["name"]),
            techniques=techniques_from(as_list(mitre)),
            tactics=set(),
            severity="",
            platform=str(platform),
            created=str(doc.get("creation_date") or doc.get("date") or ""),
            url=src.url(root, path),
        )


def collect_panther(root: Path, src: Source) -> Iterator[Rule]:
    for path in sorted((root / "rules").rglob("*.yml")):
        doc = load_yaml(path)
        if not isinstance(doc, dict) or doc.get("AnalysisType") not in ("rule", "scheduled_rule"):
            continue
        if "RuleID" not in doc:
            continue
        reports = (doc.get("Reports") or {}).get("MITRE ATT&CK") or []
        techniques: list[str] = []
        tactics: set[str] = set()
        for entry in as_list(reports):
            parts = str(entry).split(":")
            if len(parts) == 2:
                tactics.add(slug(parts[0]))
                techniques.extend(techniques_from([parts[1]]))
            else:
                techniques.extend(techniques_from([entry]))
        for tag in as_list(doc.get("Tags")):
            if ":" in str(tag):
                tactics.add(slug(str(tag).split(":", 1)[0]))
        yield Rule(
            rule_id=str(doc["RuleID"]),
            title=str(doc.get("DisplayName") or doc["RuleID"]),
            techniques=uniq(techniques),
            tactics=tactics,
            severity=norm_severity(doc.get("Severity")),
            platform=", ".join(str(x) for x in as_list(doc.get("LogTypes"))),
            created="",
            url=src.url(root, path),
        )


def collect_anvilogic(root: Path, src: Source) -> Iterator[Rule]:
    for path in sorted((root / "detections").rglob("*.yml")):
        doc = load_yaml(path)
        if not isinstance(doc, dict) or "id" not in doc or "title" not in doc:
            continue
        tactics = {
            slug(str(t).split(":", 1)[0]) for t in as_list(doc.get("techniques")) if ":" in str(t)
        }
        cats = ", ".join(str(c) for c in as_list(doc.get("data_category")))
        fmt = str(doc.get("logic_format") or "")
        platform = " / ".join(p for p in (cats, fmt) if p)
        # Ids look like 13733.20160; read them verbatim so YAML does not turn
        # them into floats and drop trailing zeros.
        raw_id = re.search(r"^id:\s*['\"]?([^'\"\n]+?)['\"]?\s*$", path.read_text(encoding="utf-8"), re.M)
        yield Rule(
            rule_id=raw_id.group(1) if raw_id else str(doc["id"]),
            title=str(doc["title"]),
            techniques=techniques_from(as_list(doc.get("technique_id"))),
            tactics=tactics,
            severity=norm_severity(doc.get("severity")),
            platform=platform,
            created=str(doc.get("created") or doc.get("date") or ""),
            url=src.url(root, path),
        )


SOURCES = [
    Source("Sigma Rules", "SigmaHQ/sigma", "master", ["rules"], collect_sigma),
    Source("Splunk Security Content", "splunk/security_content", "develop", ["detections"], collect_splunk),
    Source("Elastic Detection Rules", "elastic/detection-rules", "main", ["rules"], collect_elastic),
    Source("Panther Rules", "panther-labs/panther-analysis", "develop", ["rules"], collect_panther),
    Source("Anvilogic Forge", "anvilogic-forge/armory", "main", ["detections"], collect_anvilogic),
    # Sigma rules for agentic AI offensive frameworks (ARTEX, HexStrike, ...). Young,
    # vendor-maintained and mostly indicator based, so it is kept as its own source
    # that can be filtered out (e.g. change_email.py --exclude-source).
    Source("ThreatDefence Agentic", "ThreatDefence/agentic-attack-detections", "main",
           ["frameworks", "general", "behaviors"], collect_sigma),
]


# --------------------------------------------------------------------------- #
# Fetching, filtering, merging
# --------------------------------------------------------------------------- #
def clone(src: Source, dest: Path) -> Path:
    target = dest / src.repo.split("/")[1]
    if target.exists():
        return target
    url = f"https://github.com/{src.repo}.git"
    print(f"Cloning {src.repo} ...", file=sys.stderr)
    subprocess.run(
        ["git", "clone", "--quiet", "--depth", "1", "--filter=blob:none", "--sparse",
         "--branch", src.branch, url, str(target)],
        check=True,
    )
    subprocess.run(["git", "-C", str(target), "sparse-checkout", "set", *src.paths], check=True)
    return target


def matches(rule: Rule, attack: Attack, tactic: str) -> bool:
    if rule.tactics & tactic_aliases(tactic):
        return True
    return any(attack.in_tactic(t, tactic) for t in rule.techniques)


def to_row(src: Source, rule: Rule, attack: Attack) -> dict:
    return {
        "Rule ID": rule.rule_id,
        "Title": rule.title.strip(),
        "Source": src.name,
        "Technique IDs": ", ".join(rule.techniques),
        "Technique Names": ", ".join(attack.name(t) or t for t in rule.techniques),
        "Severity": rule.severity,
        "Platform / Log Source": rule.platform,
        "Created": rule.created,
        "Source URL": rule.url,
        "Ingested At": "",
    }


def read_csv(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with path.open(newline="", encoding="utf-8-sig") as fh:
        return list(csv.DictReader(fh))


def merge(old: list[dict], new: list[dict], now: str, keep_missing: set[str]):
    old_by_key = {(r["Source"], r["Rule ID"]): r for r in old}
    new_keys = {(r["Source"], r["Rule ID"]) for r in new}
    added, changed, removed = [], [], []
    out = []
    # Fallback match on the rule's URL, so a corrected/renamed Rule ID updates
    # the existing row instead of showing up as one removal plus one addition.
    old_by_url = {
        (r["Source"], r["Source URL"]): r
        for k, r in old_by_key.items()
        if k not in new_keys
    }
    matched_old: set[tuple[str, str]] = set()
    for row in new:
        key = (row["Source"], row["Rule ID"])
        prev = old_by_key.get(key) or old_by_url.get((row["Source"], row["Source URL"]))
        if prev is not None:
            matched_old.add((prev["Source"], prev["Rule ID"]))
        if prev is None:
            row["Ingested At"] = now
            added.append(row)
        elif any((prev.get(c) or "") != row[c] for c in COMPARE_COLUMNS):
            row["Ingested At"] = now
            changed.append(row)
        else:
            row["Ingested At"] = prev.get("Ingested At") or now
        out.append(row)
    for key, prev in old_by_key.items():
        if key in new_keys or key in matched_old:
            continue
        if prev["Source"] in keep_missing:
            out.append(prev)  # source failed this run: keep what we had
        else:
            removed.append(prev)
    order = {s.name: i for i, s in enumerate(SOURCES)}
    out.sort(key=lambda r: (order.get(r["Source"], 99), r["Source URL"], r["Rule ID"]))
    return out, added, changed, removed


def write_csv(path: Path, rows: list[dict]) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=COLUMNS, extrasaction="ignore", lineterminator="\r\n")
        w.writeheader()
        w.writerows(rows)


def write_status(path: Path, tactic: str, now: str, tried: list[str], errors: dict[str, str]) -> None:
    """Record, per source and tactic, when it was last fetched successfully and when it last failed.

    The e-mail report uses this to say when the data may be incomplete, instead of letting
    "0 removed" look like a reliable number when a source could not be read.
    """
    status = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    sources = status.setdefault("sources", {})
    for name in tried:
        st = sources.setdefault(name, {}).setdefault(tactic, {})
        if name in errors:
            st["last_failed"], st["error"] = now, errors[name]
        else:
            st["last_ok"] = now
            st.pop("error", None)
    status["updated"] = now
    path.write_text(json.dumps(status, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--csv", type=Path, default=DEFAULT_CSV, help="CSV file to update")
    ap.add_argument("--tactic", default="command-and-control", choices=sorted(TACTICS),
                    help="ATT&CK tactic to select (default: command-and-control)")
    ap.add_argument("--sources-dir", type=Path, help="directory with (or for) source clones")
    ap.add_argument("--attack-json", type=Path, help="local enterprise-attack.json (else downloaded)")
    ap.add_argument("--attack-data", type=Path, default=REPO_ROOT / "data" / "attack_enterprise.json",
                    help="compact ATT&CK data with detection strategies (scripts/update_attack_data.py)")
    ap.add_argument("--only", nargs="*", help="limit to these source names")
    ap.add_argument("--dry-run", action="store_true", help="print summary without writing")
    ap.add_argument("--map-only", action="store_true",
                    help="only refresh the detection strategy/analytic columns; do not fetch sources")
    ap.add_argument("--summary", type=Path, help="write a Markdown change summary here")
    ap.add_argument("--status", type=Path, default=REPO_ROOT / "data" / "source_status.json",
                    help="per source and tactic: last successful and last failed fetch (read by change_email.py)")
    args = ap.parse_args()

    if args.map_only:
        rows = read_csv(args.csv)
        mapper = Mapper(path=args.attack_data)
        for row in rows:
            mapped = mapper.map_row(row)
            row.update({c: mapped[c] for c in MAPPING_COLUMNS})
        if not args.dry_run:
            write_csv(args.csv, rows)
        print(f"Mapped {len(rows)} rules to ATT&CK v{mapper.version} detection strategies")
        return 0

    attack = Attack(args.attack_json)
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    workdir = args.sources_dir or Path(tempfile.mkdtemp(prefix="detections-"))
    workdir.mkdir(parents=True, exist_ok=True)

    new_rows: list[dict] = []
    failed: set[str] = set()
    errors_by_source: dict[str, str] = {}
    skipped = {s.name for s in SOURCES if args.only and s.name not in args.only}
    for src in SOURCES:
        if src.name in skipped:
            failed.add(src.name)  # untouched sources keep their rows
            continue
        try:
            root = clone(src, workdir)
            rows = [to_row(src, r, attack) for r in src.collect(root, src) if matches(r, attack, args.tactic)]
        except Exception as exc:  # noqa: BLE001
            print(f"ERROR {src.name}: {exc}", file=sys.stderr)
            failed.add(src.name)
            errors_by_source[src.name] = str(exc)[:300]
            continue
        # A rule id must be unique within a source; keep the first occurrence.
        seen: set[str] = set()
        for row in rows:
            if row["Rule ID"] not in seen:
                seen.add(row["Rule ID"])
                new_rows.append(row)
        print(f"{src.name}: {len(seen)} rules", file=sys.stderr)

    old = read_csv(args.csv)
    rows, added, changed, removed = merge(old, new_rows, now, failed)

    # Detection strategy / analytic mapping for every row (also rows kept from failed sources).
    mapper = Mapper(path=args.attack_data)
    bases: dict[str, int] = {}
    for row in rows:
        mapped = mapper.map_row(row)
        row.update({c: mapped[c] for c in MAPPING_COLUMNS})
        bases[mapped["Mapping Basis"]] = bases.get(mapped["Mapping Basis"], 0) + 1

    summary = [
        f"## Detection rules refresh ({TACTICS[args.tactic][1]})",
        "",
        f"Total rules: {len(rows)} (before: {len(old)})",
        f"- Added: {len(added)}",
        f"- Changed: {len(changed)}",
        f"- Removed: {len(removed)}",
    ]
    summary.append(f"- Mapped to ATT&CK v{mapper.version} analytics: "
                   + ", ".join(f"{k}: {v}" for k, v in sorted(bases.items())))
    errors = sorted(failed - skipped)
    if errors:
        summary.append(f"- Sources that failed and were kept as-is: {', '.join(errors)}")
    for label, items in (("Added", added), ("Changed", changed), ("Removed", removed)):
        if items:
            summary += ["", f"### {label}"]
            summary += [f"- [{r['Source']}] {r['Title']} ({r['Rule ID']})" for r in items[:200]]
            if len(items) > 200:
                summary.append(f"- ... and {len(items) - 200} more")
    text = "\n".join(summary) + "\n"
    print(text)
    if args.summary:
        args.summary.write_text(text, encoding="utf-8")
    if not args.dry_run:
        write_csv(args.csv, rows)
        if args.status:
            write_status(args.status, args.tactic, now, [s.name for s in SOURCES if s.name not in skipped], errors_by_source)
    # Fail the run (so the workflow shows red) if any source could not be read.
    return 1 if failed - skipped else 0


if __name__ == "__main__":
    sys.exit(main())
