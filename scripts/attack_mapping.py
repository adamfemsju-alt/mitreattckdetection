"""Map detection rules to ATT&CK detection strategies (DET####) and analytics (AN####).

Used by update_detections.py (fills the mapping columns in the CSV), coverage.py
(coverage view) and change_email.py (strategy coverage change in the report).

How a rule is mapped
--------------------
1. Technique -> detection strategy. Every ATT&CK technique has a detection strategy
   ("detects" relationship). A sub-technique without its own strategy falls back to
   the parent's.
2. "Platform / Log Source" -> ATT&CK platforms + data components, with the keyword
   table LOG_SOURCE_RULES below. Network sensors (proxy, DNS, Zeek, flow logs, ...)
   have no OS of their own and are marked as network sources.
3. Strategy -> analytics. Each strategy has one analytic per platform. A rule maps to
   an analytic when
     - the analytic's platform is one of the rule's platforms, preferring analytics
       that also share a data component with the rule ("platform+data component",
       otherwise "platform"), or
     - the rule comes from a network sensor and the analytic uses one of the rule's
       network data components ("data component").
   When nothing matches, the rule still counts for the strategy ("technique only").

To support more tactics nothing here needs to change; extend LOG_SOURCE_RULES when a
new kind of log source shows up (rules whose log source is not recognised are listed
in the coverage view).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ATTACK_JSON = ROOT / "data" / "attack_enterprise.json"

MAPPING_COLUMNS = ["Detection Strategy IDs", "Analytic IDs", "Mapped Platforms", "Data Components", "Mapping Basis"]

# Platform names as used on ATT&CK analytics.
OS_PLATFORMS = ["Windows", "Linux", "macOS", "ESXi", "Network Devices"]
PLATFORM_ORDER = OS_PLATFORMS + ["Containers", "IaaS", "SaaS", "Office Suite", "Identity Provider", "PRE"]

# Data component groups (names as in ATT&CK).
PROC = ["Process Creation", "Command Execution"]
NETCONN = ["Network Connection Creation"]
NETCONTENT = ["Network Traffic Content"]
NETFLOW = ["Network Traffic Flow", "Network Connection Creation"]
EDR = PROC + NETCONN + ["File Creation", "Module Load"]
APPLOG = ["Application Log Content"]
AUTH = ["User Account Authentication", "Logon Session Creation"]
CLOUD = ["Cloud Service Modification", "Cloud Service Metadata", "Application Log Content"]

# (regex on one "Platform / Log Source" token, platforms, data components, network sensor)
# Tokens are the parts split on "," and "/". First match wins, so specific entries come first.
LOG_SOURCE_RULES: list[tuple[str, list[str], list[str], bool]] = [
    # Sigma logsource product / service / category
    (r"^windows$", ["Windows"], [], False),
    (r"^linux$", ["Linux"], [], False),
    (r"^macos$", ["macOS"], [], False),
    (r"^(process_creation)$", [], PROC, False),
    (r"^network_connection$", [], NETCONN, False),
    (r"^(dns_query|dns-client|dns)$", [], NETCONTENT, True),
    (r"^file_(event|creation|change)$", [], ["File Creation"], False),
    (r"^image_load$", [], ["Module Load"], False),
    (r"^registry_(set|event)$", [], ["Windows Registry Key Modification", "Windows Registry Key Creation"], False),
    (r"^(ps_script|ps_classic_start|ps_module)$", [], ["Script Execution", "Command Execution"], False),
    (r"^(security|system|application|ntlm|terminalservices-localsessionmanager)$", [], APPLOG + AUTH, False),
    (r"^auditd$", ["Linux"], PROC + NETCONN, False),
    (r"^antivirus$", [], APPLOG, False),
    (r"^proxy$", [], NETCONTENT + NETFLOW, True),
    (r"^zeek$", [], NETCONTENT + NETFLOW, True),
    (r"^(http|x509)$", [], NETCONTENT + NETFLOW, True),
    (r"^cisco$", ["Network Devices"], [], False),
    (r"^aaa$", [], AUTH + APPLOG, False),
    (r"^azure$", ["IaaS", "Identity Provider"], CLOUD, False),
    (r"^riskdetection$", [], AUTH, False),
    (r"^m365$", ["Office Suite", "SaaS"], APPLOG, False),
    (r"^(threat_detection|threat_management)$", [], APPLOG, False),
    (r"^okta$", ["Identity Provider"], AUTH, False),
    (r"^opencanary$", [], APPLOG + NETCONN, True),
    # Elastic Domain: / OS: tags
    (r"^endpoint$", [], EDR, False),
    (r"^network$", [], NETCONTENT + NETFLOW, True),
    (r"^web$", [], NETCONTENT + NETFLOW, True),
    (r"^(cloud)$", ["IaaS"], CLOUD, False),
    (r"^(containers|kubernetes)$", ["Containers"], [], False),
    (r"^identity$", ["Identity Provider"], AUTH, False),
    (r"^(genai|llm|application|ot|iot)$", [], APPLOG, False),
    # Splunk security_domain
    (r"^audit$", [], APPLOG, False),
    # Panther LogTypes
    (r"^(aws\.vpcflow|ocsf\.networkactivity)$", [], NETFLOW, True),
    (r"^aws\.wafwebacl$", [], NETCONTENT + NETFLOW, True),
    (r"^crowdstrike\.dnsrequest$", [], NETCONTENT, True),
    (r"^crowdstrike\.", ["Windows", "Linux", "macOS"], EDR, False),
    (r"^(amazon\.eks\.audit)$", ["Containers"], CLOUD, False),
    (r"^(gcp\.auditlog|azure\.monitoractivity|aws\.)", ["IaaS"], CLOUD, False),
    (r"^gsuite\.", ["Office Suite", "SaaS"], APPLOG, False),
    (r"^(slack|openai|appomni)\.", ["SaaS"], APPLOG, False),
    # Anvilogic data_category / logic_format
    (r"^(splunk|snowflake)$", [], [], False),  # query language, not a log source
    (r"^edr logs$", [], EDR, False),
    (r"^process command-line parameters$", [], PROC, False),
    (r"^process use of network$", [], NETCONN, False),
    (r"^windows sysmon$", ["Windows"], EDR + ["Windows Registry Key Modification"], False),
    (r"^windows event logs$", ["Windows"], PROC + ["Service Creation"] + APPLOG, False),
    (r"^powershell logs$", ["Windows"], ["Script Execution", "Command Execution"], False),
    (r"^linux audit logs$", ["Linux"], PROC + NETCONN, False),
    (r"^file monitoring$", [], ["File Creation", "File Modification"], False),
    (r"^anti-virus$", [], APPLOG, False),
    (r"^network device logs$", ["Network Devices"], NETFLOW, False),
    (r"^web proxy$", [], NETCONTENT + NETFLOW, True),
    (r"^web application firewall logs$", [], NETCONTENT + NETFLOW, True),
]
_COMPILED = [(re.compile(p, re.I), pl, dc, net) for p, pl, dc, net in LOG_SOURCE_RULES]

# Splunk security_domain values that are one word but mean a log category.
SPLUNK_DOMAINS = {"endpoint": (["Windows", "Linux", "macOS"], EDR, False)}

TECH_RE = re.compile(r"T\d{4}(?:\.\d{3})?")


def _uniq(items):
    out = []
    for i in items:
        if i and i not in out:
            out.append(i)
    return out


@dataclass
class LogSource:
    platforms: list[str]
    data_components: list[str]
    network: bool
    unknown: list[str]  # tokens that matched no rule


def normalize_log_source(text: str, source: str = "") -> LogSource:
    """Turn a "Platform / Log Source" value into ATT&CK platforms and data components."""
    platforms, dcs, unknown, network = [], [], [], False
    tokens = [t.strip() for t in re.split(r"[,/]", text or "") if t.strip()]
    for tok in tokens:
        if source.startswith("Splunk") and tok.lower() in SPLUNK_DOMAINS:
            pl, dc, net = SPLUNK_DOMAINS[tok.lower()]
            platforms += pl; dcs += dc; network |= net
            continue
        for rx, pl, dc, net in _COMPILED:
            if rx.search(tok):
                platforms += pl; dcs += dc; network |= net
                break
        else:
            unknown.append(tok)
    return LogSource(_uniq(platforms), _uniq(dcs), network, unknown)


class Mapper:
    def __init__(self, attack: dict | None = None, path: Path = ATTACK_JSON):
        if attack is None:
            attack = json.loads(Path(path).read_text(encoding="utf-8"))
        self.attack = attack
        self.version = attack.get("version", "?")
        self.techniques = attack["techniques"]
        self.strategies = attack.get("detection_strategies", {})
        self.analytics = attack.get("analytics", {})
        dc_names = attack.get("data_components", {})
        self.analytic_dcs = {a: {dc_names.get(d, d) for d in v["data_components"]} for a, v in self.analytics.items()}
        self.det_by_tech: dict[str, list[str]] = {}
        for det, s in sorted(self.strategies.items()):
            for t in s["techniques"]:
                self.det_by_tech.setdefault(t, []).append(det)

    # ------------------------------------------------------------------ #
    def strategies_for(self, tech: str) -> list[str]:
        return self.det_by_tech.get(tech) or self.det_by_tech.get(tech.split(".")[0], [])

    def tactic_strategies(self, tactic: str) -> list[str]:
        """Detection strategies for the techniques of one tactic, in technique order."""
        out = []
        for t in sorted(self.techniques):
            if tactic in self.techniques[t]["tactics"]:
                out += [d for d in self.det_by_tech.get(t, []) if d not in out]
        return out

    def map_rule(self, techniques: list[str], platform_text: str, source: str = "") -> dict:
        ls = normalize_log_source(platform_text, source)
        dets, ans, basis = [], [], set()
        for tech in techniques:
            for det in self.strategies_for(tech):
                if det not in dets:
                    dets.append(det)
                hit, b = self._match(self.strategies[det]["analytics"], ls)
                ans += [a for a in hit if a not in ans]
                basis.add(b)
        order = ["platform+data component", "data component", "platform", "technique only"]
        mapped_platforms = _uniq(p for a in ans for p in self.analytics[a]["platforms"])
        mapped_platforms.sort(key=lambda p: PLATFORM_ORDER.index(p) if p in PLATFORM_ORDER else 99)
        return {
            "Detection Strategy IDs": ", ".join(dets),
            "Analytic IDs": ", ".join(sorted(ans)),
            "Mapped Platforms": ", ".join(mapped_platforms),
            "Data Components": ", ".join(ls.data_components),
            "Mapping Basis": next((b for b in order if b in basis), "") if dets else "no strategy",
            "_unknown": ls.unknown,
        }

    def _match(self, analytics: list[str], ls: LogSource) -> tuple[list[str], str]:
        dcs = set(ls.data_components)
        by_platform = [a for a in analytics if set(self.analytics[a]["platforms"]) & set(ls.platforms)]
        with_dc = [a for a in by_platform if self.analytic_dcs[a] & dcs]
        hit, basis = [], "technique only"
        if with_dc:
            hit, basis = with_dc, "platform+data component"
        elif by_platform:
            hit, basis = by_platform, "platform"
        if ls.network and not hit:
            # Network sensors (proxy, DNS, flow) see traffic from every host type.
            net = [a for a in analytics if self.analytic_dcs[a] & dcs and a not in hit]
            if net:
                hit, basis = net, "data component"
        return sorted(hit), basis

    def map_row(self, row: dict) -> dict:
        techs = TECH_RE.findall(row.get("Technique IDs", ""))
        return self.map_rule(techs, row.get("Platform / Log Source", ""), row.get("Source", ""))


def split_ids(value: str) -> list[str]:
    return [v.strip() for v in (value or "").split(",") if v.strip()]


def rule_key(row: dict) -> tuple[str, str]:
    return (row.get("Source", "").strip(), row.get("Rule ID", "").strip())


def strategy_coverage(rows, mapper: Mapper, tactic: str) -> dict:
    """Per detection strategy of a tactic: which rules map to it and to each analytic.

    Returns {DET: {"rules": set(rule keys), "analytics": {AN: set(rule keys)}}}, with
    every strategy and analytic of the tactic present (empty sets are gaps).
    """
    cov = {det: {"rules": set(), "analytics": {a: set() for a in mapper.strategies[det]["analytics"]}}
           for det in mapper.tactic_strategies(tactic)}
    for row in rows:
        m = mapper.map_row(row)
        key = rule_key(row)
        ans = set(split_ids(m["Analytic IDs"]))
        for det in split_ids(m["Detection Strategy IDs"]):
            if det in cov:
                cov[det]["rules"].add(key)
                for a in cov[det]["analytics"]:
                    if a in ans:
                        cov[det]["analytics"][a].add(key)
    return cov
