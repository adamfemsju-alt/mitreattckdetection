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
AUTH = ["User Account Authentication", "Logon Session Creation", "Logon Session Metadata"]
CLOUD = ["Cloud Service Modification", "Cloud Service Metadata", "Application Log Content"] + AUTH
WEBAPP = ["Application Log Content", "Network Traffic Content"]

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
    (r"^create_remote_thread$", [], ["Process Access", "Process Modification"], False),
    (r"^(process_access|raw_access_thread)$", [], ["Process Access"], False),
    (r"^process_tampering$", [], ["Process Modification"], False),
    (r"^pipe_created$", [], ["Named Pipe Metadata"], False),
    (r"^driver_load$", [], ["Driver Load"], False),
    (r"^(file_access)$", [], ["File Access"], False),
    (r"^(file_rename|create_stream_hash|file_executable_detected)$", [], ["File Modification", "File Creation", "File Metadata"], False),
    (r"^registry_add$", [], ["Windows Registry Key Creation"], False),
    (r"^registry_delete$", [], ["Windows Registry Key Deletion"], False),
    (r"^(wmi_event|wmi)$", [], ["WMI Creation", "Command Execution"], False),
    (r"^(powershell-classic|ps_classic_provider_start|shell-core)$", [], ["Script Execution", "Command Execution"], False),
    (r"^(taskscheduler)$", ["Windows"], ["Scheduled Job Creation", "Scheduled Job Modification"], False),
    (r"^cron$", ["Linux"], ["Scheduled Job Creation", "Command Execution"], False),
    (r"^bits-client$", ["Windows"], ["Network Connection Creation", "Application Log Content"], False),
    (r"^(applocker|codeintegrity-operational|security-mitigations|windefend|appmodel-runtime|appxdeployment-server|"
     r"appxpackaging-om|diagnosis-scripted|capi2|certificateservicesclient-lifecycle-system|lsa-server|"
     r"microsoft-servicebus-client|smbclient-security|smbserver-connectivity|sysmon|sysmon_error|sysmon_status)$",
     ["Windows"], APPLOG, False),
    (r"^(firewall-as|firewall)$", [], ["Firewall Rule Modification", "Firewall Disable"] + NETFLOW, False),
    (r"^(dce_rpc|rpc_firewall|smb_files|kerberos|ldap|rdp)$", [], NETCONTENT + NETFLOW + AUTH, True),
    (r"^dns-server$", [], NETCONTENT, True),
    (r"^(iis-configuration)$", ["Windows"], APPLOG + ["File Modification"], False),
    (r"^(msexchange-management|exchange)$", ["Windows", "Office Suite"], APPLOG + ["Command Execution"], False),
    (r"^(onelogin)$", ["Identity Provider"], AUTH, False),
    (r"^(openssh|guacamole)$", [], AUTH + APPLOG, False),
    (r"^clamav$", [], APPLOG, False),
    (r"^(aws|cloudtrail|gcp|gcp\.audit|activitylogs)$", ["IaaS"], CLOUD, False),
    (r"^(signinlogs|auditlogs|pim)$", ["Identity Provider"], AUTH + APPLOG, False),
    (r"^google_workspace\.", ["Office Suite", "SaaS"], AUTH + APPLOG, False),
    (r"^(github|bitbucket|gitlab)$", ["SaaS"], APPLOG + AUTH, False),
    (r"^duo$", ["Identity Provider"], AUTH, False),
    (r"^(fortigate|juniper|huawei|bgp|ldp|paloalto|cisco_asa)$", ["Network Devices"], APPLOG + NETFLOW, False),
    (r"^(sshd|vsftpd|syslog)$", ["Linux"], AUTH + APPLOG, False),
    (r"^(webserver|apache|nginx|iis|jvm|spring|nodejs|python|ruby_on_rails|django|velocity|sql|database)$", [], WEBAPP, True),
    (r"^event$", [], APPLOG, False),
    (r"^driver-framework$", ["Windows"], ["Drive Creation"], False),
    (r"^file_delete$", [], ["File Deletion"], False),
    (r"^(audit)$", [], APPLOG, False),
    # Elastic Domain: / OS: tags
    (r"^endpoint$", [], EDR, False),
    (r"^network$", [], NETCONTENT + NETFLOW, True),
    (r"^web$", [], NETCONTENT + NETFLOW, True),
    (r"^(cloud)$", ["IaaS"], CLOUD, False),
    (r"^(containers|kubernetes)$", ["Containers"], [], False),
    (r"^identity$", ["Identity Provider"], AUTH, False),
    (r"^(genai|llm|application|ot|iot|api)$", [], APPLOG, False),
    (r"^saas$", ["SaaS"], APPLOG + AUTH, False),
    (r"^iam$", ["IaaS", "Identity Provider"], AUTH + ["User Account Modification"], False),
    (r"^email$", ["Office Suite"], APPLOG, False),
    (r"^container$", ["Containers"], [], False),
    (r"^storage$", ["IaaS"], CLOUD, False),
    # Splunk security_domain ("audit" is above)
    (r"^access$", [], AUTH, False),
    (r"^threat$", [], APPLOG, False),
    # Panther LogTypes
    (r"^(aws\.vpcflow|ocsf\.networkactivity)$", [], NETFLOW, True),
    (r"^aws\.wafwebacl$", [], NETCONTENT + NETFLOW, True),
    (r"^crowdstrike\.dnsrequest$", [], NETCONTENT, True),
    (r"^crowdstrike\.", ["Windows", "Linux", "macOS"], EDR, False),
    (r"^(amazon\.eks\.audit)$", ["Containers"], CLOUD, False),
    (r"^(gcp\.auditlog|azure\.monitoractivity|aws\.)", ["IaaS"], CLOUD, False),
    (r"^gsuite\.", ["Office Suite", "SaaS"], APPLOG, False),
    (r"^(okta|onelogin|onepassword|duo|auth0|jumpcloud)\.", ["Identity Provider"], AUTH + APPLOG, False),
    (r"^(microsoftintune|microsoftdefenderxdr|microsoftgraph)\.", ["Windows", "Office Suite"], APPLOG, False),
    (r"^(carbonblack|sentinelone)\.", ["Windows", "Linux", "macOS"], EDR, False),
    (r"^windows\.eventlogs$", ["Windows"], PROC + APPLOG + AUTH, False),
    (r"^ocsf\.dnsactivity$", [], NETCONTENT, True),
    (r"^gcp\.httploadbalancer$", ["IaaS"], NETCONTENT + NETFLOW, False),
    (r"^zscaler\.", ["SaaS"], APPLOG + AUTH, False),
    (r"^(anthropic|axonius|docusign|mongodb|orca|panther|pushsecurity|socradar|snyk|sublime|thinkstcanary|tines|tracebit)\.",
     ["SaaS"], APPLOG + AUTH, False),
    (r"^azure\.audit$", ["IaaS", "Identity Provider"], CLOUD, False),
    (r"^(zeek|suricata|ciscoumbrella)\.dns$", [], NETCONTENT, True),
    (r"^(zeek|suricata)\.", [], NETCONTENT + NETFLOW, True),
    (r"^osquery\.", ["Windows", "Linux", "macOS"], PROC + ["File Metadata"], False),
    (r"^(proofpoint|mimecast|microsoft365)\.", ["Office Suite"], APPLOG, False),
    (r"^(slack|openai|appomni|github|gitlab|atlassian|asana|box|notion|zendesk|zoom|salesforce|databricks|"
     r"snowflake|netskope|wiz|upwind|gravitational|tailscale|dropbox|1password|cloudflare)\.", ["SaaS"], APPLOG + AUTH, False),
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
    (r"^(aws cloudtrail|gcp audit|azure activity) logs$", ["IaaS"], CLOUD, False),
    (r"^office 365 audit logs$", ["Office Suite"], APPLOG + AUTH, False),
    (r"^email gateway$", ["Office Suite"], APPLOG, False),
    (r"^authentication logs$", [], AUTH, False),
    (r"^(third-party )?application logs$", [], APPLOG, False),
    (r"^(enclave )?netflow$", [], NETFLOW, True),
    (r"^web logs$", [], WEBAPP, True),
    (r"^api monitoring$", [], ["OS API Execution"], False),
    (r"^windows registry$", ["Windows"], ["Windows Registry Key Modification", "Windows Registry Key Creation"], False),
    (r"^oauth audit logs$", ["SaaS", "Identity Provider"], AUTH + APPLOG, False),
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
