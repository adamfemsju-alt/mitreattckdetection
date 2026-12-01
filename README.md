# MITRE ATT&CK Detection Tracker

One CSV per ATT&CK tactic lists the public detection rules that cover it:

| Tactic | CSV | Coverage view |
|---|---|---|
| Command and Control (TA0011) | `MITRE ATT&CK Detection Rules - Command and Control.csv` | [coverage/command-and-control.md](coverage/command-and-control.md) |
| Initial Access (TA0001) | `MITRE ATT&CK Detection Rules - Initial Access.csv` | [coverage/initial-access.md](coverage/initial-access.md) |
| Execution (TA0002) | `MITRE ATT&CK Detection Rules - Execution.csv` | [coverage/execution.md](coverage/execution.md) |
| Persistence (TA0003) | `MITRE ATT&CK Detection Rules - Persistence.csv` | [coverage/persistence.md](coverage/persistence.md) |
| Privilege Escalation (TA0004) | `MITRE ATT&CK Detection Rules - Privilege Escalation.csv` | [coverage/privilege-escalation.md](coverage/privilege-escalation.md) |
| Stealth (TA0005) | `MITRE ATT&CK Detection Rules - Stealth.csv` | [coverage/stealth.md](coverage/stealth.md) |
| Defense Impairment (TA0112) | `MITRE ATT&CK Detection Rules - Defense Impairment.csv` | [coverage/defense-impairment.md](coverage/defense-impairment.md) |
| Credential Access (TA0006) | `MITRE ATT&CK Detection Rules - Credential Access.csv` | [coverage/credential-access.md](coverage/credential-access.md) |
| Discovery (TA0007) | `MITRE ATT&CK Detection Rules - Discovery.csv` | [coverage/discovery.md](coverage/discovery.md) |
| Lateral Movement (TA0008) | `MITRE ATT&CK Detection Rules - Lateral Movement.csv` | [coverage/lateral-movement.md](coverage/lateral-movement.md) |
| Collection (TA0009) | `MITRE ATT&CK Detection Rules - Collection.csv` | [coverage/collection.md](coverage/collection.md) |
| Exfiltration (TA0010) | `MITRE ATT&CK Detection Rules - Exfiltration.csv` | [coverage/exfiltration.md](coverage/exfiltration.md) |
| Impact (TA0040) | `MITRE ATT&CK Detection Rules - Impact.csv` | [coverage/impact.md](coverage/impact.md) |
| Reconnaissance (TA0043) | `MITRE ATT&CK Detection Rules - Reconnaissance.csv` | [coverage/reconnaissance.md](coverage/reconnaissance.md) |
| Resource Development (TA0042) | `MITRE ATT&CK Detection Rules - Resource Development.csv` | [coverage/resource-development.md](coverage/resource-development.md) |

They are refreshed automatically once a day at 06:30 Swedish time (late GitHub starts up to three hours are still run; see `scripts/schedule_gate.py`) by a
GitHub Action. To add a tactic, add a `<tactic>|<CSV file>` line to `TACTICS` in
`.github/workflows/update-detections.yml` (and, if new log sources show up in its
coverage view, extend `LOG_SOURCE_RULES` in `scripts/attack_mapping.py`).

## Dashboard data

`scripts/dashboard_data.py` runs in the same workflow, right after the coverage views are
built, and writes summary CSVs for the coverage dashboard to `dashboard/`:

| File | One row per |
|---|---|
| `dashboard/tactics.csv` | tactic: strategies, analytics and rules, covered and total |
| `dashboard/platforms.csv` | tactic x platform: analytics with a rule, of all analytics |
| `dashboard/sources.csv` | tactic x source: number of rules |
| `dashboard/strategies.csv` | tactic x detection strategy: rules, analytics with a rule, platforms without a rule, status |
| `dashboard/unique_rules.csv` | source: unique rule ids over all tactics |
| `dashboard/priority.csv` | prioritized technique: rules (incl. sub-techniques), rules per source, rules per focus sub-technique, analytics with a rule, platforms without a rule, rules ingested in the last 7 days, deployed rules, status |

Run it locally with `python scripts/dashboard_data.py`.

`scripts/sheet_rules.py` writes `dashboard/rules/<tactic>.csv`, one file per tactic with the
rules in ATT&CK order: one row per rule and technique, sorted by technique, sub-technique,
source and title, with the detection strategies, platforms, log source and a link to the
rule. Rules without a technique of the tactic come last. Each file can be pulled into its
own spreadsheet tab with
`=IMPORTDATA("https://raw.githubusercontent.com/adamfemsju-alt/mitreattckdetection/main/dashboard/rules/<tactic>.csv")`.

`scripts/rule_changes.py` keeps `dashboard/changes.csv`, a log of rule changes over the last
30 days: one row per rule that is New, Modified or Removed, with date, tactics, techniques,
source, severity, which fields changed, whether it touches a prioritized technique, and a
link. It compares the updated rule CSVs with the last committed version, so it runs before
the commit step. Pull it into a tab with
`=IMPORTDATA("https://raw.githubusercontent.com/adamfemsju-alt/mitreattckdetection/main/dashboard/changes.csv")`.

## Prioritized techniques

`data/priority_techniques.csv` lists the 20 most used ATT&CK techniques according to the
latest public threat reports (ENISA Threat Landscape, Verizon DBIR, Red Canary Threat
Detection Report, Picus Red Report, Mandiant M-Trends, CrowdStrike Global Threat Report),
followed by techniques that agentic AI offensive frameworks rely on and that are not in the
top 20 (from MITRE campaign C0062, Elastic Security Labs, CSA, Google GTIG and Tenable). The
`group` column tells the two apart. Each row has a rank, focus sub-techniques and the
sources that support it. Edit the file to change the list. It drives:

- `dashboard/priority.csv`, rebuilt on every refresh, for the "Prioriterade" sheet tab,
- the "Prioriterade tekniker" section at the top of the daily e-mail report:
  rules before and after per technique, new/changed/removed rules, and focus sub-techniques
  without any rule.

A rule counts for a technique when it maps to the technique or one of its sub-techniques.

## Deployed rules

To see coverage for the rules you actually run, list them in `deployed/deployed_rules.csv`
(by rule ID, or by title). `scripts/deployed_coverage.py` then writes a coverage view per tactic
counting only those rules to `coverage/deployed/`, a public-vs-deployed summary to
`dashboard/deployed_tactics.csv`, and `deployed/match_report.csv` showing list entries that
matched no rule. See [deployed/README.md](deployed/README.md). The workflow runs it on every refresh.

## Sources

| Source | Repository | Files read |
|---|---|---|
| Sigma Rules | [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | `rules/**/*.yml` |
| Splunk Security Content | [splunk/security_content](https://github.com/splunk/security_content) | `detections/**/*.yml` |
| Elastic Detection Rules | [elastic/detection-rules](https://github.com/elastic/detection-rules) | `rules/**/*.toml` (incl. `_deprecated`) |
| Panther Rules | [panther-labs/panther-analysis](https://github.com/panther-labs/panther-analysis) | `rules/**/*.yml` |
| Anvilogic Forge | [anvilogic-forge/armory](https://github.com/anvilogic-forge/armory) | `detections/**/*.yml` |
| ThreatDefence Agentic | [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) | Sigma rules under `frameworks/*/sigma`, `general/sigma`, `behaviors/sigma` |

ThreatDefence Agentic covers agentic AI offensive frameworks (ARTEX, HexStrike, Decepticon and
about 80 more). The repository is new (November 2026), maintained mainly by one vendor, every
rule is `experimental` and many rules match tool names, user agents or file paths. It is
therefore kept as its own source: filter on `Source` in the sheet/dashboard, and leave it out of
the e-mail report with `scripts/change_email.py --exclude-source "ThreatDefence Agentic"`.

Technique names and the technique-to-tactic mapping come from MITRE's
[attack-stix-data](https://github.com/mitre-attack/attack-stix-data) (Enterprise ATT&CK).
The workflow refreshes `data/attack_enterprise.json` (tactics, techniques, detection
strategies, analytics, data components) from the same package on every run.

## How a rule is selected

A rule is included when **either**

- the rule itself declares the tactic (Sigma `attack.command-and-control` tag, Elastic
  `threat.tactic` / `Tactic:` tag, Panther `TA0011:` report or tag, Anvilogic
  `command-and-control:` technique), **or**
- one of its techniques belongs to Command and Control in ATT&CK (e.g. T1071, T1090,
  T1105, T1219, T1572). Splunk has no tactic field, so it relies on this rule only.

## Columns

| Column | Sigma | Splunk | Elastic | Panther | Anvilogic |
|---|---|---|---|---|---|
| Severity | `level` | – | `severity` | `Severity` | – |
| Platform / Log Source | logsource product / service / category | `security_domain` | `Domain:` and `OS:` tags | `LogTypes` | `data_category` / `logic_format` |
| Created | `date` | `creation_date` | `creation_date` | – | – |

Severity is normalized to Info / Low / Medium / High / Critical.

### Detection strategy mapping

Each rule is also mapped to ATT&CK **detection strategies** (DET####) and their
**analytics** (AN####, one per platform), using `data/attack_enterprise.json`.
The logic is in `scripts/attack_mapping.py`:

1. technique → detection strategy (sub-techniques without one fall back to the parent),
2. `Platform / Log Source` → ATT&CK platforms and data components (keyword table
   `LOG_SOURCE_RULES`; network sensors such as proxy, DNS, Zeek and flow logs are
   marked as platform-independent),
3. strategy → the analytics whose platform matches the rule (preferring those that
   share a data component), or, for network sensors, whose data components match.

| Column | Content |
|---|---|
| Detection Strategy IDs | DET ids for the rule's techniques (all tactics) |
| Analytic IDs | AN ids the rule maps to |
| Mapped Platforms | platforms of those analytics |
| Data Components | data components derived from `Platform / Log Source` |
| Mapping Basis | `platform+data component`, `platform`, `data component`, `technique only` (no analytic could be chosen, e.g. cloud/SaaS or no OS given) or `no strategy` (no technique id) |

The mapping columns are recomputed on every run and do not change **Ingested At**.
`python scripts/update_detections.py --map-only` refreshes only these columns.

## Coverage view

`scripts/coverage.py` writes `coverage/command-and-control.md` (matrix strategy × platform,
gaps, mapping statistics) and `coverage/command-and-control.csv` (one row per analytic with
rule counts). Both are rebuilt by the workflow. For another tactic:
`python scripts/coverage.py --tactic exfiltration --csv exfil.csv`.

## Change tracking

Rows are keyed on (Source, Rule ID), with the rule's URL as a fallback when an id
changes. On each run:

- new rules are added and changed rules are updated; both get a new **Ingested At**,
- unchanged rules keep their **Ingested At**,
- rules that no longer exist (or no longer map to the tactic) are removed,
- if a source cannot be fetched, its existing rows are kept and the run fails so it is visible.

## Running locally

```bash
pip install -r requirements.txt
python scripts/update_detections.py --dry-run           # show what would change
python scripts/update_detections.py                     # update the CSV
python scripts/update_detections.py --sources-dir .sources   # reuse clones between runs
```

Other tactics are collected with `--tactic` (e.g. `--tactic initial-access --csv "MITRE ATT&CK Detection Rules - Initial Access.csv"`).
The workflow can also be started by hand under **Actions → Update detection rules CSV → Run workflow**.

## E-mail report

The scheduled e-mail report is switched off (30 Nov 2026). `scripts/change_email.py` is kept:
it compares each tactic's CSV with an earlier version and builds an HTML/text report, so
sending can be switched on again. The report includes a section on changed coverage per
detection strategy (strategies or platforms that gained their first rule or lost their
last one); choose tactics with `--coverage-tactic` (default `command-and-control`).
