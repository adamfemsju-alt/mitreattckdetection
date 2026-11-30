# Deployed rules

List the rules that are actually running in your SIEM in `deployed_rules.csv`, one per line:

| Column | Content |
|---|---|
| Source | Optional. Same value as the `Source` column in the rule CSVs (e.g. `Sigma Rules`, `Elastic Detection Rules`). Leave empty to match any source. |
| Rule ID | The rule's ID as it appears in the rule CSVs (Sigma `id`, Elastic `rule_id`, Splunk `id`, ...). |
| Title | Used only when `Rule ID` is empty: matched case-insensitively against the `Title` column. |
| Notes | Free text, for example the name of the rule in your SIEM. Not read by the scripts. |

`scripts/deployed_coverage.py` reads the list and writes:

- `coverage/deployed/<tactic>.csv` and `.md`: the same coverage view as `coverage/`, counting only deployed rules,
- `dashboard/deployed_tactics.csv`: public vs deployed coverage per tactic,
- `deployed/match_report.csv`: each line of the list and how many rule rows it matched, so typos and
  rules that are not in the public sources show up.

## Importing from your SIEM

`scripts/import_deployed.py` fills the list from a rule export:

| SIEM | Export | Command |
|---|---|---|
| Elastic Security | Kibana > Security > Rules > Export (NDJSON) | `--format elastic export.ndjson` (matches prebuilt rules on `rule_id`) |
| Splunk Enterprise Security | `savedsearches.conf` of the apps with correlation searches | `--format splunk savedsearches.conf` |
| Microsoft Sentinel | Analytics > Export (ARM template JSON) | `--format sentinel rules.json` |
| QRadar, Google SecOps, CrowdStrike, Cortex XSIAM, Sumo Logic, Exabeam, Securonix | a CSV of the rule list | `--format csv rules.csv --title-column "<name column>"` |

Except for Elastic prebuilt rules, matching is on the rule title, so it works for rules that keep
their original Sigma or vendor name. New rows are added to the list; `--replace` starts over.

When the list is empty the script does nothing. The update workflow runs it after the coverage
views, so deployed coverage follows the public rule data on every refresh.
