# MITRE ATT&CK Detection Tracker

`MITRE ATT&CK Detection Rules - Command and Control.csv` lists public detection rules
that cover the ATT&CK tactic **Command and Control (TA0011)**. It is refreshed
automatically every Monday and Thursday at 06:00 Swedish time by a GitHub Action.

## Sources

| Source | Repository | Files read |
|---|---|---|
| Sigma Rules | [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | `rules/**/*.yml` |
| Splunk Security Content | [splunk/security_content](https://github.com/splunk/security_content) | `detections/**/*.yml` |
| Elastic Detection Rules | [elastic/detection-rules](https://github.com/elastic/detection-rules) | `rules/**/*.toml` (incl. `_deprecated`) |
| Panther Rules | [panther-labs/panther-analysis](https://github.com/panther-labs/panther-analysis) | `rules/**/*.yml` |
| Anvilogic Forge | [anvilogic-forge/armory](https://github.com/anvilogic-forge/armory) | `detections/**/*.yml` |

Technique names and the technique-to-tactic mapping come from MITRE's
[attack-stix-data](https://github.com/mitre-attack/attack-stix-data) (Enterprise ATT&CK).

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

Other tactics can be collected with `--tactic` (e.g. `--tactic exfiltration --csv exfil.csv`).
The workflow can also be started by hand under **Actions → Update detection rules CSV → Run workflow**.

## E-mail report

The change report is not sent from GitHub. A scheduled Claude task runs on Mondays and
Thursdays shortly after the 06:00 update. It compares the CSV on `main` with the CSV as
it was before the update, builds the report with `scripts/change_email.py` and sends it
through the Gmail connector.
