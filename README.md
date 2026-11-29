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

After every scheduled update (Monday and Thursday 06:00) the workflow e-mails a change
report, also when nothing changed. The body is built by `scripts/change_email.py`
(HTML + text, grouped by tactic) and the full CSV is attached. If that script is not
in the repo, the plain Markdown summary is sent instead. The report files are also
kept as the run artifact `utskick`.

Sending is done by `scripts/send_report.py` over SMTP. Add these under
**Settings → Secrets and variables → Actions → New repository secret**:

| Secret | Example | Note |
|---|---|---|
| `SMTP_HOST` | `smtp.gmail.com` / `smtp.office365.com` | |
| `SMTP_PORT` | `587` | optional, 587 (STARTTLS) is default, 465 uses TLS |
| `SMTP_USERNAME` | the sending account | |
| `SMTP_PASSWORD` | app password for that account | never the normal password |
| `MAIL_TO` | recipient(s), comma separated | |
| `MAIL_FROM` | optional, defaults to `SMTP_USERNAME` | |

A manual run (**Actions → Update detection rules CSV → Run workflow**) sends the report
too, unless "Send the change report by e-mail" is unticked.
