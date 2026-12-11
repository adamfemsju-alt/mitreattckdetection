# Detection coverage: Exfiltration (TA0010)

Built from `MITRE ATT&CK Detection Rules - Exfiltration.csv` and MITRE ATT&CK Enterprise v20.1 by `scripts/coverage.py`. Refreshed together with the rules CSV.

- Detection strategies with at least one rule: **18 of 20**
- Analytics (strategy x platform) with at least one rule: **52 of 73**
- Rules that map to a Exfiltration strategy: 344 of 373

## Per platform

| Platform | Analytics with rules | Gaps |
|---|---|---|
| Windows | 14 of 18 | 4 |
| Linux | 11 of 18 | 7 |
| macOS | 13 of 17 | 4 |
| ESXi | 5 of 10 | 5 |
| Network Devices | 2 of 2 | 0 |
| IaaS | 3 of 3 | 0 |
| SaaS | 3 of 4 | 1 |
| Office Suite | 1 of 1 | 0 |

## Matrix

Number of rules per analytic. **0** is a gap; a blank cell means ATT&CK has no analytic for that platform. The Strategy column counts every rule for the technique, also rules that could not be tied to a platform. Rules from network sensors (proxy, DNS, flow, web/WAF logs) count for every platform whose analytic uses that data, so those columns can be high for network-observable techniques.

| Technique | Detection strategy | Windows | Linux | macOS | ESXi | Network Devices | IaaS | SaaS | Office Suite | Strategy |
|---|---|---|---|---|---|---|---|---|---|---|
| T1011 Exfiltration Over Other Network Medium | [DET0077](https://attack.mitre.org/detectionstrategies/DET0077) Detection of Exfiltration Over Alternate Network Interfaces | 1 | 1 | 1 |  |  |  |  |  | 2 |
| T1011.001 Exfiltration Over Bluetooth | [DET0554](https://attack.mitre.org/detectionstrategies/DET0554) Detection of Bluetooth-Based Data Exfiltration | **0** | **0** | **0** |  |  |  |  |  | 1 |
| T1020 Automated Exfiltration | [DET0397](https://attack.mitre.org/detectionstrategies/DET0397) Automated Exfiltration Detection Strategy | 8 | 3 | 3 |  |  |  |  |  | 31 |
| T1020.001 Traffic Duplication | [DET0403](https://attack.mitre.org/detectionstrategies/DET0403) Detection Strategy for Traffic Duplication via Mirroring in IaaS and Network Devices |  |  |  |  | 1 | 1 |  |  | 1 |
| T1029 Scheduled Transfer | [DET0399](https://attack.mitre.org/detectionstrategies/DET0399) Detection Strategy for Scheduled Transfer and Recurrent Exfiltration Patterns | 1 | **0** | **0** |  |  |  |  |  | 1 |
| T1030 Data Transfer Size Limits | [DET0213](https://attack.mitre.org/detectionstrategies/DET0213) Detection Strategy for Data Transfer Size Limits and Chunked Exfiltration | 8 | 9 | 6 |  |  |  |  |  | 18 |
| T1041 Exfiltration Over C2 Channel | [DET0348](https://attack.mitre.org/detectionstrategies/DET0348) Detection Strategy for Exfiltration Over C2 Channel | 30 | 27 | 23 | 20 |  |  |  |  | 42 |
| T1048 Exfiltration Over Alternative Protocol | [DET0131](https://attack.mitre.org/detectionstrategies/DET0131) Behavioral Detection Strategy for Exfiltration Over Alternative Protocol | 43 | 28 | 20 | 8 |  | 11 |  |  | 64 |
| T1048.001 Exfiltration Over Symmetric Encrypted Non-C2 Protocol | [DET0503](https://attack.mitre.org/detectionstrategies/DET0503) Behavioral Detection Strategy for Exfiltration Over Symmetric Encrypted Non-C2 Protocol | 2 | 2 | 1 | **0** |  |  |  |  | 5 |
| T1048.002 Exfiltration Over Asymmetric Encrypted Non-C2 Protocol | [DET0512](https://attack.mitre.org/detectionstrategies/DET0512) Detection of Exfiltration Over Asymmetric Encrypted Non-C2 Protocol | **0** | **0** | **0** | **0** |  |  |  |  | **0** |
| T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol | [DET0149](https://attack.mitre.org/detectionstrategies/DET0149) Detection of Exfiltration Over Unencrypted Non-C2 Protocol | 31 | 22 | 17 | 11 | 12 |  |  |  | 43 |
| T1052 Exfiltration Over Physical Medium | [DET0123](https://attack.mitre.org/detectionstrategies/DET0123) Detection of Data Exfiltration via Removable Media | 2 | **0** | 1 |  |  |  |  |  | 4 |
| T1052.001 Exfiltration over USB | [DET0220](https://attack.mitre.org/detectionstrategies/DET0220) Detection of USB-Based Data Exfiltration | 2 | **0** | 1 |  |  |  |  |  | 4 |
| T1537 Transfer Data to Cloud Account | [DET0573](https://attack.mitre.org/detectionstrategies/DET0573) Cross-Platform Detection of Data Transfer to Cloud Account |  |  |  |  |  | 32 | 8 | 3 | 47 |
| T1567 Exfiltration Over Web Service | [DET0548](https://attack.mitre.org/detectionstrategies/DET0548) Detection Strategy for Exfiltration Over Web Service | 32 | 17 | 16 | 6 |  |  | 32 |  | 101 |
| T1567.001 Exfiltration to Code Repository | [DET0318](https://attack.mitre.org/detectionstrategies/DET0318) Detection Strategy for Exfiltration to Code Repository | 3 | 1 | **0** | **0** |  |  |  |  | 12 |
| T1567.002 Exfiltration to Cloud Storage | [DET0570](https://attack.mitre.org/detectionstrategies/DET0570) Detection Strategy for Exfiltration to Cloud Storage | 28 | 11 | 11 | 4 |  |  |  |  | 46 |
| T1567.003 Exfiltration to Text Storage Sites | [DET0284](https://attack.mitre.org/detectionstrategies/DET0284) Detection Strategy for Exfiltration to Text Storage Sites | 1 | 1 | 1 | **0** |  |  |  |  | 3 |
| T1567.004 Exfiltration Over Webhook | [DET0153](https://attack.mitre.org/detectionstrategies/DET0153) Detection Strategy for Exfiltration Over Webhook | **0** | **0** | 1 | **0** |  |  | 1 |  | 2 |
| T1700 AI-Enabled Exfiltration | [DET0927](https://attack.mitre.org/detectionstrategies/DET0927) Detect AI-Enabled Exfiltration | **0** | **0** |  |  |  |  | **0** |  | **0** |

## Gaps

### Strategies without any rule

- [DET0512](https://attack.mitre.org/detectionstrategies/DET0512) Detection of Exfiltration Over Asymmetric Encrypted Non-C2 Protocol (T1048.002)
- [DET0927](https://attack.mitre.org/detectionstrategies/DET0927) Detect AI-Enabled Exfiltration (T1700)

### Platforms without a rule, for strategies that have rules

- [DET0554](https://attack.mitre.org/detectionstrategies/DET0554) T1011.001: Windows (AN1531), Linux (AN1532), macOS (AN1533)
- [DET0399](https://attack.mitre.org/detectionstrategies/DET0399) T1029: Linux (AN1119), macOS (AN1120)
- [DET0503](https://attack.mitre.org/detectionstrategies/DET0503) T1048.001: ESXi (AN1392)
- [DET0123](https://attack.mitre.org/detectionstrategies/DET0123) T1052: Linux (AN0343)
- [DET0220](https://attack.mitre.org/detectionstrategies/DET0220) T1052.001: Linux (AN0617)
- [DET0318](https://attack.mitre.org/detectionstrategies/DET0318) T1567.001: macOS (AN0897), ESXi (AN0898)
- [DET0284](https://attack.mitre.org/detectionstrategies/DET0284) T1567.003: ESXi (AN0790)
- [DET0153](https://attack.mitre.org/detectionstrategies/DET0153) T1567.004: Windows (AN0436), Linux (AN0437), ESXi (AN0439)

## How rules were mapped

See `scripts/attack_mapping.py` for the method and the log source table.

| Mapping basis | Rules |
|---|---|
| platform+data component | 174 |
| platform | 67 |
| data component | 49 |
| technique only | 73 |
| no strategy | 10 |

- *platform+data component*: the rule's OS and log source match the analytic.
- *platform*: the OS matches, but the log source is not one the analytic lists.
- *data component*: a network sensor (proxy, DNS, flow, ...) whose data the analytic uses.
- *technique only*: the platform could not be tied to an analytic (e.g. cloud/SaaS or no OS given); the rule counts for the strategy only.
- *no strategy*: the rule has no technique ID.
