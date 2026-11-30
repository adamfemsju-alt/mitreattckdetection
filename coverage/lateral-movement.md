# Detection coverage: Lateral Movement (TA0008)

Built from `MITRE ATT&CK Detection Rules - Lateral Movement.csv` and MITRE ATT&CK Enterprise v20.1 by `scripts/coverage.py`. Refreshed together with the rules CSV.

- Detection strategies with at least one rule: **23 of 23**
- Analytics (strategy x platform) with at least one rule: **52 of 67**
- Rules that map to a Lateral Movement strategy: 552 of 593

## Per platform

| Platform | Analytics with rules | Gaps |
|---|---|---|
| Windows | 16 of 17 | 1 |
| Linux | 9 of 11 | 2 |
| macOS | 7 of 10 | 3 |
| ESXi | 3 of 4 | 1 |
| Network Devices | 0 of 1 | 1 |
| Containers | 2 of 2 | 0 |
| IaaS | 6 of 6 | 0 |
| SaaS | 6 of 7 | 1 |
| Office Suite | 1 of 6 | 5 |
| Identity Provider | 2 of 3 | 1 |

## Matrix

Number of rules per analytic. **0** is a gap; a blank cell means ATT&CK has no analytic for that platform. The Strategy column counts every rule for the technique, also rules that could not be tied to a platform. Rules from network sensors (proxy, DNS, flow, web/WAF logs) count for every platform whose analytic uses that data, so those columns can be high for network-observable techniques.

| Technique | Detection strategy | Windows | Linux | macOS | ESXi | Network Devices | Containers | IaaS | SaaS | Office Suite | Identity Provider | Strategy |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| T1021 Remote Services | [DET0269](https://attack.mitre.org/detectionstrategies/DET0269) Behavioral Detection Strategy for Remote Service Logins and Post-Access Activity | 69 | 37 | 17 | 10 |  |  | 26 |  |  |  | 127 |
| T1021.001 Remote Desktop Protocol | [DET0327](https://attack.mitre.org/detectionstrategies/DET0327) Multi-event Detection Strategy for RDP-Based Remote Logins and Post-Access Activity | 56 |  |  |  |  |  |  |  |  |  | 69 |
| T1021.002 SMB/Windows Admin Shares | [DET0530](https://attack.mitre.org/detectionstrategies/DET0530) Multi-Event Detection for SMB Admin Share Lateral Movement | 86 |  |  |  |  |  |  |  |  |  | 93 |
| T1021.003 Distributed Component Object Model | [DET0285](https://attack.mitre.org/detectionstrategies/DET0285) Multi-Event Behavioral Detection for DCOM-Based Remote Code Execution | 34 |  |  |  |  |  |  |  |  |  | 36 |
| T1021.004 SSH | [DET0596](https://attack.mitre.org/detectionstrategies/DET0596) Behavioral Detection of Remote SSH Logins Followed by Post-Login Execution |  | 36 | 14 | 7 |  |  |  |  |  |  | 53 |
| T1021.005 VNC | [DET0178](https://attack.mitre.org/detectionstrategies/DET0178) Behavioral Detection of Unauthorized VNC Remote Control Sessions | 2 | 1 | 1 |  |  |  |  |  |  |  | 3 |
| T1021.006 Windows Remote Management | [DET0477](https://attack.mitre.org/detectionstrategies/DET0477) Behavioral Detection of WinRM-Based Remote Access | 26 |  |  |  |  |  |  |  |  |  | 27 |
| T1021.007 Cloud Services | [DET0008](https://attack.mitre.org/detectionstrategies/DET0008) Behavioral Detection of Remote Cloud Logins via Valid Accounts |  |  |  |  |  |  | 9 | 1 | 2 | **0** | 17 |
| T1021.008 Direct Cloud VM Connections | [DET0211](https://attack.mitre.org/detectionstrategies/DET0211) Detection of Direct VM Console Access via Cloud-Native Methods |  |  |  |  |  |  | 1 |  |  |  | 2 |
| T1072 Software Deployment Tools | [DET0223](https://attack.mitre.org/detectionstrategies/DET0223) Detection of Adversary Abuse of Software Deployment Tools | 10 | 2 | 2 |  | **0** |  |  | 7 |  |  | 25 |
| T1080 Taint Shared Content | [DET0471](https://attack.mitre.org/detectionstrategies/DET0471) Detection of Tainted Content Written to Shared Storage | 2 | **0** | **0** |  |  |  |  | 2 | **0** |  | 4 |
| T1091 Replication Through Removable Media | [DET0301](https://attack.mitre.org/detectionstrategies/DET0301) Removable Media Execution Chain Detection via File and Process Activity | 9 |  |  |  |  |  |  |  |  |  | 9 |
| T1210 Exploitation of Remote Services | [DET0118](https://attack.mitre.org/detectionstrategies/DET0118) Exploitation of Remote Services – multi-platform lateral movement detection | 28 | 16 | 11 | 6 |  |  |  |  |  |  | 50 |
| T1534 Internal Spearphishing | [DET0054](https://attack.mitre.org/detectionstrategies/DET0054) Internal Spearphishing via Trusted Accounts | **0** | **0** | **0** |  |  |  |  | **0** | **0** |  | 2 |
| T1550 Use Alternate Authentication Material | [DET0338](https://attack.mitre.org/detectionstrategies/DET0338) Behavioral Detection Strategy for Use Alternate Authentication Material (T1550) | 12 | 5 |  |  |  | 8 | 14 | 16 | **0** | 44 | 94 |
| T1550.001 Application Access Token | [DET0185](https://attack.mitre.org/detectionstrategies/DET0185) Behavioral Detection Strategy for Use Alternate Authentication Material: Application Access Token (T1550.001) |  |  |  |  |  | 7 | 53 | 9 | **0** | 31 | 60 |
| T1550.002 Pass the Hash | [DET0409](https://attack.mitre.org/detectionstrategies/DET0409) Detection Strategy for T1550.002 - Pass the Hash (Windows) | 13 |  |  |  |  |  |  |  |  |  | 15 |
| T1550.003 Pass the Ticket | [DET0352](https://attack.mitre.org/detectionstrategies/DET0352) Detection Strategy for T1550.003 - Pass the Ticket (Windows) | 11 |  |  |  |  |  |  |  |  |  | 13 |
| T1550.004 Web Session Cookie | [DET0074](https://attack.mitre.org/detectionstrategies/DET0074) Detect Use of Stolen Web Session Cookies Across Platforms |  |  |  |  |  |  | 2 | 1 | **0** |  | 8 |
| T1563 Remote Service Session Hijacking | [DET0079](https://attack.mitre.org/detectionstrategies/DET0079) Detection of Remote Service Session Hijacking | 1 | 8 | 1 |  |  |  |  |  |  |  | 9 |
| T1563.001 SSH Hijacking | [DET0256](https://attack.mitre.org/detectionstrategies/DET0256) Detection Strategy for SSH Session Hijacking |  | 8 | 1 |  |  |  |  |  |  |  | 8 |
| T1563.002 RDP Hijacking | [DET0588](https://attack.mitre.org/detectionstrategies/DET0588) Detection of Remote Service Session Hijacking for RDP. | 6 |  |  |  |  |  |  |  |  |  | 6 |
| T1570 Lateral Tool Transfer | [DET0183](https://attack.mitre.org/detectionstrategies/DET0183) Detection Strategy for Lateral Tool Transfer across OS platforms | 23 | 7 | **0** | **0** |  |  |  |  |  |  | 48 |

## Gaps

### Strategies without any rule

None.

### Platforms without a rule, for strategies that have rules

- [DET0008](https://attack.mitre.org/detectionstrategies/DET0008) T1021.007: Identity Provider (AN0018)
- [DET0223](https://attack.mitre.org/detectionstrategies/DET0223) T1072: Network Devices (AN0627)
- [DET0471](https://attack.mitre.org/detectionstrategies/DET0471) T1080: Linux (AN1299), macOS (AN1300), Office Suite (AN1302)
- [DET0054](https://attack.mitre.org/detectionstrategies/DET0054) T1534: Windows (AN0147), Linux (AN0148), macOS (AN0149), SaaS (AN0150), Office Suite (AN0151)
- [DET0338](https://attack.mitre.org/detectionstrategies/DET0338) T1550: Office Suite (AN0959)
- [DET0185](https://attack.mitre.org/detectionstrategies/DET0185) T1550.001: Office Suite (AN0529)
- [DET0074](https://attack.mitre.org/detectionstrategies/DET0074) T1550.004: Office Suite (AN0203)
- [DET0183](https://attack.mitre.org/detectionstrategies/DET0183) T1570: macOS (AN0518), ESXi (AN0519)

## How rules were mapped

See `scripts/attack_mapping.py` for the method and the log source table.

| Mapping basis | Rules |
|---|---|
| platform+data component | 411 |
| platform | 54 |
| data component | 38 |
| technique only | 82 |
| no strategy | 8 |

- *platform+data component*: the rule's OS and log source match the analytic.
- *platform*: the OS matches, but the log source is not one the analytic lists.
- *data component*: a network sensor (proxy, DNS, flow, ...) whose data the analytic uses.
- *technique only*: the platform could not be tied to an analytic (e.g. cloud/SaaS or no OS given); the rule counts for the strategy only.
- *no strategy*: the rule has no technique ID.
