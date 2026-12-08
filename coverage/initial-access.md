# Detection coverage: Initial Access (TA0001)

Built from `MITRE ATT&CK Detection Rules - Initial Access.csv` and MITRE ATT&CK Enterprise v20.1 by `scripts/coverage.py`. Refreshed together with the rules CSV.

- Detection strategies with at least one rule: **18 of 22**
- Analytics (strategy x platform) with at least one rule: **60 of 86**
- Rules that map to a Initial Access strategy: 1280 of 1294

## Per platform

| Platform | Analytics with rules | Gaps |
|---|---|---|
| Windows | 15 of 21 | 6 |
| Linux | 13 of 20 | 7 |
| macOS | 12 of 19 | 7 |
| ESXi | 1 of 3 | 2 |
| Network Devices | 1 of 3 | 2 |
| Containers | 3 of 3 | 0 |
| IaaS | 3 of 3 | 0 |
| SaaS | 3 of 3 | 0 |
| Office Suite | 3 of 3 | 0 |
| Identity Provider | 6 of 8 | 2 |

## Matrix

Number of rules per analytic. **0** is a gap; a blank cell means ATT&CK has no analytic for that platform. The Strategy column counts every rule for the technique, also rules that could not be tied to a platform. Rules from network sensors (proxy, DNS, flow, web/WAF logs) count for every platform whose analytic uses that data, so those columns can be high for network-observable techniques.

| Technique | Detection strategy | Windows | Linux | macOS | ESXi | Network Devices | Containers | IaaS | SaaS | Office Suite | Identity Provider | Strategy |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| T1078 Valid Accounts | [DET0560](https://attack.mitre.org/detectionstrategies/DET0560) Detection of Valid Account Abuse Across Platforms | 59 | 32 | 29 |  |  | 14 |  |  |  | 150 | 474 |
| T1078.001 Default Accounts | [DET0465](https://attack.mitre.org/detectionstrategies/DET0465) Detection of Default Account Abuse Across Platforms | 5 | 2 |  | **0** | **0** |  |  |  |  | **0** | 22 |
| T1078.002 Domain Accounts | [DET0210](https://attack.mitre.org/detectionstrategies/DET0210) Abuse of Domain Accounts | 24 | **0** | **0** | **0** |  |  |  |  |  |  | 28 |
| T1078.003 Local Accounts | [DET0407](https://attack.mitre.org/detectionstrategies/DET0407) Detection of Local Account Abuse for Initial Access and Persistence | 9 | 7 | 13 |  |  |  |  |  |  |  | 28 |
| T1078.004 Cloud Accounts | [DET0546](https://attack.mitre.org/detectionstrategies/DET0546) Detection of Abused or Compromised Cloud Accounts for Access and Persistence |  |  |  |  |  |  | 202 | 36 | 11 | 140 | 264 |
| T1091 Replication Through Removable Media | [DET0301](https://attack.mitre.org/detectionstrategies/DET0301) Removable Media Execution Chain Detection via File and Process Activity | 9 |  |  |  |  |  |  |  |  |  | 9 |
| T1133 External Remote Services | [DET0354](https://attack.mitre.org/detectionstrategies/DET0354) Behavior-chain detection for T1133 External Remote Services across Windows, Linux, macOS, Containers | 71 | 58 | 54 |  |  | 43 |  |  |  |  | 102 |
| T1189 Drive-by Compromise | [DET0176](https://attack.mitre.org/detectionstrategies/DET0176) Drive-by Compromise — Behavior-based, Multi-platform Detection Strategy (T1189) | 11 | 7 | 9 |  |  |  |  |  |  | 1 | 14 |
| T1190 Exploit Public-Facing Application | [DET0080](https://attack.mitre.org/detectionstrategies/DET0080) Exploit Public-Facing Application – multi-signal correlation (request → error → post-exploit process/egress) | 288 | 293 | 265 | 222 | 222 | 228 | 230 |  |  |  | 360 |
| T1195 Supply Chain Compromise | [DET0537](https://attack.mitre.org/detectionstrategies/DET0537) Behavioral detection for Supply Chain Compromise (package/update tamper → install → first-run) | 33 | 29 | 28 |  |  |  |  |  |  |  | 60 |
| T1195.001 Compromise Software Dependencies and Development Tools | [DET0009](https://attack.mitre.org/detectionstrategies/DET0009) Supply-chain tamper in dependencies/dev-tools (manager→write/install→first-run→egress) | 5 | 5 | 6 |  |  |  |  |  |  |  | 12 |
| T1195.002 Compromise Software Supply Chain | [DET0309](https://attack.mitre.org/detectionstrategies/DET0309) Compromised software/update chain (installer/write → first-run/child → egress/signature anomaly) | 18 | 13 | 11 |  |  |  |  |  |  |  | 40 |
| T1195.003 Compromise Hardware Supply Chain | [DET0368](https://attack.mitre.org/detectionstrategies/DET0368) Hardware Supply Chain Compromise Detection via Host Status & Boot Integrity Checks | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1199 Trusted Relationship | [DET0488](https://attack.mitre.org/detectionstrategies/DET0488) Detect abuse of Trusted Relationships (third-party and delegated admin access) | **0** | **0** | **0** |  |  |  | 4 | 4 | 1 | 8 | 12 |
| T1200 Hardware Additions | [DET0069](https://attack.mitre.org/detectionstrategies/DET0069) Detect unauthorized or suspicious Hardware Additions (USB/Thunderbolt/Network) | 13 | 5 | 5 |  |  |  |  |  |  |  | 13 |
| T1566 Phishing | [DET0070](https://attack.mitre.org/detectionstrategies/DET0070) Detection Strategy for Phishing across platforms. | 35 | 8 | 10 |  |  |  |  | 22 | 26 | 25 | 103 |
| T1566.001 Spearphishing Attachment | [DET0236](https://attack.mitre.org/detectionstrategies/DET0236) Detection Strategy for Spearphishing Attachment across OS Platforms | 72 | 29 | 29 |  |  |  |  |  |  |  | 89 |
| T1566.002 Spearphishing Link | [DET0107](https://attack.mitre.org/detectionstrategies/DET0107) Detection Strategy for Spearphishing Links | 19 | 7 | 8 |  |  |  |  |  |  | 19 | 53 |
| T1566.003 Spearphishing via Service | [DET0115](https://attack.mitre.org/detectionstrategies/DET0115) Detection Strategy for Spearphishing via a Service across OS Platforms | **0** | **0** | **0** |  |  |  |  |  |  |  | 2 |
| T1566.004 Spearphishing Voice | [DET0245](https://attack.mitre.org/detectionstrategies/DET0245) Detection Strategy for Spearphishing Voice across OS platforms | **0** | **0** | **0** |  |  |  |  |  |  | **0** | **0** |
| T1659 Content Injection | [DET0349](https://attack.mitre.org/detectionstrategies/DET0349) Detection Strategy for Content Injection | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1669 Wi-Fi Networks | [DET0536](https://attack.mitre.org/detectionstrategies/DET0536) Detection Strategy for Wi-Fi Networks | **0** | **0** | **0** |  | **0** |  |  |  |  |  | **0** |

## Gaps

### Strategies without any rule

- [DET0368](https://attack.mitre.org/detectionstrategies/DET0368) Hardware Supply Chain Compromise Detection via Host Status & Boot Integrity Checks (T1195.003)
- [DET0245](https://attack.mitre.org/detectionstrategies/DET0245) Detection Strategy for Spearphishing Voice across OS platforms (T1566.004)
- [DET0349](https://attack.mitre.org/detectionstrategies/DET0349) Detection Strategy for Content Injection (T1659)
- [DET0536](https://attack.mitre.org/detectionstrategies/DET0536) Detection Strategy for Wi-Fi Networks (T1669)

### Platforms without a rule, for strategies that have rules

- [DET0465](https://attack.mitre.org/detectionstrategies/DET0465) T1078.001: Identity Provider (AN1285), ESXi (AN1286), Network Devices (AN1287)
- [DET0210](https://attack.mitre.org/detectionstrategies/DET0210) T1078.002: Linux (AN0591), macOS (AN0592), ESXi (AN0593)
- [DET0488](https://attack.mitre.org/detectionstrategies/DET0488) T1199: Windows (AN1344), Linux (AN1345), macOS (AN1346)
- [DET0115](https://attack.mitre.org/detectionstrategies/DET0115) T1566.003: Windows (AN0320), Linux (AN0321), macOS (AN0322)

## How rules were mapped

See `scripts/attack_mapping.py` for the method and the log source table.

| Mapping basis | Rules |
|---|---|
| platform+data component | 715 |
| platform | 49 |
| data component | 272 |
| technique only | 249 |
| no strategy | 9 |

- *platform+data component*: the rule's OS and log source match the analytic.
- *platform*: the OS matches, but the log source is not one the analytic lists.
- *data component*: a network sensor (proxy, DNS, flow, ...) whose data the analytic uses.
- *technique only*: the platform could not be tied to an analytic (e.g. cloud/SaaS or no OS given); the rule counts for the strategy only.
- *no strategy*: the rule has no technique ID.
