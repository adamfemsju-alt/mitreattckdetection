# Detection coverage: Discovery (TA0007)

Built from `MITRE ATT&CK Detection Rules - Discovery.csv` and MITRE ATT&CK Enterprise v20.1 by `scripts/coverage.py`. Refreshed together with the rules CSV.

- Detection strategies with at least one rule: **45 of 49**
- Analytics (strategy x platform) with at least one rule: **129 of 175**
- Rules that map to a Discovery strategy: 975 of 1020

## Per platform

| Platform | Analytics with rules | Gaps |
|---|---|---|
| Windows | 37 of 42 | 5 |
| Linux | 27 of 38 | 11 |
| macOS | 27 of 38 | 11 |
| ESXi | 1 of 14 | 13 |
| Network Devices | 10 of 10 | 0 |
| Containers | 2 of 2 | 0 |
| IaaS | 14 of 14 | 0 |
| SaaS | 5 of 6 | 1 |
| Office Suite | 2 of 6 | 4 |
| Identity Provider | 4 of 5 | 1 |

## Matrix

Number of rules per analytic. **0** is a gap; a blank cell means ATT&CK has no analytic for that platform. The Strategy column counts every rule for the technique, also rules that could not be tied to a platform. Rules from network sensors (proxy, DNS, flow, web/WAF logs) count for every platform whose analytic uses that data, so those columns can be high for network-observable techniques.

| Technique | Detection strategy | Windows | Linux | macOS | ESXi | Network Devices | Containers | IaaS | SaaS | Office Suite | Identity Provider | Strategy |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| T1007 System Service Discovery | [DET0483](https://attack.mitre.org/detectionstrategies/DET0483) Detection of System Service Discovery Commands Across OS Platforms | 14 | 9 | 2 |  |  |  |  |  |  |  | 27 |
| T1010 Application Window Discovery | [DET0097](https://attack.mitre.org/detectionstrategies/DET0097) Detection of Application Window Enumeration via API or Scripting | 1 | **0** | **0** |  |  |  |  |  |  |  | 1 |
| T1012 Query Registry | [DET0209](https://attack.mitre.org/detectionstrategies/DET0209) Detection of Registry Query for Environmental Discovery | 28 |  |  |  |  |  |  |  |  |  | 32 |
| T1016 System Network Configuration Discovery | [DET0195](https://attack.mitre.org/detectionstrategies/DET0195) Behavioral Detection of System Network Configuration Discovery | 38 | 20 | 18 | **0** | 1 |  |  |  |  |  | 62 |
| T1016.001 Internet Connection Discovery | [DET0357](https://attack.mitre.org/detectionstrategies/DET0357) Behavioral Detection of Internet Connection Discovery | 4 | 1 | 3 | **0** |  |  |  |  |  |  | 6 |
| T1016.002 Wi-Fi Discovery | [DET0464](https://attack.mitre.org/detectionstrategies/DET0464) Behavioral Detection of Wi-Fi Discovery Activity | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1018 Remote System Discovery | [DET0574](https://attack.mitre.org/detectionstrategies/DET0574) Detection Strategy for Remote System Enumeration Behavior | 65 | 31 | 22 | 1 | 2 |  |  |  |  |  | 91 |
| T1033 System Owner/User Discovery | [DET0093](https://attack.mitre.org/detectionstrategies/DET0093) Behavioral Detection of User Discovery via Local and Remote Enumeration | 55 | 34 | 20 |  | 1 |  |  |  |  |  | 86 |
| T1040 Network Sniffing | [DET0314](https://attack.mitre.org/detectionstrategies/DET0314) Detection Strategy for Network Sniffing Across Platforms | 7 | 7 | 4 |  | 3 |  | 4 |  |  |  | 23 |
| T1046 Network Service Discovery | [DET0376](https://attack.mitre.org/detectionstrategies/DET0376) Behavioral Detection Strategy for Network Service Discovery Across Platforms | 55 | 42 | 26 |  |  | 30 |  |  |  |  | 101 |
| T1049 System Network Connections Discovery | [DET0320](https://attack.mitre.org/detectionstrategies/DET0320) Detection of System Network Connections Discovery Across Platforms | 23 | 14 | 9 | **0** | 1 |  | 4 |  |  |  | 41 |
| T1057 Process Discovery | [DET0034](https://attack.mitre.org/detectionstrategies/DET0034) Detection of Adversarial Process Discovery Behavior | 16 | 15 | 2 | **0** | 1 |  |  |  |  |  | 37 |
| T1069 Permission Groups Discovery | [DET0179](https://attack.mitre.org/detectionstrategies/DET0179) Behavioral Detection of Permission Groups Discovery | 22 | 9 | 6 |  |  |  |  |  |  |  | 49 |
| T1069.001 Local Groups | [DET0114](https://attack.mitre.org/detectionstrategies/DET0114) Behavioral Detection of Local Group Enumeration Across OS Platforms | 32 | 17 | 16 |  |  |  |  |  |  |  | 38 |
| T1069.002 Domain Groups | [DET0360](https://attack.mitre.org/detectionstrategies/DET0360) Behavioral Detection of Domain Group Discovery | 55 | 21 | 22 |  |  |  |  |  |  |  | 64 |
| T1069.003 Cloud Groups | [DET0251](https://attack.mitre.org/detectionstrategies/DET0251) Behavioral Detection of Cloud Group Enumeration via API and CLI Access |  |  |  |  |  |  | 16 | 2 | **0** |  | 21 |
| T1082 System Information Discovery | [DET0525](https://attack.mitre.org/detectionstrategies/DET0525) System Discovery via Native and Remote Utilities | 66 | 57 | 29 | **0** | 1 |  | 16 |  |  |  | 147 |
| T1083 File and Directory Discovery | [DET0370](https://attack.mitre.org/detectionstrategies/DET0370) Recursive Enumeration of Files and Directories Across Privilege Contexts | 18 | 37 | 9 | **0** | 1 |  |  |  |  |  | 74 |
| T1087 Account Discovery | [DET0587](https://attack.mitre.org/detectionstrategies/DET0587) Enumeration of User or Account Information Across Platforms | 41 | 8 | 5 | **0** |  |  | 23 | 7 | 3 | 13 | 91 |
| T1087.001 Local Account | [DET0303](https://attack.mitre.org/detectionstrategies/DET0303) Local Account Enumeration Across Host Platforms | 34 | 18 | 16 | **0** |  |  |  |  |  |  | 46 |
| T1087.002 Domain Account | [DET0129](https://attack.mitre.org/detectionstrategies/DET0129) Domain Account Enumeration Across Platforms | 72 | 28 | 29 |  |  |  |  |  |  |  | 80 |
| T1087.003 Email Account | [DET0229](https://attack.mitre.org/detectionstrategies/DET0229) Enumeration of Global Address Lists via Email Account Discovery | 1 |  |  |  |  |  |  |  | **0** |  | 1 |
| T1087.004 Cloud Account | [DET0386](https://attack.mitre.org/detectionstrategies/DET0386) Cloud Account Enumeration via API, CLI, and Scripting Interfaces |  |  |  |  |  |  | 24 | 2 | **0** | 17 | 31 |
| T1120 Peripheral Device Discovery | [DET0491](https://attack.mitre.org/detectionstrategies/DET0491) Peripheral Device Enumeration via System Utilities and API Calls | 5 | **0** | **0** |  |  |  |  |  |  |  | 6 |
| T1124 System Time Discovery | [DET0151](https://attack.mitre.org/detectionstrategies/DET0151) Behavior-chain, platform-aware detection strategy for T1124 System Time Discovery | 4 | 1 | 1 | **0** | 1 |  |  |  |  |  | 6 |
| T1135 Network Share Discovery | [DET0182](https://attack.mitre.org/detectionstrategies/DET0182) Behavior-chain detection for T1135 Network Share Discovery across Windows, Linux, and macOS | 20 | 9 | 8 |  |  |  |  |  |  |  | 26 |
| T1201 Password Policy Discovery | [DET0161](https://attack.mitre.org/detectionstrategies/DET0161) Password Policy Discovery – cross-platform behavior-chain analytics | 13 | 8 | 7 |  | 1 |  | 4 | 3 |  | 3 | 23 |
| T1217 Browser Information Discovery | [DET0013](https://attack.mitre.org/detectionstrategies/DET0013) Detection of Local Browser Artifact Access for Reconnaissance | 4 | **0** | **0** |  |  |  |  |  |  |  | 4 |
| T1482 Domain Trust Discovery | [DET0007](https://attack.mitre.org/detectionstrategies/DET0007) Detection of Domain Trust Discovery via API, Script, and CLI Enumeration | 50 |  |  |  |  |  |  |  |  |  | 56 |
| T1497 Virtualization/Sandbox Evasion | [DET0046](https://attack.mitre.org/detectionstrategies/DET0046) Detection Strategy for T1497 Virtualization/Sandbox Evasion | 8 | 9 | 10 |  |  |  |  |  |  |  | 12 |
| T1497.001 System Checks | [DET0168](https://attack.mitre.org/detectionstrategies/DET0168) Virtualization/Sandbox Evasion via System Checks across Windows, Linux, macOS | 3 | 2 | 4 |  |  |  |  |  |  |  | 11 |
| T1497.002 User Activity Based Checks | [DET0420](https://attack.mitre.org/detectionstrategies/DET0420) Detect User Activity Based Sandbox Evasion via Input & Artifact Probing | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1497.003 Time Based Checks | [DET0141](https://attack.mitre.org/detectionstrategies/DET0141) Detect Time-Based Evasion via Sleep, Timer Loops, and Delayed Execution | 4 | 3 | 3 |  |  |  |  |  |  |  | 4 |
| T1518 Software Discovery | [DET0392](https://attack.mitre.org/detectionstrategies/DET0392) Multi-Platform Software Discovery Behavior Chain | 10 | 11 | 3 | **0** |  |  | 2 |  |  |  | 23 |
| T1518.001 Security Software Discovery | [DET0016](https://attack.mitre.org/detectionstrategies/DET0016) Security Software Discovery Across Platforms | 11 | 2 | 4 |  |  |  |  |  |  |  | 23 |
| T1518.002 Backup Software Discovery | [DET0088](https://attack.mitre.org/detectionstrategies/DET0088) Backup Software Discovery via CLI, Registry, and Process Inspection (T1518.002) | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1526 Cloud Service Discovery | [DET0402](https://attack.mitre.org/detectionstrategies/DET0402) Detection Strategy for Cloud Service Discovery |  |  |  |  |  |  | 31 | 6 | 1 | 13 | 57 |
| T1538 Cloud Service Dashboard | [DET0291](https://attack.mitre.org/detectionstrategies/DET0291) Detection of Cloud Service Dashboard Usage via GUI-Based Cloud Access |  |  |  |  |  |  | 2 | **0** | **0** | **0** | 3 |
| T1580 Cloud Infrastructure Discovery | [DET0169](https://attack.mitre.org/detectionstrategies/DET0169) Detection Strategy for Cloud Infrastructure Discovery |  |  |  |  |  |  | 44 |  |  |  | 55 |
| T1613 Container and Resource Discovery | [DET0490](https://attack.mitre.org/detectionstrategies/DET0490) Detection Strategy for Container and Resource Discovery |  |  |  |  |  | 58 |  |  |  |  | 65 |
| T1614 System Location Discovery | [DET0043](https://attack.mitre.org/detectionstrategies/DET0043) Detection Strategy for System Location Discovery | **0** | **0** | **0** |  |  |  | 2 |  |  |  | 2 |
| T1614.001 System Language Discovery | [DET0565](https://attack.mitre.org/detectionstrategies/DET0565) Detection Strategy for System Language Discovery | 4 | **0** | **0** |  |  |  |  |  |  |  | 6 |
| T1615 Group Policy Discovery | [DET0055](https://attack.mitre.org/detectionstrategies/DET0055) Detection strategy for Group Policy Discovery on Windows | 8 |  |  |  |  |  |  |  |  |  | 8 |
| T1619 Cloud Storage Object Discovery | [DET0578](https://attack.mitre.org/detectionstrategies/DET0578) Detection Strategy for Cloud Storage Object Discovery |  |  |  |  |  |  | 12 |  |  |  | 12 |
| T1622 Debugger Evasion | [DET0371](https://attack.mitre.org/detectionstrategies/DET0371) Detection Strategy for Debugger Evasion (T1622) | 1 | **0** | **0** |  |  |  |  |  |  |  | 2 |
| T1652 Device Driver Discovery | [DET0579](https://attack.mitre.org/detectionstrategies/DET0579) Detection Strategy for Device Driver Discovery | 1 | **0** | **0** |  |  |  |  |  |  |  | 1 |
| T1654 Log Enumeration | [DET0255](https://attack.mitre.org/detectionstrategies/DET0255) Detection Strategy for Log Enumeration | 2 | 2 | 2 | **0** |  |  | 1 |  |  |  | 4 |
| T1673 Virtual Machine Discovery | [DET0199](https://attack.mitre.org/detectionstrategies/DET0199) Detection Strategy for Virtual Machine Discovery | 2 | 2 | 2 | **0** |  |  |  |  |  |  | 4 |
| T1680 Local Storage Discovery | [DET0188](https://attack.mitre.org/detectionstrategies/DET0188) Local Storage Discovery via Drive Enumeration and Filesystem Probing | **0** | **0** | **0** | **0** |  |  |  |  |  |  | **0** |

## Gaps

### Strategies without any rule

- [DET0464](https://attack.mitre.org/detectionstrategies/DET0464) Behavioral Detection of Wi-Fi Discovery Activity (T1016.002)
- [DET0420](https://attack.mitre.org/detectionstrategies/DET0420) Detect User Activity Based Sandbox Evasion via Input & Artifact Probing (T1497.002)
- [DET0088](https://attack.mitre.org/detectionstrategies/DET0088) Backup Software Discovery via CLI, Registry, and Process Inspection (T1518.002) (T1518.002)
- [DET0188](https://attack.mitre.org/detectionstrategies/DET0188) Local Storage Discovery via Drive Enumeration and Filesystem Probing (T1680)

### Platforms without a rule, for strategies that have rules

- [DET0097](https://attack.mitre.org/detectionstrategies/DET0097) T1010: Linux (AN0272), macOS (AN0273)
- [DET0195](https://attack.mitre.org/detectionstrategies/DET0195) T1016: ESXi (AN0562)
- [DET0357](https://attack.mitre.org/detectionstrategies/DET0357) T1016.001: ESXi (AN1018)
- [DET0320](https://attack.mitre.org/detectionstrategies/DET0320) T1049: ESXi (AN0906)
- [DET0034](https://attack.mitre.org/detectionstrategies/DET0034) T1057: ESXi (AN0098)
- [DET0251](https://attack.mitre.org/detectionstrategies/DET0251) T1069.003: Office Suite (AN0696)
- [DET0525](https://attack.mitre.org/detectionstrategies/DET0525) T1082: ESXi (AN1455)
- [DET0370](https://attack.mitre.org/detectionstrategies/DET0370) T1083: ESXi (AN1043)
- [DET0587](https://attack.mitre.org/detectionstrategies/DET0587) T1087: ESXi (AN1617)
- [DET0303](https://attack.mitre.org/detectionstrategies/DET0303) T1087.001: ESXi (AN0849)
- [DET0229](https://attack.mitre.org/detectionstrategies/DET0229) T1087.003: Office Suite (AN0642)
- [DET0386](https://attack.mitre.org/detectionstrategies/DET0386) T1087.004: Office Suite (AN1089)
- [DET0491](https://attack.mitre.org/detectionstrategies/DET0491) T1120: Linux (AN1354), macOS (AN1355)
- [DET0151](https://attack.mitre.org/detectionstrategies/DET0151) T1124: ESXi (AN0433)
- [DET0013](https://attack.mitre.org/detectionstrategies/DET0013) T1217: Linux (AN0038), macOS (AN0039)
- [DET0392](https://attack.mitre.org/detectionstrategies/DET0392) T1518: ESXi (AN1104)
- [DET0291](https://attack.mitre.org/detectionstrategies/DET0291) T1538: Identity Provider (AN0809), Office Suite (AN0810), SaaS (AN0811)
- [DET0043](https://attack.mitre.org/detectionstrategies/DET0043) T1614: Windows (AN0119), Linux (AN0120), macOS (AN0121)
- [DET0565](https://attack.mitre.org/detectionstrategies/DET0565) T1614.001: Linux (AN1562), macOS (AN1563)
- [DET0371](https://attack.mitre.org/detectionstrategies/DET0371) T1622: Linux (AN1046), macOS (AN1047)
- [DET0579](https://attack.mitre.org/detectionstrategies/DET0579) T1652: Linux (AN1596), macOS (AN1597)
- [DET0255](https://attack.mitre.org/detectionstrategies/DET0255) T1654: ESXi (AN0709)
- [DET0199](https://attack.mitre.org/detectionstrategies/DET0199) T1673: ESXi (AN0572)

## How rules were mapped

See `scripts/attack_mapping.py` for the method and the log source table.

| Mapping basis | Rules |
|---|---|
| platform+data component | 641 |
| platform | 158 |
| data component | 39 |
| technique only | 160 |
| no strategy | 22 |

- *platform+data component*: the rule's OS and log source match the analytic.
- *platform*: the OS matches, but the log source is not one the analytic lists.
- *data component*: a network sensor (proxy, DNS, flow, ...) whose data the analytic uses.
- *technique only*: the platform could not be tied to an analytic (e.g. cloud/SaaS or no OS given); the rule counts for the strategy only.
- *no strategy*: the rule has no technique ID.

Log source values that are not recognised (extend `LOG_SOURCE_RULES`):

- ThreatDefence Agentic: `keyvault` (1)
