# Detection coverage: Collection (TA0009)

Built from `MITRE ATT&CK Detection Rules - Collection.csv` and MITRE ATT&CK Enterprise v20.1 by `scripts/coverage.py`. Refreshed together with the rules CSV.

- Detection strategies with at least one rule: **34 of 41**
- Analytics (strategy x platform) with at least one rule: **79 of 115**
- Rules that map to a Collection strategy: 500 of 509

## Per platform

| Platform | Analytics with rules | Gaps |
|---|---|---|
| Windows | 27 of 32 | 5 |
| Linux | 19 of 27 | 8 |
| macOS | 17 of 27 | 10 |
| ESXi | 0 of 4 | 4 |
| Network Devices | 5 of 8 | 3 |
| IaaS | 4 of 4 | 0 |
| SaaS | 3 of 8 | 5 |
| Office Suite | 4 of 5 | 1 |

## Matrix

Number of rules per analytic. **0** is a gap; a blank cell means ATT&CK has no analytic for that platform. The Strategy column counts every rule for the technique, also rules that could not be tied to a platform. Rules from network sensors (proxy, DNS, flow, web/WAF logs) count for every platform whose analytic uses that data, so those columns can be high for network-observable techniques.

| Technique | Detection strategy | Windows | Linux | macOS | ESXi | Network Devices | IaaS | SaaS | Office Suite | Strategy |
|---|---|---|---|---|---|---|---|---|---|---|
| T1005 Data from Local System | [DET0380](https://attack.mitre.org/detectionstrategies/DET0380) Detection of Local Data Collection Prior to Exfiltration | 25 | 27 | 15 | **0** | 1 |  |  |  | 62 |
| T1025 Data from Removable Media | [DET0511](https://attack.mitre.org/detectionstrategies/DET0511) Detection of Data Access and Collection from Removable Media | 4 | 3 | 3 |  |  |  |  |  | 4 |
| T1039 Data from Network Shared Drive | [DET0410](https://attack.mitre.org/detectionstrategies/DET0410) Detection Strategy for Data from Network Shared Drive | 8 | **0** | **0** |  |  |  |  |  | 14 |
| T1056 Input Capture | [DET0102](https://attack.mitre.org/detectionstrategies/DET0102) Behavioral Detection of Input Capture Across Platforms | 2 | 2 | 4 |  | 2 |  |  |  | 10 |
| T1056.001 Keylogging | [DET0089](https://attack.mitre.org/detectionstrategies/DET0089) Behavioral Detection of Keylogging Activity Across Platforms | 4 | 1 | **0** |  | **0** |  |  |  | 5 |
| T1056.002 GUI Input Capture | [DET0521](https://attack.mitre.org/detectionstrategies/DET0521) Behavioral Detection of Spoofed GUI Credential Prompts | 4 | 2 | 4 |  |  |  |  |  | 9 |
| T1056.003 Web Portal Capture | [DET0480](https://attack.mitre.org/detectionstrategies/DET0480) Detection of Credential Harvesting via Web Portal Modification | **0** | **0** | **0** |  |  |  |  |  | **0** |
| T1056.004 Credential API Hooking | [DET0139](https://attack.mitre.org/detectionstrategies/DET0139) Detection of Credential Harvesting via API Hooking | 2 | **0** | **0** |  |  |  |  |  | 4 |
| T1074 Data Staged | [DET0014](https://attack.mitre.org/detectionstrategies/DET0014) Detection of Data Staging Prior to Exfiltration | 5 | 3 | 4 | **0** |  | 4 |  |  | 19 |
| T1074.001 Local Data Staging | [DET0261](https://attack.mitre.org/detectionstrategies/DET0261) Detection of Local Data Staging Prior to Exfiltration | 15 | 7 | 4 | **0** |  |  |  |  | 31 |
| T1074.002 Remote Data Staging | [DET0071](https://attack.mitre.org/detectionstrategies/DET0071) Detection of Remote Data Staging Prior to Exfiltration | 1 | **0** | **0** | **0** |  | 2 |  |  | 3 |
| T1113 Screen Capture | [DET0346](https://attack.mitre.org/detectionstrategies/DET0346) Detect Screen Capture via Commands and API Calls | 16 | 8 | 6 |  |  |  |  |  | 21 |
| T1114 Email Collection | [DET0476](https://attack.mitre.org/detectionstrategies/DET0476) Email Collection via Local Email Access and Auto-Forwarding Behavior | 7 | **0** | **0** |  |  |  |  | 10 | 21 |
| T1114.001 Local Email Collection | [DET0047](https://attack.mitre.org/detectionstrategies/DET0047) Detect Local Email Collection via Outlook Data File Access and Command Line Tooling | 8 |  |  |  |  |  |  |  | 13 |
| T1114.002 Remote Email Collection | [DET0048](https://attack.mitre.org/detectionstrategies/DET0048) Detect Remote Email Collection via Abnormal Login and Programmatic Access | 7 |  |  |  |  |  |  | 4 | 20 |
| T1114.003 Email Forwarding Rule | [DET0576](https://attack.mitre.org/detectionstrategies/DET0576) Email Forwarding Rule Abuse Detection Across Platforms | **0** | **0** | **0** |  |  |  |  | 7 | 15 |
| T1115 Clipboard Data | [DET0341](https://attack.mitre.org/detectionstrategies/DET0341) Clipboard Data Access with Anomalous Context | 11 | 8 | 7 |  |  |  |  |  | 19 |
| T1119 Automated Collection | [DET0186](https://attack.mitre.org/detectionstrategies/DET0186) Automated File and API Collection Detection Across Platforms | 12 | 5 | 3 |  |  |  | **0** |  | 25 |
| T1123 Audio Capture | [DET0221](https://attack.mitre.org/detectionstrategies/DET0221) Behavioral Detection Strategy for T1123 Audio Capture Across Windows, Linux, macOS | 5 | 2 | **0** |  |  |  |  |  | 11 |
| T1125 Video Capture | [DET0197](https://attack.mitre.org/detectionstrategies/DET0197) Behavior-chain, platform-aware detection strategy for T1125 Video Capture | 4 | 4 | 2 |  |  |  |  |  | 7 |
| T1185 Browser Session Hijacking | [DET0507](https://attack.mitre.org/detectionstrategies/DET0507) Detect browser session hijacking via privilege, handle access, and remote thread into browsers | 11 |  |  |  |  |  |  |  | 19 |
| T1213 Data from Information Repositories | [DET0413](https://attack.mitre.org/detectionstrategies/DET0413) Abuse of Information Repositories for Data Collection | 3 | 8 | 1 |  |  |  | 27 |  | 50 |
| T1213.001 Confluence | [DET0358](https://attack.mitre.org/detectionstrategies/DET0358) Programmatic and Excessive Access to Confluence Documentation |  |  |  |  |  |  | **0** |  | **0** |
| T1213.002 Sharepoint | [DET0500](https://attack.mitre.org/detectionstrategies/DET0500) Detecting Abnormal SharePoint Data Mining by Privileged or Rare Users | **0** |  |  |  |  |  |  |  | 4 |
| T1213.003 Code Repositories | [DET0263](https://attack.mitre.org/detectionstrategies/DET0263) Detecting Bulk or Anomalous Access to Private Code Repositories via SaaS Platforms |  |  |  |  |  |  | 16 |  | 17 |
| T1213.004 Customer Relationship Management Software | [DET0550](https://attack.mitre.org/detectionstrategies/DET0550) Detecting Suspicious Access to CRM Data in SaaS Environments |  |  |  |  |  |  | **0** |  | **0** |
| T1213.005 Messaging Applications | [DET0567](https://attack.mitre.org/detectionstrategies/DET0567) Detecting Unauthorized Collection from Messaging Applications in SaaS and Office Environments |  |  |  |  |  |  | **0** | **0** | **0** |
| T1213.006 Databases | [DET0242](https://attack.mitre.org/detectionstrategies/DET0242) Suspicious Database Access and Dump Activity Across Environments (T1213.006) | **0** | **0** | **0** |  |  | 2 | **0** |  | 2 |
| T1530 Data from Cloud Storage | [DET0484](https://attack.mitre.org/detectionstrategies/DET0484) Multi-Platform Cloud Storage Exfiltration Behavior Chain |  |  |  |  |  | 59 | 9 | 6 | 82 |
| T1557 Adversary-in-the-Middle | [DET0296](https://attack.mitre.org/detectionstrategies/DET0296) Detect Adversary-in-the-Middle via Network and Configuration Anomalies | 25 | 6 | 7 |  | 10 |  |  |  | 38 |
| T1557.001 Name Resolution Poisoning and SMB Relay | [DET0462](https://attack.mitre.org/detectionstrategies/DET0462) Detect LLMNR/NBT-NS Poisoning and SMB Relay on Windows | 24 |  |  |  |  |  |  |  | 25 |
| T1557.002 ARP Cache Poisoning | [DET0387](https://attack.mitre.org/detectionstrategies/DET0387) Detect ARP Cache Poisoning Across Linux, Windows, and macOS | 4 | 4 | 4 |  |  |  |  |  | 4 |
| T1557.003 DHCP Spoofing | [DET0468](https://attack.mitre.org/detectionstrategies/DET0468) Detect DHCP Spoofing Across Linux, Windows, and macOS | 2 | 1 | 1 |  |  |  |  |  | 2 |
| T1557.004 Evil Twin | [DET0379](https://attack.mitre.org/detectionstrategies/DET0379) Detect Evil Twin Wi-Fi Access Points on Network Devices |  |  |  |  | **0** |  |  |  | **0** |
| T1560 Archive Collected Data | [DET0526](https://attack.mitre.org/detectionstrategies/DET0526) Detect Archiving and Encryption of Collected Data (T1560) | 10 | 8 | 5 |  |  |  |  |  | 17 |
| T1560.001 Archive via Utility | [DET0298](https://attack.mitre.org/detectionstrategies/DET0298) Detect Archiving via Utility (T1560.001) | 18 | 9 | 6 |  |  |  |  |  | 26 |
| T1560.002 Archive via Library | [DET0268](https://attack.mitre.org/detectionstrategies/DET0268) Detect Archiving via Library (T1560.002) | 1 | 1 | 1 |  |  |  |  |  | 1 |
| T1560.003 Archive via Custom Method | [DET0438](https://attack.mitre.org/detectionstrategies/DET0438) Detect Archiving via Custom Method (T1560.003) | **0** | **0** | **0** |  |  |  |  |  | **0** |
| T1602 Data from Configuration Repository | [DET0592](https://attack.mitre.org/detectionstrategies/DET0592) Detection Strategy for Data from Configuration Repository on Network Devices |  |  |  |  | 1 |  |  |  | 1 |
| T1602.001 SNMP (MIB Dump) | [DET0453](https://attack.mitre.org/detectionstrategies/DET0453) Detection Strategy for SNMP (MIB Dump) on Network Devices |  |  |  |  | **0** |  |  |  | **0** |
| T1602.002 Network Device Configuration Dump | [DET0233](https://attack.mitre.org/detectionstrategies/DET0233) Detection Strategy for Network Device Configuration Dump via Config Repositories |  |  |  |  | 1 |  |  |  | 1 |

## Gaps

### Strategies without any rule

- [DET0480](https://attack.mitre.org/detectionstrategies/DET0480) Detection of Credential Harvesting via Web Portal Modification (T1056.003)
- [DET0358](https://attack.mitre.org/detectionstrategies/DET0358) Programmatic and Excessive Access to Confluence Documentation (T1213.001)
- [DET0550](https://attack.mitre.org/detectionstrategies/DET0550) Detecting Suspicious Access to CRM Data in SaaS Environments (T1213.004)
- [DET0567](https://attack.mitre.org/detectionstrategies/DET0567) Detecting Unauthorized Collection from Messaging Applications in SaaS and Office Environments (T1213.005)
- [DET0379](https://attack.mitre.org/detectionstrategies/DET0379) Detect Evil Twin Wi-Fi Access Points on Network Devices (T1557.004)
- [DET0438](https://attack.mitre.org/detectionstrategies/DET0438) Detect Archiving via Custom Method (T1560.003) (T1560.003)
- [DET0453](https://attack.mitre.org/detectionstrategies/DET0453) Detection Strategy for SNMP (MIB Dump) on Network Devices (T1602.001)

### Platforms without a rule, for strategies that have rules

- [DET0380](https://attack.mitre.org/detectionstrategies/DET0380) T1005: ESXi (AN1074)
- [DET0410](https://attack.mitre.org/detectionstrategies/DET0410) T1039: Linux (AN1146), macOS (AN1147)
- [DET0089](https://attack.mitre.org/detectionstrategies/DET0089) T1056.001: macOS (AN0245), Network Devices (AN0246)
- [DET0139](https://attack.mitre.org/detectionstrategies/DET0139) T1056.004: Linux (AN0390), macOS (AN0391)
- [DET0014](https://attack.mitre.org/detectionstrategies/DET0014) T1074: ESXi (AN0044)
- [DET0261](https://attack.mitre.org/detectionstrategies/DET0261) T1074.001: ESXi (AN0727)
- [DET0071](https://attack.mitre.org/detectionstrategies/DET0071) T1074.002: Linux (AN0195), macOS (AN0196), ESXi (AN0197)
- [DET0476](https://attack.mitre.org/detectionstrategies/DET0476) T1114: Linux (AN1310), macOS (AN1311)
- [DET0576](https://attack.mitre.org/detectionstrategies/DET0576) T1114.003: Windows (AN1589), macOS (AN1590), Linux (AN1592)
- [DET0186](https://attack.mitre.org/detectionstrategies/DET0186) T1119: SaaS (AN0534)
- [DET0221](https://attack.mitre.org/detectionstrategies/DET0221) T1123: macOS (AN0621)
- [DET0500](https://attack.mitre.org/detectionstrategies/DET0500) T1213.002: Windows (AN1380)
- [DET0242](https://attack.mitre.org/detectionstrategies/DET0242) T1213.006: Linux (AN0676), Windows (AN0677), macOS (AN0678), SaaS (AN0680)

## How rules were mapped

See `scripts/attack_mapping.py` for the method and the log source table.

| Mapping basis | Rules |
|---|---|
| platform+data component | 278 |
| platform | 98 |
| data component | 33 |
| technique only | 98 |
| no strategy | 2 |

- *platform+data component*: the rule's OS and log source match the analytic.
- *platform*: the OS matches, but the log source is not one the analytic lists.
- *data component*: a network sensor (proxy, DNS, flow, ...) whose data the analytic uses.
- *technique only*: the platform could not be tied to an analytic (e.g. cloud/SaaS or no OS given); the rule counts for the strategy only.
- *no strategy*: the rule has no technique ID.
