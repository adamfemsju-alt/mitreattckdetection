# Detection coverage: Impact (TA0040)

Built from `MITRE ATT&CK Detection Rules - Impact.csv` and MITRE ATT&CK Enterprise v20.1 by `scripts/coverage.py`. Refreshed together with the rules CSV.

- Detection strategies with at least one rule: **28 of 33**
- Analytics (strategy x platform) with at least one rule: **68 of 130**
- Rules that map to a Impact strategy: 469 of 531

## Per platform

| Platform | Analytics with rules | Gaps |
|---|---|---|
| Windows | 19 of 30 | 11 |
| Linux | 18 of 30 | 12 |
| macOS | 11 of 28 | 17 |
| ESXi | 0 of 8 | 8 |
| Network Devices | 5 of 6 | 1 |
| Containers | 1 of 5 | 4 |
| IaaS | 12 of 15 | 3 |
| SaaS | 2 of 5 | 3 |
| Office Suite | 0 of 3 | 3 |

## Matrix

Number of rules per analytic. **0** is a gap; a blank cell means ATT&CK has no analytic for that platform. The Strategy column counts every rule for the technique, also rules that could not be tied to a platform. Rules from network sensors (proxy, DNS, flow, web/WAF logs) count for every platform whose analytic uses that data, so those columns can be high for network-observable techniques.

| Technique | Detection strategy | Windows | Linux | macOS | ESXi | Network Devices | Containers | IaaS | SaaS | Office Suite | Strategy |
|---|---|---|---|---|---|---|---|---|---|---|---|
| T1485 Data Destruction | [DET0146](https://attack.mitre.org/detectionstrategies/DET0146) Detection of Data Destruction Across Platforms via Mass Overwrite and Deletion Patterns | 38 | 27 | **0** | **0** |  | **0** | 73 |  |  | 142 |
| T1485.001 Lifecycle-Triggered Deletion | [DET0041](https://attack.mitre.org/detectionstrategies/DET0041) Detection of Lifecycle Policy Modifications for Triggered Deletion in IaaS Cloud Storage |  |  |  |  |  |  | 3 |  |  | 5 |
| T1486 Data Encrypted for Impact | [DET0215](https://attack.mitre.org/detectionstrategies/DET0215) Detection of Multi-Platform File Encryption for Impact | 17 | 12 | 7 | **0** |  |  | 18 |  |  | 53 |
| T1489 Service Stop | [DET0021](https://attack.mitre.org/detectionstrategies/DET0021) Behavioral Detection for Service Stop across Platforms | 34 | 28 | 18 | **0** |  |  |  |  |  | 71 |
| T1490 Inhibit System Recovery | [DET0329](https://attack.mitre.org/detectionstrategies/DET0329) Behavioral Detection for T1490 - Inhibit System Recovery | 42 | 15 |  | **0** | 1 |  | 30 |  |  | 80 |
| T1491 Defacement | [DET0238](https://attack.mitre.org/detectionstrategies/DET0238) Defacement via File and Web Content Modification Across Platforms | 2 | 2 | 2 | **0** |  |  | 1 |  |  | 3 |
| T1491.001 Internal Defacement | [DET0082](https://attack.mitre.org/detectionstrategies/DET0082) Internal Website and System Content Defacement via UI or Messaging Modifications | 4 | **0** | **0** | **0** |  |  |  |  |  | 4 |
| T1491.002 External Defacement | [DET0590](https://attack.mitre.org/detectionstrategies/DET0590) Behavioral Detection of External Website Defacement across Platforms | **0** | **0** | **0** |  |  |  | 1 |  |  | 1 |
| T1495 Firmware Corruption | [DET0167](https://attack.mitre.org/detectionstrategies/DET0167) Firmware Modification via Flash Tool or Corrupted Firmware Upload | **0** | **0** | **0** |  | 1 |  |  |  |  | 1 |
| T1496 Resource Hijacking | [DET0267](https://attack.mitre.org/detectionstrategies/DET0267) Resource Hijacking Detection Strategy | 8 | 8 | 4 |  |  | 2 | 20 | 1 |  | 38 |
| T1496.001 Compute Hijacking | [DET0540](https://attack.mitre.org/detectionstrategies/DET0540) Multi-Platform Behavioral Detection for Compute Hijacking | **0** | 1 | **0** |  |  | **0** | **0** |  |  | 2 |
| T1496.002 Bandwidth Hijacking | [DET0028](https://attack.mitre.org/detectionstrategies/DET0028) Detect Excessive or Unauthorized Bandwidth Usage for Botnet, Proxyjacking, or Scanning Purposes | **0** | **0** | **0** |  |  | **0** | **0** |  |  | **0** |
| T1496.003 SMS Pumping | [DET0156](https://attack.mitre.org/detectionstrategies/DET0156) Detection Strategy for Resource Hijacking: SMS Pumping via SaaS Application Logs |  |  |  |  |  |  |  | **0** |  | **0** |
| T1496.004 Cloud Service Hijacking | [DET0147](https://attack.mitre.org/detectionstrategies/DET0147) Detection Strategy for Cloud Service Hijacking via SaaS Abuse |  |  |  |  |  |  |  | **0** |  | 5 |
| T1498 Network Denial of Service | [DET0518](https://attack.mitre.org/detectionstrategies/DET0518) Behavioral Detection of T1498 – Network Denial of Service Across Platforms | 11 | 10 |  |  |  |  |  |  |  | 16 |
| T1498.001 Direct Network Flood | [DET0343](https://attack.mitre.org/detectionstrategies/DET0343) Direct Network Flood Detection across IaaS, Linux, Windows, and macOS | 1 | 1 | 1 |  |  |  | 1 |  |  | 1 |
| T1498.002 Reflection Amplification | [DET0408](https://attack.mitre.org/detectionstrategies/DET0408) Detection Strategy for Reflection Amplification DoS (T1498.002) | 1 | 1 | 1 |  |  |  | 1 |  |  | 1 |
| T1499 Endpoint Denial of Service | [DET0208](https://attack.mitre.org/detectionstrategies/DET0208) Endpoint Resource Saturation and Crash Pattern Detection Across Platforms | 8 | 6 | **0** |  |  | **0** | 9 |  |  | 18 |
| T1499.001 OS Exhaustion Flood | [DET0356](https://attack.mitre.org/detectionstrategies/DET0356) Endpoint DoS via OS Exhaustion Flood Detection Strategy | 1 | **0** | **0** |  |  |  |  |  |  | 1 |
| T1499.002 Service Exhaustion Flood | [DET0173](https://attack.mitre.org/detectionstrategies/DET0173) Detection Strategy for Endpoint DoS via Service Exhaustion Flood | 1 | 1 | 1 |  |  |  | 1 |  |  | 2 |
| T1499.003 Application Exhaustion Flood | [DET0415](https://attack.mitre.org/detectionstrategies/DET0415) Application Exhaustion Flood Detection Across Platforms | **0** | **0** | **0** |  |  |  | **0** |  |  | 2 |
| T1499.004 Application or System Exploitation | [DET0304](https://attack.mitre.org/detectionstrategies/DET0304) Detection Strategy for Endpoint DoS via Application or System Exploitation | 5 | 4 | 4 |  |  |  | 4 |  |  | 7 |
| T1529 System Shutdown/Reboot | [DET0559](https://attack.mitre.org/detectionstrategies/DET0559) Multi-Platform Shutdown or Reboot Detection via Execution and Host Status Events | 11 | 11 | 8 | **0** | 1 |  |  |  |  | 23 |
| T1531 Account Access Removal | [DET0120](https://attack.mitre.org/detectionstrategies/DET0120) Account Access Removal via Multi-Platform Audit Correlation | 13 | 12 | 8 | **0** |  |  |  | 14 | **0** | 56 |
| T1561 Disk Wipe | [DET0137](https://attack.mitre.org/detectionstrategies/DET0137) Detection Strategy for Disk Wipe via Direct Disk Access and Destructive Commands | **0** | **0** | **0** |  | **0** |  |  |  |  | **0** |
| T1561.001 Disk Content Wipe | [DET0316](https://attack.mitre.org/detectionstrategies/DET0316) Detection Strategy for Disk Content Wipe via Direct Access and Overwrite | **0** | **0** | **0** |  | 1 |  |  |  |  | 2 |
| T1561.002 Disk Structure Wipe | [DET0297](https://attack.mitre.org/detectionstrategies/DET0297) Detection Strategy for Disk Structure Wipe via Boot/Partition Overwrite | **0** | 2 | 2 |  | 1 |  |  |  |  | 3 |
| T1565 Data Manipulation | [DET0059](https://attack.mitre.org/detectionstrategies/DET0059) Detection Strategy for Data Manipulation | 2 | 1 | **0** |  |  |  |  |  |  | 23 |
| T1565.001 Stored Data Manipulation | [DET0193](https://attack.mitre.org/detectionstrategies/DET0193) Detection Strategy for Stored Data Manipulation across OS Platforms. | 2 | 5 | **0** |  |  |  |  |  |  | 24 |
| T1565.002 Transmitted Data Manipulation | [DET0254](https://attack.mitre.org/detectionstrategies/DET0254) Detection Strategy of Transmitted Data Manipulation | 1 | **0** | **0** |  |  |  |  |  |  | 3 |
| T1565.003 Runtime Data Manipulation | [DET0391](https://attack.mitre.org/detectionstrategies/DET0391) Detection Strategy for Runtime Data Manipulation. | **0** | **0** | **0** |  |  |  |  |  |  | **0** |
| T1657 Financial Theft | [DET0495](https://attack.mitre.org/detectionstrategies/DET0495) Detection Strategy for Financial Theft | **0** | **0** | **0** |  |  |  |  | **0** | **0** | 1 |
| T1667 Email Bombing | [DET0355](https://attack.mitre.org/detectionstrategies/DET0355) Detection Strategy for Email Bombing | **0** | **0** | **0** |  |  |  |  |  | **0** | **0** |

## Gaps

### Strategies without any rule

- [DET0028](https://attack.mitre.org/detectionstrategies/DET0028) Detect Excessive or Unauthorized Bandwidth Usage for Botnet, Proxyjacking, or Scanning Purposes (T1496.002)
- [DET0156](https://attack.mitre.org/detectionstrategies/DET0156) Detection Strategy for Resource Hijacking: SMS Pumping via SaaS Application Logs (T1496.003)
- [DET0137](https://attack.mitre.org/detectionstrategies/DET0137) Detection Strategy for Disk Wipe via Direct Disk Access and Destructive Commands (T1561)
- [DET0391](https://attack.mitre.org/detectionstrategies/DET0391) Detection Strategy for Runtime Data Manipulation. (T1565.003)
- [DET0355](https://attack.mitre.org/detectionstrategies/DET0355) Detection Strategy for Email Bombing (T1667)

### Platforms without a rule, for strategies that have rules

- [DET0146](https://attack.mitre.org/detectionstrategies/DET0146) T1485: macOS (AN0413), ESXi (AN0415), Containers (AN0416)
- [DET0215](https://attack.mitre.org/detectionstrategies/DET0215) T1486: ESXi (AN0605)
- [DET0021](https://attack.mitre.org/detectionstrategies/DET0021) T1489: ESXi (AN0064)
- [DET0329](https://attack.mitre.org/detectionstrategies/DET0329) T1490: ESXi (AN0935)
- [DET0238](https://attack.mitre.org/detectionstrategies/DET0238) T1491: ESXi (AN0665)
- [DET0082](https://attack.mitre.org/detectionstrategies/DET0082) T1491.001: Linux (AN0230), macOS (AN0231), ESXi (AN0232)
- [DET0590](https://attack.mitre.org/detectionstrategies/DET0590) T1491.002: Windows (AN1622), Linux (AN1623), macOS (AN1624)
- [DET0167](https://attack.mitre.org/detectionstrategies/DET0167) T1495: Windows (AN0474), Linux (AN0475), macOS (AN0476)
- [DET0540](https://attack.mitre.org/detectionstrategies/DET0540) T1496.001: Windows (AN1489), macOS (AN1491), Containers (AN1492), IaaS (AN1493)
- [DET0147](https://attack.mitre.org/detectionstrategies/DET0147) T1496.004: SaaS (AN0417)
- [DET0208](https://attack.mitre.org/detectionstrategies/DET0208) T1499: macOS (AN0586), Containers (AN0588)
- [DET0356](https://attack.mitre.org/detectionstrategies/DET0356) T1499.001: Linux (AN1013), macOS (AN1014)
- [DET0415](https://attack.mitre.org/detectionstrategies/DET0415) T1499.003: Windows (AN1165), Linux (AN1166), macOS (AN1167), IaaS (AN1168)
- [DET0559](https://attack.mitre.org/detectionstrategies/DET0559) T1529: ESXi (AN1541)
- [DET0120](https://attack.mitre.org/detectionstrategies/DET0120) T1531: ESXi (AN0337), Office Suite (AN0338)
- [DET0316](https://attack.mitre.org/detectionstrategies/DET0316) T1561.001: Windows (AN0882), Linux (AN0883), macOS (AN0884)
- [DET0297](https://attack.mitre.org/detectionstrategies/DET0297) T1561.002: Windows (AN0827)
- [DET0059](https://attack.mitre.org/detectionstrategies/DET0059) T1565: macOS (AN0164)
- [DET0193](https://attack.mitre.org/detectionstrategies/DET0193) T1565.001: macOS (AN0557)
- [DET0254](https://attack.mitre.org/detectionstrategies/DET0254) T1565.002: Linux (AN0703), macOS (AN0704)
- [DET0495](https://attack.mitre.org/detectionstrategies/DET0495) T1657: Windows (AN1361), Linux (AN1362), macOS (AN1363), SaaS (AN1364), Office Suite (AN1365)

## How rules were mapped

See `scripts/attack_mapping.py` for the method and the log source table.

| Mapping basis | Rules |
|---|---|
| platform+data component | 209 |
| platform | 148 |
| data component | 26 |
| technique only | 100 |
| no strategy | 48 |

- *platform+data component*: the rule's OS and log source match the analytic.
- *platform*: the OS matches, but the log source is not one the analytic lists.
- *data component*: a network sensor (proxy, DNS, flow, ...) whose data the analytic uses.
- *technique only*: the platform could not be tied to an analytic (e.g. cloud/SaaS or no OS given); the rule counts for the strategy only.
- *no strategy*: the rule has no technique ID.
