# Detection coverage: Defense Impairment (TA0112)

Built from `MITRE ATT&CK Detection Rules - Defense Impairment.csv` and MITRE ATT&CK Enterprise v20.1 by `scripts/coverage.py`. Refreshed together with the rules CSV.

- Detection strategies with at least one rule: **49 of 57**
- Analytics (strategy x platform) with at least one rule: **75 of 111**
- Rules that map to a Defense Impairment strategy: 1068 of 1094

## Per platform

| Platform | Analytics with rules | Gaps |
|---|---|---|
| Windows | 24 of 30 | 6 |
| Linux | 12 of 15 | 3 |
| macOS | 12 of 18 | 6 |
| ESXi | 0 of 4 | 4 |
| Network Devices | 3 of 13 | 10 |
| Containers | 0 of 1 | 1 |
| IaaS | 14 of 15 | 1 |
| SaaS | 2 of 5 | 3 |
| Office Suite | 1 of 3 | 2 |
| Identity Provider | 7 of 7 | 0 |

## Matrix

Number of rules per analytic. **0** is a gap; a blank cell means ATT&CK has no analytic for that platform. The Strategy column counts every rule for the technique, also rules that could not be tied to a platform. Rules from network sensors (proxy, DNS, flow, web/WAF logs) count for every platform whose analytic uses that data, so those columns can be high for network-observable techniques.

| Technique | Detection strategy | Windows | Linux | macOS | ESXi | Network Devices | Containers | IaaS | SaaS | Office Suite | Identity Provider | Strategy |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| T1112 Modify Registry | [DET0280](https://attack.mitre.org/detectionstrategies/DET0280) Behavior-Based Registry Modification Detection on Windows | 231 |  |  |  |  |  |  |  |  |  | 248 |
| T1207 Rogue Domain Controller | [DET0276](https://attack.mitre.org/detectionstrategies/DET0276) Detection Strategy for Rogue Domain Controller (DCShadow) Registration and Replication Abuse | 8 |  |  |  |  |  |  |  |  |  | 8 |
| T1222 File and Directory Permissions Modification | [DET0299](https://attack.mitre.org/detectionstrategies/DET0299) Multi-Platform File and Directory Permissions Modification Detection Strategy | 14 | 17 | 7 | **0** |  |  |  |  |  |  | 34 |
| T1222.001 Windows Permissions | [DET0418](https://attack.mitre.org/detectionstrategies/DET0418) Windows DACL Manipulation Behavioral Chain Detection Strategy | 33 |  |  |  |  |  |  |  |  |  | 40 |
| T1222.002 Linux and Mac Permissions | [DET0351](https://attack.mitre.org/detectionstrategies/DET0351) Unix-like File Permission Manipulation Behavioral Chain Detection Strategy |  | 20 | 4 |  |  |  |  |  |  |  | 25 |
| T1484 Domain or Tenant Policy Modification | [DET0270](https://attack.mitre.org/detectionstrategies/DET0270) Detection of Domain or Tenant Policy Modifications via AD and Identity Provider | 16 |  |  |  |  |  |  |  |  | 9 | 52 |
| T1484.001 Group Policy Modification | [DET0305](https://attack.mitre.org/detectionstrategies/DET0305) Detection of Group Policy Modifications via AD Object Changes and File Activity | 20 |  |  |  |  |  |  |  |  |  | 21 |
| T1484.002 Trust Modification | [DET0458](https://attack.mitre.org/detectionstrategies/DET0458) Detection of Trust Relationship Modifications in Domain or Tenant Policies | **0** |  |  |  |  |  |  |  |  | 4 | 15 |
| T1553 Subvert Trust Controls | [DET0452](https://attack.mitre.org/detectionstrategies/DET0452) Detect Subversion of Trust Controls via Certificate, Registry, and Attribute Manipulation | 9 | 3 | 7 |  |  |  |  |  |  |  | 21 |
| T1553.001 Gatekeeper Bypass | [DET0288](https://attack.mitre.org/detectionstrategies/DET0288) Detect Gatekeeper Bypass via Quarantine Flag and Trust Control Manipulation |  |  | 7 |  |  |  |  |  |  |  | 7 |
| T1553.002 Code Signing | [DET0230](https://attack.mitre.org/detectionstrategies/DET0230) Detect Suspicious or Malicious Code Signing Abuse | 4 |  | **0** |  |  |  |  |  |  |  | 4 |
| T1553.003 SIP and Trust Provider Hijacking | [DET0442](https://attack.mitre.org/detectionstrategies/DET0442) Detection Strategy for Subvert Trust Controls using SIP and Trust Provider Hijacking. | 5 |  |  |  |  |  |  |  |  |  | 5 |
| T1553.004 Install Root Certificate | [DET0056](https://attack.mitre.org/detectionstrategies/DET0056) Detection Strategy for Subvert Trust Controls via Install Root Certificate. | 10 | 4 | 2 |  |  |  |  |  |  |  | 16 |
| T1553.005 Mark-of-the-Web Bypass | [DET0257](https://attack.mitre.org/detectionstrategies/DET0257) Detect Mark-of-the-Web (MOTW) Bypass via Container and Disk Image Files | 14 |  |  |  |  |  |  |  |  |  | 14 |
| T1553.006 Code Signing Policy Modification | [DET0523](https://attack.mitre.org/detectionstrategies/DET0523) Detect Code Signing Policy Modification (Windows & macOS) | 2 |  | **0** |  |  |  |  |  |  |  | 4 |
| T1556 Modify Authentication Process | [DET0104](https://attack.mitre.org/detectionstrategies/DET0104) Detect Modification of Authentication Processes Across Platforms | 10 | 14 | 1 |  |  |  | 38 |  |  | 57 | 111 |
| T1556.001 Domain Controller Authentication | [DET0271](https://attack.mitre.org/detectionstrategies/DET0271) Detect Domain Controller Authentication Process Modification (Skeleton Key) | **0** |  |  |  |  |  |  |  |  |  | **0** |
| T1556.002 Password Filter DLL | [DET0472](https://attack.mitre.org/detectionstrategies/DET0472) Detect Malicious Password Filter DLL Registration | 5 |  |  |  |  |  |  |  |  |  | 7 |
| T1556.003 Pluggable Authentication Modules | [DET0454](https://attack.mitre.org/detectionstrategies/DET0454) Detect Malicious Modification of Pluggable Authentication Modules (PAM) |  | 5 | **0** |  |  |  |  |  |  |  | 5 |
| T1556.004 Network Device Authentication | [DET0272](https://attack.mitre.org/detectionstrategies/DET0272) Detect Modification of Network Device Authentication via Patched System Images |  |  |  |  | 2 |  |  |  |  |  | 3 |
| T1556.005 Reversible Encryption | [DET0589](https://attack.mitre.org/detectionstrategies/DET0589) Detect Modification of Authentication Process via Reversible Encryption | **0** |  |  |  |  |  |  |  |  |  | **0** |
| T1556.006 Multi-Factor Authentication | [DET0190](https://attack.mitre.org/detectionstrategies/DET0190) Detect MFA Modification or Disabling Across Platforms | **0** | **0** | **0** |  |  |  | 13 | 1 | 1 | 20 | 38 |
| T1556.007 Hybrid Identity | [DET0293](https://attack.mitre.org/detectionstrategies/DET0293) Detect Hybrid Identity Authentication Process Modification | 1 |  |  |  |  |  | 2 | 1 | **0** | 2 | 4 |
| T1556.008 Network Provider DLL | [DET0580](https://attack.mitre.org/detectionstrategies/DET0580) Detect Network Provider DLL Registration and Credential Capture | 1 |  |  |  |  |  |  |  |  |  | 1 |
| T1556.009 Conditional Access Policies | [DET0030](https://attack.mitre.org/detectionstrategies/DET0030) Detect Conditional Access Policy Modification in Identity and Cloud Platforms |  |  |  |  |  |  | 6 |  |  | 5 | 13 |
| T1578 Modify Cloud Compute Infrastructure | [DET0308](https://attack.mitre.org/detectionstrategies/DET0308) Detection Strategy for Modify Cloud Compute Infrastructure |  |  |  |  |  |  | 39 |  |  |  | 39 |
| T1578.001 Create Snapshot | [DET0423](https://attack.mitre.org/detectionstrategies/DET0423) Detection Strategy for Modify Cloud Compute Infrastructure: Create Snapshot |  |  |  |  |  |  | 5 |  |  |  | 5 |
| T1578.002 Create Cloud Instance | [DET0449](https://attack.mitre.org/detectionstrategies/DET0449) Detection Strategy for Modify Cloud Compute Infrastructure: Create Cloud Instance |  |  |  |  |  |  | 6 |  |  |  | 7 |
| T1578.003 Delete Cloud Instance | [DET0084](https://attack.mitre.org/detectionstrategies/DET0084) Detection Strategy for Modify Cloud Compute Infrastructure: Delete Cloud Instance |  |  |  |  |  |  | 1 |  |  |  | 1 |
| T1578.004 Revert Cloud Instance | [DET0337](https://attack.mitre.org/detectionstrategies/DET0337) Detection Strategy for Modify Cloud Compute Infrastructure: Revert Cloud Instance |  |  |  |  |  |  | 1 |  |  |  | 1 |
| T1578.005 Modify Cloud Compute Configurations | [DET0492](https://attack.mitre.org/detectionstrategies/DET0492) Detection Strategy for Modify Cloud Compute Infrastructure: Modify Cloud Compute Configurations |  |  |  |  |  |  | 18 |  |  |  | 20 |
| T1599 Network Boundary Bridging | [DET0006](https://attack.mitre.org/detectionstrategies/DET0006) Detection Strategy for Network Boundary Bridging |  |  |  |  | **0** |  |  |  |  |  | 4 |
| T1599.001 Network Address Translation Traversal | [DET0163](https://attack.mitre.org/detectionstrategies/DET0163) Detection Strategy for Network Address Translation Traversal |  |  |  |  | **0** |  |  |  |  |  | 1 |
| T1600 Weaken Encryption | [DET0339](https://attack.mitre.org/detectionstrategies/DET0339) Detection Strategy for Weaken Encryption on Network Devices |  |  |  |  | **0** |  |  |  |  |  | 1 |
| T1600.001 Reduce Key Space | [DET0243](https://attack.mitre.org/detectionstrategies/DET0243) Detection Strategy for Weaken Encryption: Reduce Key Space on Network Devices |  |  |  |  | **0** |  |  |  |  |  | **0** |
| T1600.002 Disable Crypto Hardware | [DET0494](https://attack.mitre.org/detectionstrategies/DET0494) Detection Strategy for Weaken Encryption: Disable Crypto Hardware on Network Devices |  |  |  |  | **0** |  |  |  |  |  | **0** |
| T1601 Modify System Image | [DET0170](https://attack.mitre.org/detectionstrategies/DET0170) Detection Strategy for Modify System Image on Network Devices |  |  |  |  | **0** |  |  |  |  |  | 1 |
| T1601.001 Patch System Image | [DET0469](https://attack.mitre.org/detectionstrategies/DET0469) Detection Strategy for Patch System Image on Network Devices |  |  |  |  | **0** |  |  |  |  |  | 2 |
| T1601.002 Downgrade System Image | [DET0569](https://attack.mitre.org/detectionstrategies/DET0569) Detection Strategy for Downgrade System Image on Network Devices |  |  |  |  | **0** |  |  |  |  |  | **0** |
| T1647 Plist File Modification | [DET0109](https://attack.mitre.org/detectionstrategies/DET0109) Detection Strategy for Plist File Modification (T1647) |  |  | 9 |  |  |  |  |  |  |  | 9 |
| T1666 Modify Cloud Resource Hierarchy | [DET0155](https://attack.mitre.org/detectionstrategies/DET0155) Detection Strategy for Modify Cloud Resource Hierarchy |  |  |  |  |  |  | 1 |  |  |  | 1 |
| T1685 Disable or Modify Tools | [DET0497](https://attack.mitre.org/detectionstrategies/DET0497) Detection of Defense Impairment through Disabled or Modified Tools across OS Platforms. | 136 | 108 | 103 | **0** | 2 | **0** | 7 |  |  |  | 285 |
| T1685.001 Disable or Modify Windows Event Log | [DET0187](https://attack.mitre.org/detectionstrategies/DET0187) Detect Disabled Windows Event Log | 38 |  |  |  |  |  |  |  |  |  | 39 |
| T1685.002 Disable or Modify Cloud Log | [DET0289](https://attack.mitre.org/detectionstrategies/DET0289) Detection Strategy for Disable or Modify Cloud Log |  |  |  |  |  |  | 5 | **0** | **0** | 2 | 24 |
| T1685.003 Modify or Spoof Tool UI | [DET0311](https://attack.mitre.org/detectionstrategies/DET0311) Detection for Spoofing Tool UI across OS Platforms | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1685.004 Disable or Modify Linux Audit System Log | [DET0062](https://attack.mitre.org/detectionstrategies/DET0062) Detection Strategy for Disable or Modify Linux Audit System Log |  | 6 |  |  |  |  |  |  |  |  | 6 |
| T1685.005 Clear Windows Event Logs | [DET0532](https://attack.mitre.org/detectionstrategies/DET0532) Detection of Event Log Clearing on Windows via Behavioral Chain | 12 |  |  |  |  |  |  |  |  |  | 13 |
| T1685.006 Clear Linux or Mac System Logs | [DET0520](https://attack.mitre.org/detectionstrategies/DET0520) Behavioral Detection of Log File Clearing on Linux and macOS |  | 3 | 1 |  |  |  |  |  |  |  | 4 |
| T1685.007 Impair Autonomous Defenses | [DET0943](https://attack.mitre.org/detectionstrategies/DET0943) Adversarial Content Inducing Autonomous Defense Impairment |  |  |  |  |  |  |  | **0** |  |  | **0** |
| T1686 Disable or Modify System Firewall | [DET0145](https://attack.mitre.org/detectionstrategies/DET0145) Detection of Disabled or Modified System Firewalls across OS Platforms. | 10 | 17 | 10 | **0** | **0** |  |  |  |  |  | 18 |
| T1686.001 Cloud Firewall | [DET0424](https://attack.mitre.org/detectionstrategies/DET0424) Detection Strategy for Disable or Modify Cloud Firewall |  |  |  |  |  |  | 8 |  |  |  | 15 |
| T1686.002 Network Device Firewall | [DET0306](https://attack.mitre.org/detectionstrategies/DET0306) Detection of Unauthorized Network Firewall Rule Modification |  |  |  |  | 2 |  |  |  |  |  | 2 |
| T1686.003 Windows Host Firewall | [DET0901](https://attack.mitre.org/detectionstrategies/DET0901) Detect Windows Firewall | 19 |  |  |  |  |  |  |  |  |  | 19 |
| T1687 Exploitation for Defense Impairment | [DET0900](https://attack.mitre.org/detectionstrategies/DET0900) Detection of Defense Impairment | **0** | **0** | **0** |  |  |  | **0** | **0** |  |  | **0** |
| T1688 Safe Mode Boot | [DET0116](https://attack.mitre.org/detectionstrategies/DET0116) Detection Strategy for Safe Mode Boot Abuse | 1 |  |  |  |  |  |  |  |  |  | 1 |
| T1689 Downgrade Attack | [DET0350](https://attack.mitre.org/detectionstrategies/DET0350) Detecting Downgrade Attacks | 5 | 4 | 4 |  |  |  |  |  |  |  | 5 |
| T1690 Prevent Command History Logging | [DET0563](https://attack.mitre.org/detectionstrategies/DET0563) Detection Strategy for Defense Impairment via Prevent Command History Logging across OS platforms. | 2 | 3 | 2 | **0** | **0** |  |  |  |  |  | 3 |

## Gaps

### Strategies without any rule

- [DET0271](https://attack.mitre.org/detectionstrategies/DET0271) Detect Domain Controller Authentication Process Modification (Skeleton Key) (T1556.001)
- [DET0589](https://attack.mitre.org/detectionstrategies/DET0589) Detect Modification of Authentication Process via Reversible Encryption (T1556.005)
- [DET0243](https://attack.mitre.org/detectionstrategies/DET0243) Detection Strategy for Weaken Encryption: Reduce Key Space on Network Devices (T1600.001)
- [DET0494](https://attack.mitre.org/detectionstrategies/DET0494) Detection Strategy for Weaken Encryption: Disable Crypto Hardware on Network Devices (T1600.002)
- [DET0569](https://attack.mitre.org/detectionstrategies/DET0569) Detection Strategy for Downgrade System Image on Network Devices (T1601.002)
- [DET0311](https://attack.mitre.org/detectionstrategies/DET0311) Detection for Spoofing Tool UI across OS Platforms (T1685.003)
- [DET0943](https://attack.mitre.org/detectionstrategies/DET0943) Adversarial Content Inducing Autonomous Defense Impairment (T1685.007)
- [DET0900](https://attack.mitre.org/detectionstrategies/DET0900) Detection of Defense Impairment (T1687)

### Platforms without a rule, for strategies that have rules

- [DET0299](https://attack.mitre.org/detectionstrategies/DET0299) T1222: ESXi (AN0837)
- [DET0458](https://attack.mitre.org/detectionstrategies/DET0458) T1484.002: Windows (AN1259)
- [DET0230](https://attack.mitre.org/detectionstrategies/DET0230) T1553.002: macOS (AN0644)
- [DET0523](https://attack.mitre.org/detectionstrategies/DET0523) T1553.006: macOS (AN1447)
- [DET0454](https://attack.mitre.org/detectionstrategies/DET0454) T1556.003: macOS (AN1251)
- [DET0190](https://attack.mitre.org/detectionstrategies/DET0190) T1556.006: Windows (AN0543), Linux (AN0546), macOS (AN0547)
- [DET0293](https://attack.mitre.org/detectionstrategies/DET0293) T1556.007: Office Suite (AN0817)
- [DET0006](https://attack.mitre.org/detectionstrategies/DET0006) T1599: Network Devices (AN0015)
- [DET0163](https://attack.mitre.org/detectionstrategies/DET0163) T1599.001: Network Devices (AN0465)
- [DET0339](https://attack.mitre.org/detectionstrategies/DET0339) T1600: Network Devices (AN0961)
- [DET0170](https://attack.mitre.org/detectionstrategies/DET0170) T1601: Network Devices (AN0482)
- [DET0469](https://attack.mitre.org/detectionstrategies/DET0469) T1601.001: Network Devices (AN1293)
- [DET0497](https://attack.mitre.org/detectionstrategies/DET0497) T1685: Containers (AN1373), ESXi (AN2044)
- [DET0289](https://attack.mitre.org/detectionstrategies/DET0289) T1685.002: Office Suite (AN0803), SaaS (AN0804)
- [DET0145](https://attack.mitre.org/detectionstrategies/DET0145) T1686: ESXi (AN0409), Network Devices (AN0410)
- [DET0563](https://attack.mitre.org/detectionstrategies/DET0563) T1690: ESXi (AN1558), Network Devices (AN1559)

## How rules were mapped

See `scripts/attack_mapping.py` for the method and the log source table.

| Mapping basis | Rules |
|---|---|
| platform+data component | 716 |
| platform | 195 |
| data component | 20 |
| technique only | 138 |
| no strategy | 25 |

- *platform+data component*: the rule's OS and log source match the analytic.
- *platform*: the OS matches, but the log source is not one the analytic lists.
- *data component*: a network sensor (proxy, DNS, flow, ...) whose data the analytic uses.
- *technique only*: the platform could not be tied to an analytic (e.g. cloud/SaaS or no OS given); the rule counts for the strategy only.
- *no strategy*: the rule has no technique ID.
