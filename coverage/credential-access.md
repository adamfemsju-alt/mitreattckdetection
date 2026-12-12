# Detection coverage: Credential Access (TA0006)

Built from `MITRE ATT&CK Detection Rules - Credential Access.csv` and MITRE ATT&CK Enterprise v20.1 by `scripts/coverage.py`. Refreshed together with the rules CSV.

- Detection strategies with at least one rule: **61 of 68**
- Analytics (strategy x platform) with at least one rule: **148 of 201**
- Rules that map to a Credential Access strategy: 1339 of 1386

## Per platform

| Platform | Analytics with rules | Gaps |
|---|---|---|
| Windows | 43 of 52 | 9 |
| Linux | 27 of 38 | 11 |
| macOS | 25 of 36 | 11 |
| Network Devices | 6 of 12 | 6 |
| Containers | 4 of 6 | 2 |
| IaaS | 14 of 15 | 1 |
| SaaS | 10 of 15 | 5 |
| Office Suite | 4 of 10 | 6 |
| Identity Provider | 15 of 17 | 2 |

## Matrix

Number of rules per analytic. **0** is a gap; a blank cell means ATT&CK has no analytic for that platform. The Strategy column counts every rule for the technique, also rules that could not be tied to a platform. Rules from network sensors (proxy, DNS, flow, web/WAF logs) count for every platform whose analytic uses that data, so those columns can be high for network-observable techniques.

| Technique | Detection strategy | Windows | Linux | macOS | Network Devices | Containers | IaaS | SaaS | Office Suite | Identity Provider | Strategy |
|---|---|---|---|---|---|---|---|---|---|---|---|
| T1003 OS Credential Dumping | [DET0234](https://attack.mitre.org/detectionstrategies/DET0234) Credential Dumping via Sensitive Memory and Registry Access Correlation | 105 | 29 | 16 |  |  |  |  |  |  | 143 |
| T1003.001 LSASS Memory | [DET0363](https://attack.mitre.org/detectionstrategies/DET0363) Detection of Credential Dumping from LSASS Memory via Access and Dump Sequence | 117 |  |  |  |  |  |  |  |  | 129 |
| T1003.002 Security Account Manager | [DET0085](https://attack.mitre.org/detectionstrategies/DET0085) Credential Dumping from SAM via Registry Dump and Local File Access | 51 |  |  |  |  |  |  |  |  | 60 |
| T1003.003 NTDS | [DET0586](https://attack.mitre.org/detectionstrategies/DET0586) Detection of NTDS.dit Credential Dumping from Domain Controllers | 52 |  |  |  |  |  |  |  |  | 66 |
| T1003.004 LSA Secrets | [DET0437](https://attack.mitre.org/detectionstrategies/DET0437) Detection of LSA Secrets Dumping via Registry and Memory Extraction | 19 |  |  |  |  |  |  |  |  | 20 |
| T1003.005 Cached Domain Credentials | [DET0513](https://attack.mitre.org/detectionstrategies/DET0513) Detection of Cached Domain Credential Dumping via Local Hash Cache Access | 15 | 1 |  |  |  |  |  |  |  | 17 |
| T1003.006 DCSync | [DET0594](https://attack.mitre.org/detectionstrategies/DET0594) Detection of Unauthorized DCSync Operations via Replication API Abuse | 19 |  |  |  |  |  |  |  |  | 19 |
| T1003.007 Proc Filesystem | [DET0593](https://attack.mitre.org/detectionstrategies/DET0593) Detecting OS Credential Dumping via /proc Filesystem Access on Linux |  | 6 |  |  |  |  |  |  |  | 8 |
| T1003.008 /etc/passwd and /etc/shadow | [DET0446](https://attack.mitre.org/detectionstrategies/DET0446) Credential Access via /etc/passwd and /etc/shadow Parsing |  | 12 |  |  |  |  |  |  |  | 19 |
| T1040 Network Sniffing | [DET0314](https://attack.mitre.org/detectionstrategies/DET0314) Detection Strategy for Network Sniffing Across Platforms | 7 | 7 | 4 | 3 |  | 4 |  |  |  | 23 |
| T1056 Input Capture | [DET0102](https://attack.mitre.org/detectionstrategies/DET0102) Behavioral Detection of Input Capture Across Platforms | 2 | 2 | 4 | 2 |  |  |  |  |  | 10 |
| T1056.001 Keylogging | [DET0089](https://attack.mitre.org/detectionstrategies/DET0089) Behavioral Detection of Keylogging Activity Across Platforms | 4 | 1 | **0** | **0** |  |  |  |  |  | 5 |
| T1056.002 GUI Input Capture | [DET0521](https://attack.mitre.org/detectionstrategies/DET0521) Behavioral Detection of Spoofed GUI Credential Prompts | 4 | 2 | 4 |  |  |  |  |  |  | 9 |
| T1056.003 Web Portal Capture | [DET0480](https://attack.mitre.org/detectionstrategies/DET0480) Detection of Credential Harvesting via Web Portal Modification | **0** | **0** | **0** |  |  |  |  |  |  | **0** |
| T1056.004 Credential API Hooking | [DET0139](https://attack.mitre.org/detectionstrategies/DET0139) Detection of Credential Harvesting via API Hooking | 2 | **0** | **0** |  |  |  |  |  |  | 4 |
| T1110 Brute Force | [DET0463](https://attack.mitre.org/detectionstrategies/DET0463) Brute Force Authentication Failures with Multi-Platform Log Correlation | 23 | 23 | 17 |  |  |  | 22 |  | 37 | 140 |
| T1110.001 Password Guessing | [DET0551](https://attack.mitre.org/detectionstrategies/DET0551) Password Guessing via Multi-Source Authentication Failure Correlation | 9 | 11 | 4 | **0** |  |  | 3 |  | 14 | 57 |
| T1110.002 Password Cracking | [DET0105](https://attack.mitre.org/detectionstrategies/DET0105) Post-Credential Dump Password Cracking Detection via Suspicious File Access and Hash Analysis Tools | 1 | 2 | **0** | **0** |  |  |  |  | **0** | 4 |
| T1110.003 Password Spraying | [DET0487](https://attack.mitre.org/detectionstrategies/DET0487) Distributed Password Spraying via Authentication Failures Across Multiple Accounts | 26 | 30 | 23 | **0** | **0** |  | 5 | **0** | 26 | 90 |
| T1110.004 Credential Stuffing | [DET0460](https://attack.mitre.org/detectionstrategies/DET0460) Credential Stuffing Detection via Reused Breached Credentials Across Services | 1 | 1 | 1 | **0** | **0** | 6 | 4 | **0** | 13 | 31 |
| T1111 Multi-Factor Authentication Interception | [DET0246](https://attack.mitre.org/detectionstrategies/DET0246) Detection Strategy for MFA Interception via Input Capture and Smart Card Proxying | **0** | **0** | **0** |  |  |  |  |  |  | 2 |
| T1187 Forced Authentication | [DET0022](https://attack.mitre.org/detectionstrategies/DET0022) Detect Forced SMB/WebDAV Authentication via lure files and outbound NTLM | 23 |  |  |  |  |  |  |  |  | 25 |
| T1212 Exploitation for Credential Access | [DET0174](https://attack.mitre.org/detectionstrategies/DET0174) Detection Strategy for Exploitation for Credential Access | 5 | 5 | 1 |  |  |  |  |  | 1 | 12 |
| T1528 Steal Application Access Token | [DET0515](https://attack.mitre.org/detectionstrategies/DET0515) Detection Strategy for T1528 - Steal Application Access Token |  |  |  |  | 3 | 50 | 15 | **0** | 45 | 80 |
| T1539 Steal Web Session Cookie | [DET0509](https://attack.mitre.org/detectionstrategies/DET0509) Detection of Web Session Cookie Theft via File, Memory, and Network Artifacts | 6 | **0** | 4 |  |  |  | 3 | 1 |  | 27 |
| T1552 Unsecured Credentials | [DET0412](https://attack.mitre.org/detectionstrategies/DET0412) Detect Access or Search for Unsecured Credentials Across Platforms | 31 | 43 | 20 | 6 | 49 |  | 11 |  | 17 | 162 |
| T1552.001 Credentials In Files | [DET0307](https://attack.mitre.org/detectionstrategies/DET0307) Detect Access to Unsecured Credential Files Across Platforms | 36 | 37 | 17 |  | 15 | 18 |  |  |  | 99 |
| T1552.002 Credentials in Registry | [DET0250](https://attack.mitre.org/detectionstrategies/DET0250) Detect Credential Discovery via Windows Registry Enumeration | 11 |  |  |  |  |  |  |  |  | 13 |
| T1552.003 Shell History | [DET0385](https://attack.mitre.org/detectionstrategies/DET0385) Detect Access and Parsing of .bash_history Files for Credential Harvesting |  | 2 | 1 |  |  |  |  |  |  | 4 |
| T1552.004 Private Keys | [DET0549](https://attack.mitre.org/detectionstrategies/DET0549) Detect Suspicious Access to Private Key Files and Export Attempts Across Platforms | 16 | 12 | 7 | 1 |  |  |  |  |  | 27 |
| T1552.005 Cloud Instance Metadata API | [DET0001](https://attack.mitre.org/detectionstrategies/DET0001) Detect Access to Cloud Instance Metadata API (IaaS) |  |  |  |  |  | 29 |  |  |  | 43 |
| T1552.006 Group Policy Preferences | [DET0381](https://attack.mitre.org/detectionstrategies/DET0381) Detect Access and Decryption of Group Policy Preference (GPP) Credentials in SYSVOL | 8 |  |  |  |  |  |  |  |  | 8 |
| T1552.007 Container API | [DET0198](https://attack.mitre.org/detectionstrategies/DET0198) Detect Abuse of Container APIs for Credential Access |  |  |  |  | 30 |  |  |  |  | 39 |
| T1552.008 Chat Messages | [DET0111](https://attack.mitre.org/detectionstrategies/DET0111) Detect Unsecured Credentials Shared in Chat Messages |  |  |  |  |  |  | **0** | **0** |  | **0** |
| T1555 Credentials from Password Stores | [DET0430](https://attack.mitre.org/detectionstrategies/DET0430) Detect Credentials Access from Password Stores | 27 | 9 | 15 |  |  | 16 |  |  |  | 55 |
| T1555.001 Keychain | [DET0396](https://attack.mitre.org/detectionstrategies/DET0396) Detect Access to macOS Keychain for Credential Theft |  |  | 8 |  |  |  |  |  |  | 11 |
| T1555.002 Securityd Memory | [DET0057](https://attack.mitre.org/detectionstrategies/DET0057) Detect Suspicious Access to securityd Memory for Credential Extraction |  | **0** | **0** |  |  |  |  |  |  | **0** |
| T1555.003 Credentials from Web Browsers | [DET0037](https://attack.mitre.org/detectionstrategies/DET0037) Detect Suspicious Access to Browser Credential Stores | 15 | 2 | 7 |  |  |  |  |  |  | 21 |
| T1555.004 Windows Credential Manager | [DET0134](https://attack.mitre.org/detectionstrategies/DET0134) Detect Suspicious Access to Windows Credential Manager | 9 |  |  |  |  |  |  |  |  | 9 |
| T1555.005 Password Managers | [DET0597](https://attack.mitre.org/detectionstrategies/DET0597) Detect Unauthorized Access to Password Managers | 4 | **0** | 3 |  |  |  |  |  |  | 4 |
| T1555.006 Cloud Secrets Management Stores | [DET0130](https://attack.mitre.org/detectionstrategies/DET0130) Detect Unauthorized Access to Cloud Secrets Management Stores |  |  |  |  |  | 14 |  |  |  | 18 |
| T1556 Modify Authentication Process | [DET0104](https://attack.mitre.org/detectionstrategies/DET0104) Detect Modification of Authentication Processes Across Platforms | 10 | 14 | 1 |  |  | 38 |  |  | 57 | 111 |
| T1556.001 Domain Controller Authentication | [DET0271](https://attack.mitre.org/detectionstrategies/DET0271) Detect Domain Controller Authentication Process Modification (Skeleton Key) | **0** |  |  |  |  |  |  |  |  | **0** |
| T1556.002 Password Filter DLL | [DET0472](https://attack.mitre.org/detectionstrategies/DET0472) Detect Malicious Password Filter DLL Registration | 5 |  |  |  |  |  |  |  |  | 7 |
| T1556.003 Pluggable Authentication Modules | [DET0454](https://attack.mitre.org/detectionstrategies/DET0454) Detect Malicious Modification of Pluggable Authentication Modules (PAM) |  | 7 | **0** |  |  |  |  |  |  | 7 |
| T1556.004 Network Device Authentication | [DET0272](https://attack.mitre.org/detectionstrategies/DET0272) Detect Modification of Network Device Authentication via Patched System Images |  |  |  | 2 |  |  |  |  |  | 3 |
| T1556.005 Reversible Encryption | [DET0589](https://attack.mitre.org/detectionstrategies/DET0589) Detect Modification of Authentication Process via Reversible Encryption | **0** |  |  |  |  |  |  |  |  | **0** |
| T1556.006 Multi-Factor Authentication | [DET0190](https://attack.mitre.org/detectionstrategies/DET0190) Detect MFA Modification or Disabling Across Platforms | **0** | **0** | **0** |  |  | 13 | 1 | 1 | 20 | 38 |
| T1556.007 Hybrid Identity | [DET0293](https://attack.mitre.org/detectionstrategies/DET0293) Detect Hybrid Identity Authentication Process Modification | 1 |  |  |  |  | 2 | 1 | **0** | 2 | 4 |
| T1556.008 Network Provider DLL | [DET0580](https://attack.mitre.org/detectionstrategies/DET0580) Detect Network Provider DLL Registration and Credential Capture | 1 |  |  |  |  |  |  |  |  | 1 |
| T1556.009 Conditional Access Policies | [DET0030](https://attack.mitre.org/detectionstrategies/DET0030) Detect Conditional Access Policy Modification in Identity and Cloud Platforms |  |  |  |  |  | 6 |  |  | 5 | 13 |
| T1557 Adversary-in-the-Middle | [DET0296](https://attack.mitre.org/detectionstrategies/DET0296) Detect Adversary-in-the-Middle via Network and Configuration Anomalies | 25 | 6 | 7 | 10 |  |  |  |  |  | 38 |
| T1557.001 Name Resolution Poisoning and SMB Relay | [DET0462](https://attack.mitre.org/detectionstrategies/DET0462) Detect LLMNR/NBT-NS Poisoning and SMB Relay on Windows | 24 |  |  |  |  |  |  |  |  | 25 |
| T1557.002 ARP Cache Poisoning | [DET0387](https://attack.mitre.org/detectionstrategies/DET0387) Detect ARP Cache Poisoning Across Linux, Windows, and macOS | 4 | 4 | 4 |  |  |  |  |  |  | 4 |
| T1557.003 DHCP Spoofing | [DET0468](https://attack.mitre.org/detectionstrategies/DET0468) Detect DHCP Spoofing Across Linux, Windows, and macOS | 2 | 1 | 1 |  |  |  |  |  |  | 2 |
| T1557.004 Evil Twin | [DET0379](https://attack.mitre.org/detectionstrategies/DET0379) Detect Evil Twin Wi-Fi Access Points on Network Devices |  |  |  | **0** |  |  |  |  |  | **0** |
| T1558 Steal or Forge Kerberos Tickets | [DET0522](https://attack.mitre.org/detectionstrategies/DET0522) Detect Kerberos Ticket Theft or Forgery (T1558) | 28 | 7 | 9 |  |  |  |  |  |  | 35 |
| T1558.001 Golden Ticket | [DET0144](https://attack.mitre.org/detectionstrategies/DET0144) Detect Forged Kerberos Golden Tickets (T1558.001) | 6 |  |  |  |  |  |  |  |  | 8 |
| T1558.002 Silver Ticket | [DET0241](https://attack.mitre.org/detectionstrategies/DET0241) Detect Forged Kerberos Silver Tickets (T1558.002) | 5 |  |  |  |  |  |  |  |  | 6 |
| T1558.003 Kerberoasting | [DET0157](https://attack.mitre.org/detectionstrategies/DET0157) Detect Kerberoasting Attempts (T1558.003) | 36 |  |  |  |  |  |  |  |  | 39 |
| T1558.004 AS-REP Roasting | [DET0113](https://attack.mitre.org/detectionstrategies/DET0113) Detect AS-REP Roasting Attempts (T1558.004) | 8 |  |  |  |  |  |  |  |  | 9 |
| T1558.005 Ccache Files | [DET0024](https://attack.mitre.org/detectionstrategies/DET0024) Detect Kerberos Ccache File Theft or Abuse (T1558.005) |  | **0** | 3 |  |  |  |  |  |  | 3 |
| T1606 Forge Web Credentials | [DET0260](https://attack.mitre.org/detectionstrategies/DET0260) Detection Strategy for Forged Web Credentials | **0** | **0** | **0** |  |  | 3 | **0** | 1 | 1 | 6 |
| T1606.001 Web Cookies | [DET0171](https://attack.mitre.org/detectionstrategies/DET0171) Detection Strategy for Forged Web Cookies | **0** | **0** | **0** |  |  | **0** | **0** |  |  | 1 |
| T1606.002 SAML Tokens | [DET0148](https://attack.mitre.org/detectionstrategies/DET0148) Detection Strategy for Forged SAML Tokens | **0** |  |  |  |  | 1 | 1 | 1 | 2 | 2 |
| T1621 Multi-Factor Authentication Request Generation | [DET0160](https://attack.mitre.org/detectionstrategies/DET0160) Detection Strategy for Multi-Factor Authentication Request Generation (T1621) | **0** | **0** | **0** |  |  | 4 | **0** |  | 15 | 38 |
| T1649 Steal or Forge Authentication Certificates | [DET0240](https://attack.mitre.org/detectionstrategies/DET0240) Detection Strategy for Steal or Forge Authentication Certificates | 13 | 20 | 18 |  |  |  |  |  | 1 | 38 |
| T1697 Steal Application Specific Passwords | [DET0926](https://attack.mitre.org/detectionstrategies/DET0926) Suspicious Acquisition and Use of Application-Specific Passwords |  |  |  |  |  |  | **0** | **0** | **0** | **0** |

## Gaps

### Strategies without any rule

- [DET0480](https://attack.mitre.org/detectionstrategies/DET0480) Detection of Credential Harvesting via Web Portal Modification (T1056.003)
- [DET0111](https://attack.mitre.org/detectionstrategies/DET0111) Detect Unsecured Credentials Shared in Chat Messages (T1552.008)
- [DET0057](https://attack.mitre.org/detectionstrategies/DET0057) Detect Suspicious Access to securityd Memory for Credential Extraction (T1555.002)
- [DET0271](https://attack.mitre.org/detectionstrategies/DET0271) Detect Domain Controller Authentication Process Modification (Skeleton Key) (T1556.001)
- [DET0589](https://attack.mitre.org/detectionstrategies/DET0589) Detect Modification of Authentication Process via Reversible Encryption (T1556.005)
- [DET0379](https://attack.mitre.org/detectionstrategies/DET0379) Detect Evil Twin Wi-Fi Access Points on Network Devices (T1557.004)
- [DET0926](https://attack.mitre.org/detectionstrategies/DET0926) Suspicious Acquisition and Use of Application-Specific Passwords (T1697)

### Platforms without a rule, for strategies that have rules

- [DET0089](https://attack.mitre.org/detectionstrategies/DET0089) T1056.001: macOS (AN0245), Network Devices (AN0246)
- [DET0139](https://attack.mitre.org/detectionstrategies/DET0139) T1056.004: Linux (AN0390), macOS (AN0391)
- [DET0551](https://attack.mitre.org/detectionstrategies/DET0551) T1110.001: Network Devices (AN1525)
- [DET0105](https://attack.mitre.org/detectionstrategies/DET0105) T1110.002: macOS (AN0294), Identity Provider (AN0295), Network Devices (AN0296)
- [DET0487](https://attack.mitre.org/detectionstrategies/DET0487) T1110.003: Network Devices (AN1340), Containers (AN1341), Office Suite (AN1342)
- [DET0460](https://attack.mitre.org/detectionstrategies/DET0460) T1110.004: Network Devices (AN1267), Containers (AN1268), Office Suite (AN1269)
- [DET0246](https://attack.mitre.org/detectionstrategies/DET0246) T1111: Windows (AN0687), Linux (AN0688), macOS (AN0689)
- [DET0515](https://attack.mitre.org/detectionstrategies/DET0515) T1528: Office Suite (AN1426)
- [DET0509](https://attack.mitre.org/detectionstrategies/DET0509) T1539: Linux (AN1403)
- [DET0597](https://attack.mitre.org/detectionstrategies/DET0597) T1555.005: Linux (AN1642)
- [DET0454](https://attack.mitre.org/detectionstrategies/DET0454) T1556.003: macOS (AN1251)
- [DET0190](https://attack.mitre.org/detectionstrategies/DET0190) T1556.006: Windows (AN0543), Linux (AN0546), macOS (AN0547)
- [DET0293](https://attack.mitre.org/detectionstrategies/DET0293) T1556.007: Office Suite (AN0817)
- [DET0024](https://attack.mitre.org/detectionstrategies/DET0024) T1558.005: Linux (AN0069)
- [DET0260](https://attack.mitre.org/detectionstrategies/DET0260) T1606: Windows (AN0719), Linux (AN0720), macOS (AN0721), SaaS (AN0722)
- [DET0171](https://attack.mitre.org/detectionstrategies/DET0171) T1606.001: IaaS (AN0483), Windows (AN0484), Linux (AN0485), macOS (AN0486), SaaS (AN0487)
- [DET0148](https://attack.mitre.org/detectionstrategies/DET0148) T1606.002: Windows (AN0420)
- [DET0160](https://attack.mitre.org/detectionstrategies/DET0160) T1621: Windows (AN0451), Linux (AN0452), SaaS (AN0453), macOS (AN0454)

## How rules were mapped

See `scripts/attack_mapping.py` for the method and the log source table.

| Mapping basis | Rules |
|---|---|
| platform+data component | 819 |
| platform | 258 |
| data component | 42 |
| technique only | 248 |
| no strategy | 19 |

- *platform+data component*: the rule's OS and log source match the analytic.
- *platform*: the OS matches, but the log source is not one the analytic lists.
- *data component*: a network sensor (proxy, DNS, flow, ...) whose data the analytic uses.
- *technique only*: the platform could not be tied to an analytic (e.g. cloud/SaaS or no OS given); the rule counts for the strategy only.
- *no strategy*: the rule has no technique ID.

Log source values that are not recognised (extend `LOG_SOURCE_RULES`):

- ThreatDefence Agentic: `keyvault` (2)
