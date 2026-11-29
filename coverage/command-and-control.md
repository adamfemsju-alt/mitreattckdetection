# Detection coverage: Command and Control (TA0011)

Built from `MITRE ATT&CK Detection Rules - Command and Control.csv` and MITRE ATT&CK Enterprise v20.1 by `scripts/coverage.py`. Refreshed together with the rules CSV.

- Detection strategies with at least one rule: **32 of 45**
- Analytics (strategy x platform) with at least one rule: **119 of 184**
- Rules that map to a Command and Control strategy: 805 of 844

## Per platform

| Platform | Analytics with rules | Gaps |
|---|---|---|
| Windows | 29 of 45 | 16 |
| Linux | 31 of 45 | 14 |
| macOS | 28 of 45 | 17 |
| ESXi | 18 of 31 | 13 |
| Network Devices | 13 of 18 | 5 |

## Matrix

Number of rules per analytic. **0** is a gap; a blank cell means ATT&CK has no analytic for that platform. The Strategy column counts every rule for the technique, also rules that could not be tied to a platform. Rules from network sensors (proxy, DNS, flow, web/WAF logs) count for every platform whose analytic uses that data, so those columns can be high for network-observable techniques.

| Technique | Detection strategy | Windows | Linux | macOS | ESXi | Network Devices | Strategy |
|---|---|---|---|---|---|---|---|
| T1001 Data Obfuscation | [DET0053](https://attack.mitre.org/detectionstrategies/DET0053) Detect Obfuscated C2 via Network Traffic Analysis | 1 | 2 | 2 |  |  | 3 |
| T1001.001 Junk Data | [DET0011](https://attack.mitre.org/detectionstrategies/DET0011) Detecting Junk Data in C2 Channels via Behavioral Analysis | **0** | **0** | **0** | **0** |  | **0** |
| T1001.002 Steganography | [DET0235](https://attack.mitre.org/detectionstrategies/DET0235) Detecting Steganographic Command and Control via File + Network Correlation | **0** | **0** | **0** | **0** |  | **0** |
| T1001.003 Protocol or Service Impersonation | [DET0470](https://attack.mitre.org/detectionstrategies/DET0470) Detecting Protocol or Service Impersonation via Anomalous TLS, HTTP Header, and Port Mismatch Correlation | 2 | **0** | **0** | **0** |  | 2 |
| T1008 Fallback Channels | [DET0499](https://attack.mitre.org/detectionstrategies/DET0499) Behavioral Detection of Fallback or Alternate C2 Channels | 5 | 1 | 1 | **0** |  | 5 |
| T1071 Application Layer Protocol | [DET0444](https://attack.mitre.org/detectionstrategies/DET0444) Detection of Command and Control Over Application Layer Protocols | 65 | 87 | 51 |  | 30 | 129 |
| T1071.001 Web Protocols | [DET0027](https://attack.mitre.org/detectionstrategies/DET0027) Detection of Web Protocol-Based C2 Over HTTP, HTTPS, or WebSockets | 76 | 60 | 59 | 45 | 45 | 95 |
| T1071.002 File Transfer Protocols | [DET0416](https://attack.mitre.org/detectionstrategies/DET0416) Detection of File Transfer Protocol-Based C2 (FTP, FTPS, SMB, TFTP) | 7 | 1 | 1 | 1 | 1 | 10 |
| T1071.003 Mail Protocols | [DET0135](https://attack.mitre.org/detectionstrategies/DET0135) Detection of Mail Protocol-Based C2 Activity (SMTP, IMAP, POP3) | 4 | 4 | 4 |  | 1 | 4 |
| T1071.004 DNS | [DET0400](https://attack.mitre.org/detectionstrategies/DET0400) Behavioral Detection of DNS Tunneling and Application Layer Abuse | 37 | 24 | 10 | 14 | 14 | 38 |
| T1071.005 Publish/Subscribe Protocols | [DET0002](https://attack.mitre.org/detectionstrategies/DET0002) Behavioral Detection of Publish/Subscribe Protocol Misuse for C2 | 1 | 2 | 1 |  | 1 | 2 |
| T1090 Proxy | [DET0445](https://attack.mitre.org/detectionstrategies/DET0445) Detection of Proxy Infrastructure Setup and Traffic Bridging | 33 | 30 | 15 | 4 | 3 | 58 |
| T1090.001 Internal Proxy | [DET0075](https://attack.mitre.org/detectionstrategies/DET0075) Internal Proxy Behavior via Lateral Host-to-Host C2 Relay | 9 | 3 | 2 | **0** | **0** | 11 |
| T1090.002 External Proxy | [DET0325](https://attack.mitre.org/detectionstrategies/DET0325) External Proxy Behavior via Outbound Relay to Intermediate Infrastructure | 10 | 5 | 3 | 2 | 2 | 12 |
| T1090.003 Multi-hop Proxy | [DET0359](https://attack.mitre.org/detectionstrategies/DET0359) Multi-hop Proxy Behavior via Relay Node Chaining, Onion Routing, and Network Tunneling | 6 | 5 | 3 | 2 | 2 | 9 |
| T1090.004 Domain Fronting | [DET0196](https://attack.mitre.org/detectionstrategies/DET0196) Domain Fronting Behavior via Mismatched TLS SNI and HTTP Host Headers | **0** | **0** | **0** | **0** |  | **0** |
| T1092 Communication Through Removable Media | [DET0090](https://attack.mitre.org/detectionstrategies/DET0090) Cross-host C2 via Removable Media Relay | **0** | **0** | **0** |  |  | **0** |
| T1095 Non-Application Layer Protocol | [DET0457](https://attack.mitre.org/detectionstrategies/DET0457) Detection of Non-Application Layer Protocols for C2 | 20 | 22 | 4 | 4 | 5 | 42 |
| T1102 Web Service | [DET0425](https://attack.mitre.org/detectionstrategies/DET0425) Suspicious Use of Web Services for C2 | 25 | 17 | 19 | 5 |  | 38 |
| T1102.001 Dead Drop Resolver | [DET0058](https://attack.mitre.org/detectionstrategies/DET0058) Detection Strategy for Web Service: Dead Drop Resolver | 5 | 3 | 5 | 2 |  | 9 |
| T1102.002 Bidirectional Communication | [DET0035](https://attack.mitre.org/detectionstrategies/DET0035) Detect Bidirectional Web Service C2 Channels via Process & Network Correlation | 9 | 9 | 10 |  |  | 16 |
| T1102.003 One-Way Communication | [DET0581](https://attack.mitre.org/detectionstrategies/DET0581) Detect One-Way Web Service Command Channels | 3 | 3 | 3 | 2 |  | 4 |
| T1104 Multi-Stage Channels | [DET0228](https://attack.mitre.org/detectionstrategies/DET0228) Detect Multi-Stage Command and Control Channels | **0** | **0** | **0** | **0** |  | **0** |
| T1105 Ingress Tool Transfer | [DET0060](https://attack.mitre.org/detectionstrategies/DET0060) Detect Ingress Tool Transfers via Behavioral Chain | 207 | 100 | 79 | 3 | 23 | 295 |
| T1132 Data Encoding | [DET0108](https://attack.mitre.org/detectionstrategies/DET0108) Detection Strategy for Data Encoding in C2 Channels | 5 | 1 | **0** | **0** |  | 10 |
| T1132.001 Standard Encoding | [DET0124](https://attack.mitre.org/detectionstrategies/DET0124) Behavior-chain detection for T1132.001 Data Encoding: Standard Encoding (Base64/Hex/MIME) across Windows, Linux, macOS, ESXi | 5 | 2 | 1 | 1 |  | 6 |
| T1132.002 Non-Standard Encoding | [DET0326](https://attack.mitre.org/detectionstrategies/DET0326) Behavior-chain detection for T1132.002 Data Encoding: Non-Standard Encoding across Windows, Linux, macOS, ESXi | **0** | **0** | **0** | **0** |  | **0** |
| T1205 Traffic Signaling | [DET0524](https://attack.mitre.org/detectionstrategies/DET0524) Traffic Signaling (Port-knock / magic-packet → firewall or service activation) – T1205 | **0** | 2 | **0** |  | **0** | 2 |
| T1205.001 Port Knocking | [DET0302](https://attack.mitre.org/detectionstrategies/DET0302) Port-knock → rule/daemon change → first successful connect (T1205.001) | **0** | 2 | **0** |  | **0** | 2 |
| T1205.002 Socket Filters | [DET0162](https://attack.mitre.org/detectionstrategies/DET0162) Socket-filter trigger → on-host raw-socket activity → reverse connection (T1205.002) | **0** | **0** | **0** |  |  | **0** |
| T1219 Remote Access Tools | [DET0496](https://attack.mitre.org/detectionstrategies/DET0496) Behavior-Chain Detection for Remote Access Tools (Tool-Agnostic) | 62 | 24 | 22 |  |  | 76 |
| T1219.001 IDE Tunneling | [DET0133](https://attack.mitre.org/detectionstrategies/DET0133) IDE Tunneling Detection via Process, File, and Network Behaviors | **0** | **0** | **0** |  |  | **0** |
| T1219.002 Remote Desktop Software | [DET0259](https://attack.mitre.org/detectionstrategies/DET0259) Remote Desktop Software Execution and Beaconing Detection | 50 | 3 | 4 |  |  | 56 |
| T1219.003 Remote Access Hardware | [DET0159](https://attack.mitre.org/detectionstrategies/DET0159) Detect Remote Access via USB Hardware (TinyPilot, PiKVM) | **0** | **0** | **0** |  |  | **0** |
| T1568 Dynamic Resolution | [DET0039](https://attack.mitre.org/detectionstrategies/DET0039) Detection Strategy for Dynamic Resolution across OS Platforms | 11 | 11 | 10 | 9 |  | 13 |
| T1568.001 Fast Flux DNS | [DET0485](https://attack.mitre.org/detectionstrategies/DET0485) Detection Strategy for Dynamic Resolution using Fast Flux DNS | **0** | **0** | **0** | **0** |  | **0** |
| T1568.002 Domain Generation Algorithms | [DET0419](https://attack.mitre.org/detectionstrategies/DET0419) Detection Strategy for Dynamic Resolution using Domain Generation Algorithms. | 10 | 10 | 8 | 8 |  | 12 |
| T1568.003 DNS Calculation | [DET0262](https://attack.mitre.org/detectionstrategies/DET0262) Detection Strategy for Dynamic Resolution through DNS Calculation | **0** | **0** | **0** | **0** |  | **0** |
| T1571 Non-Standard Port | [DET0227](https://attack.mitre.org/detectionstrategies/DET0227) Detection Strategy for Non-Standard Ports | 12 | 15 | 13 | 6 |  | 20 |
| T1572 Protocol Tunneling | [DET0538](https://attack.mitre.org/detectionstrategies/DET0538) Detection Strategy for Protocol Tunneling accross OS platforms. | 64 | 38 | 21 | 7 |  | 94 |
| T1573 Encrypted Channel | [DET0273](https://attack.mitre.org/detectionstrategies/DET0273) Detection Strategy for Encrypted Channel across OS Platforms | 8 | 8 | 7 | 6 | 6 | 13 |
| T1573.001 Symmetric Cryptography | [DET0143](https://attack.mitre.org/detectionstrategies/DET0143) Detection Strategy for Encrypted Channel via Symmetric Cryptography across OS Platforms | **0** | 1 | 1 | **0** | **0** | 1 |
| T1573.002 Asymmetric Cryptography | [DET0543](https://attack.mitre.org/detectionstrategies/DET0543) Detection Strategy for Encrypted Channel via Asymmetric Cryptography across OS Platforms | 6 | 2 | 7 | 6 | 6 | 10 |
| T1659 Content Injection | [DET0349](https://attack.mitre.org/detectionstrategies/DET0349) Detection Strategy for Content Injection | **0** | **0** | **0** |  |  | **0** |
| T1665 Hide Infrastructure | [DET0411](https://attack.mitre.org/detectionstrategies/DET0411) Detection Strategy for Hide Infrastructure | **0** | **0** | **0** | **0** | **0** | **0** |

## Gaps

### Strategies without any rule

- [DET0011](https://attack.mitre.org/detectionstrategies/DET0011) Detecting Junk Data in C2 Channels via Behavioral Analysis (T1001.001)
- [DET0235](https://attack.mitre.org/detectionstrategies/DET0235) Detecting Steganographic Command and Control via File + Network Correlation (T1001.002)
- [DET0196](https://attack.mitre.org/detectionstrategies/DET0196) Domain Fronting Behavior via Mismatched TLS SNI and HTTP Host Headers (T1090.004)
- [DET0090](https://attack.mitre.org/detectionstrategies/DET0090) Cross-host C2 via Removable Media Relay (T1092)
- [DET0228](https://attack.mitre.org/detectionstrategies/DET0228) Detect Multi-Stage Command and Control Channels (T1104)
- [DET0326](https://attack.mitre.org/detectionstrategies/DET0326) Behavior-chain detection for T1132.002 Data Encoding: Non-Standard Encoding across Windows, Linux, macOS, ESXi (T1132.002)
- [DET0162](https://attack.mitre.org/detectionstrategies/DET0162) Socket-filter trigger → on-host raw-socket activity → reverse connection (T1205.002) (T1205.002)
- [DET0133](https://attack.mitre.org/detectionstrategies/DET0133) IDE Tunneling Detection via Process, File, and Network Behaviors (T1219.001)
- [DET0159](https://attack.mitre.org/detectionstrategies/DET0159) Detect Remote Access via USB Hardware (TinyPilot, PiKVM) (T1219.003)
- [DET0485](https://attack.mitre.org/detectionstrategies/DET0485) Detection Strategy for Dynamic Resolution using Fast Flux DNS (T1568.001)
- [DET0262](https://attack.mitre.org/detectionstrategies/DET0262) Detection Strategy for Dynamic Resolution through DNS Calculation (T1568.003)
- [DET0349](https://attack.mitre.org/detectionstrategies/DET0349) Detection Strategy for Content Injection (T1659)
- [DET0411](https://attack.mitre.org/detectionstrategies/DET0411) Detection Strategy for Hide Infrastructure (T1665)

### Platforms without a rule, for strategies that have rules

- [DET0470](https://attack.mitre.org/detectionstrategies/DET0470) T1001.003: Linux (AN1295), macOS (AN1296), ESXi (AN1297)
- [DET0499](https://attack.mitre.org/detectionstrategies/DET0499) T1008: ESXi (AN1379)
- [DET0075](https://attack.mitre.org/detectionstrategies/DET0075) T1090.001: ESXi (AN0207), Network Devices (AN0208)
- [DET0108](https://attack.mitre.org/detectionstrategies/DET0108) T1132: macOS (AN0304), ESXi (AN0305)
- [DET0524](https://attack.mitre.org/detectionstrategies/DET0524) T1205: Windows (AN1448), macOS (AN1450), Network Devices (AN1451)
- [DET0302](https://attack.mitre.org/detectionstrategies/DET0302) T1205.001: Windows (AN0842), macOS (AN0844), Network Devices (AN0845)
- [DET0143](https://attack.mitre.org/detectionstrategies/DET0143) T1573.001: Windows (AN0400), ESXi (AN0403), Network Devices (AN0404)

## How rules were mapped

See `scripts/attack_mapping.py` for the method and the log source table.

| Mapping basis | Rules |
|---|---|
| platform+data component | 526 |
| platform | 87 |
| data component | 121 |
| technique only | 91 |
| no strategy | 19 |

- *platform+data component*: the rule's OS and log source match the analytic.
- *platform*: the OS matches, but the log source is not one the analytic lists.
- *data component*: a network sensor (proxy, DNS, flow, ...) whose data the analytic uses.
- *technique only*: the platform could not be tied to an analytic (e.g. cloud/SaaS or no OS given); the rule counts for the strategy only.
- *no strategy*: the rule has no technique ID.
