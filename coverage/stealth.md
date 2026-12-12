# Detection coverage: Stealth (TA0005)

Built from `MITRE ATT&CK Detection Rules - Stealth.csv` and MITRE ATT&CK Enterprise v20.1 by `scripts/coverage.py`. Refreshed together with the rules CSV.

- Detection strategies with at least one rule: **110 of 151**
- Analytics (strategy x platform) with at least one rule: **202 of 346**
- Rules that map to a Stealth strategy: 2588 of 3183

## Per platform

| Platform | Analytics with rules | Gaps |
|---|---|---|
| Windows | 93 of 132 | 39 |
| Linux | 51 of 83 | 32 |
| macOS | 39 of 77 | 38 |
| ESXi | 0 of 13 | 13 |
| Network Devices | 3 of 13 | 10 |
| Containers | 5 of 6 | 1 |
| IaaS | 3 of 3 | 0 |
| SaaS | 1 of 7 | 6 |
| Office Suite | 5 of 8 | 3 |
| Identity Provider | 2 of 4 | 2 |

## Matrix

Number of rules per analytic. **0** is a gap; a blank cell means ATT&CK has no analytic for that platform. The Strategy column counts every rule for the technique, also rules that could not be tied to a platform. Rules from network sensors (proxy, DNS, flow, web/WAF logs) count for every platform whose analytic uses that data, so those columns can be high for network-observable techniques.

| Technique | Detection strategy | Windows | Linux | macOS | ESXi | Network Devices | Containers | IaaS | SaaS | Office Suite | Identity Provider | Strategy |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| T1006 Direct Volume Access | [DET0426](https://attack.mitre.org/detectionstrategies/DET0426) Detection of Direct Volume Access for File System Evasion | 4 |  |  |  | **0** |  |  |  |  |  | 8 |
| T1014 Rootkit | [DET0377](https://attack.mitre.org/detectionstrategies/DET0377) Detection of Kernel/User-Level Rootkit Behavior Across Platforms | 6 | 31 | 6 |  |  |  |  |  |  |  | 31 |
| T1027 Obfuscated Files or Information | [DET0378](https://attack.mitre.org/detectionstrategies/DET0378) Behavioral Detection of Obfuscated Files or Information | 150 | 26 | 15 | **0** | 3 |  |  |  |  |  | 187 |
| T1027.001 Binary Padding | [DET0553](https://attack.mitre.org/detectionstrategies/DET0553) Detection Strategy for Obfuscated Files or Information: Binary Padding | 4 | 1 | 1 |  |  |  |  |  |  |  | 8 |
| T1027.002 Software Packing | [DET0023](https://attack.mitre.org/detectionstrategies/DET0023) Obfuscated Binary Unpacking Detection via Behavioral Patterns | 1 | 2 | **0** |  |  |  |  |  |  |  | 5 |
| T1027.003 Steganography | [DET0119](https://attack.mitre.org/detectionstrategies/DET0119) Detection Strategy for Steganographic Abuse in File & Script Execution | 1 | 4 | **0** |  |  |  |  |  |  |  | 5 |
| T1027.004 Compile After Delivery | [DET0501](https://attack.mitre.org/detectionstrategies/DET0501) Detection Strategy for Compile After Delivery - Source Code to Executable Transformation | 14 | 4 | 4 |  |  |  |  |  |  |  | 17 |
| T1027.005 Indicator Removal from Tools | [DET0189](https://attack.mitre.org/detectionstrategies/DET0189) Detection Strategy for Indicator Removal from Tools - Post-AV Evasion Modification | 6 | 2 | **0** |  |  |  |  |  |  |  | 6 |
| T1027.006 HTML Smuggling | [DET0313](https://attack.mitre.org/detectionstrategies/DET0313) Detection Strategy for HTML Smuggling via JavaScript Blob + Dynamic File Drop | 3 | 2 | 2 |  |  |  |  |  |  |  | 3 |
| T1027.007 Dynamic API Resolution | [DET0091](https://attack.mitre.org/detectionstrategies/DET0091) Detection Strategy for Dynamic API Resolution via Hash-Based Function Lookups | **0** |  |  |  |  |  |  |  |  |  | **0** |
| T1027.008 Stripped Payloads | [DET0019](https://attack.mitre.org/detectionstrategies/DET0019) Detection Strategy for Stripped Payloads Across Platforms | **0** | **0** | **0** |  | **0** |  |  |  |  |  | **0** |
| T1027.009 Embedded Payloads | [DET0214](https://attack.mitre.org/detectionstrategies/DET0214) Detection Strategy for Embedded Payloads | 1 | **0** | **0** |  |  |  |  |  |  |  | 1 |
| T1027.010 Command Obfuscation | [DET0505](https://attack.mitre.org/detectionstrategies/DET0505) Detection Strategy for Command Obfuscation | 37 | 10 | 6 |  |  |  |  |  |  |  | 42 |
| T1027.011 Fileless Storage | [DET0344](https://attack.mitre.org/detectionstrategies/DET0344) Detection Strategy for Fileless Storage via Registry, WMI, and Shared Memory | **0** | 4 |  |  |  |  |  |  |  |  | 4 |
| T1027.012 LNK Icon Smuggling | [DET0405](https://attack.mitre.org/detectionstrategies/DET0405) Detection Strategy for LNK Icon Smuggling | **0** |  |  |  |  |  |  |  |  |  | **0** |
| T1027.013 Encrypted/Encoded File | [DET0087](https://attack.mitre.org/detectionstrategies/DET0087) Encrypted or Encoded File Payload Detection Strategy | 6 | 2 | 3 |  |  |  |  |  |  |  | 6 |
| T1027.014 Polymorphic Code | [DET0324](https://attack.mitre.org/detectionstrategies/DET0324) Detection Strategy for Polymorphic Code Mutation and Execution | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1027.015 Compression | [DET0281](https://attack.mitre.org/detectionstrategies/DET0281) Detection Strategy for Compressed Payload Creation and Execution | 1 | 1 | **0** |  |  |  |  |  |  |  | 2 |
| T1027.016 Junk Code Insertion | [DET0322](https://attack.mitre.org/detectionstrategies/DET0322) Detection Strategy for Junk Code Obfuscation with Suspicious Execution Patterns | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1027.017 SVG Smuggling | [DET0510](https://attack.mitre.org/detectionstrategies/DET0510) Detection Strategy for SVG Smuggling with Script Execution and Delivery Behavior | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1027.018 Invisible Unicode | [DET0920](https://attack.mitre.org/detectionstrategies/DET0920) Detection Strategy for Invisible Unicode | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1036 Masquerading | [DET0127](https://attack.mitre.org/detectionstrategies/DET0127) Behavioral Detection of Masquerading Across Platforms via Metadata and Execution Discrepancy | 116 | 43 | 19 | **0** |  | 2 |  |  |  |  | 164 |
| T1036.001 Invalid Code Signature | [DET0031](https://attack.mitre.org/detectionstrategies/DET0031) Invalid Code Signature Execution Detection via Metadata and Behavioral Context | 11 |  | **0** |  |  |  |  |  |  |  | 11 |
| T1036.002 Right-to-Left Override | [DET0527](https://attack.mitre.org/detectionstrategies/DET0527) Right-to-Left Override Masquerading Detection via Filename and Execution Context | 6 | 2 | 2 |  |  |  |  |  |  |  | 6 |
| T1036.003 Rename Legitimate Utilities | [DET0005](https://attack.mitre.org/detectionstrategies/DET0005) Renamed Legitimate Utility Execution with Metadata Mismatch and Suspicious Path | 47 | 15 | 12 |  |  |  |  |  |  |  | 55 |
| T1036.004 Masquerade Task or Service | [DET0117](https://attack.mitre.org/detectionstrategies/DET0117) Detection of Masqueraded Tasks or Services with Suspicious Naming and Execution | 12 | 4 | 1 |  |  |  |  |  |  |  | 23 |
| T1036.005 Match Legitimate Resource Name or Location | [DET0347](https://attack.mitre.org/detectionstrategies/DET0347) Detection Strategy for Masquerading via Legitimate Resource Name or Location | 43 | 15 | 1 | **0** |  | 2 |  |  |  |  | 57 |
| T1036.006 Space after Filename | [DET0292](https://attack.mitre.org/detectionstrategies/DET0292) Masquerading via Space After Filename - Behavioral Detection Strategy |  | 2 | 3 |  |  |  |  |  |  |  | 3 |
| T1036.007 Double File Extension | [DET0366](https://attack.mitre.org/detectionstrategies/DET0366) Detection Strategy for Double File Extension Masquerading | 6 |  |  |  |  |  |  |  |  |  | 8 |
| T1036.008 Masquerade File Type | [DET0226](https://attack.mitre.org/detectionstrategies/DET0226) Detection Strategy for Masquerading via File Type Modification | 2 | 4 | 2 |  |  |  |  |  |  |  | 5 |
| T1036.009 Break Process Trees | [DET0443](https://attack.mitre.org/detectionstrategies/DET0443) Detection Strategy for Masquerading via Breaking Process Trees |  | 6 | 3 |  |  |  |  |  |  |  | 7 |
| T1036.010 Masquerade Account Name | [DET0383](https://attack.mitre.org/detectionstrategies/DET0383) Detection Strategy for Masquerading via Account Name Similarity | 1 | 1 |  |  |  | **0** |  |  |  | **0** | 1 |
| T1036.011 Overwrite Process Arguments | [DET0164](https://attack.mitre.org/detectionstrategies/DET0164) Detection Strategy for Overwritten Process Arguments Masquerading |  | **0** |  |  |  |  |  |  |  |  | **0** |
| T1036.012 Browser Fingerprint | [DET0898](https://attack.mitre.org/detectionstrategies/DET0898) Detection of Spoofed User-Agent | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1055 Process Injection | [DET0508](https://attack.mitre.org/detectionstrategies/DET0508) Behavioral Detection of Process Injection Across Platforms | 92 | 7 | 31 |  |  |  |  |  |  |  | 113 |
| T1055.001 Dynamic-link Library Injection | [DET0389](https://attack.mitre.org/detectionstrategies/DET0389) Behavioral Detection of DLL Injection via Windows API | 17 |  |  |  |  |  |  |  |  |  | 21 |
| T1055.002 Portable Executable Injection | [DET0106](https://attack.mitre.org/detectionstrategies/DET0106) Behavioral Detection of PE Injection via Remote Memory Mapping | 4 |  |  |  |  |  |  |  |  |  | 4 |
| T1055.003 Thread Execution Hijacking | [DET0295](https://attack.mitre.org/detectionstrategies/DET0295) Behavioral Detection of Thread Execution Hijacking via Thread Suspension and Context Switching | 4 |  |  |  |  |  |  |  |  |  | 4 |
| T1055.004 Asynchronous Procedure Call | [DET0100](https://attack.mitre.org/detectionstrategies/DET0100) Behavioral Detection of Asynchronous Procedure Call (APC) Injection via Remote Thread Queuing | 2 |  |  |  |  |  |  |  |  |  | 2 |
| T1055.005 Thread Local Storage | [DET0467](https://attack.mitre.org/detectionstrategies/DET0467) Detection Strategy for TLS Callback Injection via PE Memory Modification and Hollowing | **0** |  |  |  |  |  |  |  |  |  | **0** |
| T1055.008 Ptrace System Calls | [DET0203](https://attack.mitre.org/detectionstrategies/DET0203) Detection Strategy for Ptrace-Based Process Injection on Linux |  | 6 |  |  |  |  |  |  |  |  | 6 |
| T1055.009 Proc Memory | [DET0541](https://attack.mitre.org/detectionstrategies/DET0541) Detection Strategy for /proc Memory Injection on Linux |  | 3 |  |  |  |  |  |  |  |  | 3 |
| T1055.011 Extra Window Memory Injection | [DET0217](https://attack.mitre.org/detectionstrategies/DET0217) Detection Strategy for Extra Window Memory (EWM) Injection on Windows | 1 |  |  |  |  |  |  |  |  |  | 1 |
| T1055.012 Process Hollowing | [DET0382](https://attack.mitre.org/detectionstrategies/DET0382) Detection Strategy for Process Hollowing on Windows | 9 |  |  |  |  |  |  |  |  |  | 9 |
| T1055.013 Process Doppelgänging | [DET0544](https://attack.mitre.org/detectionstrategies/DET0544) Detection Strategy for Process Doppelgänging on Windows | 1 |  |  |  |  |  |  |  |  |  | 1 |
| T1055.014 VDSO Hijacking | [DET0448](https://attack.mitre.org/detectionstrategies/DET0448) Detection Strategy for VDSO Hijacking on Linux |  | **0** |  |  |  |  |  |  |  |  | **0** |
| T1055.015 ListPlanting | [DET0331](https://attack.mitre.org/detectionstrategies/DET0331) Detection Strategy for ListPlanting Injection on Windows | **0** |  |  |  |  |  |  |  |  |  | **0** |
| T1070 Indicator Removal | [DET0184](https://attack.mitre.org/detectionstrategies/DET0184) Behavioral Detection of Indicator Removal Across Platforms | 45 | 31 | 13 | **0** |  | 6 |  |  | 2 |  | 91 |
| T1070.003 Clear Command History | [DET0165](https://attack.mitre.org/detectionstrategies/DET0165) Behavioral Detection of Command History Clearing | 10 | 9 | 3 | **0** | 1 |  |  |  |  |  | 24 |
| T1070.004 File Deletion | [DET0140](https://attack.mitre.org/detectionstrategies/DET0140) Behavioral Detection of Malicious File Deletion | 33 | 27 | 17 | **0** |  |  |  |  |  |  | 51 |
| T1070.005 Network Share Connection Removal | [DET0103](https://attack.mitre.org/detectionstrategies/DET0103) Behavioral Detection of Network Share Connection Removal via CLI and SMB Disconnects | 6 |  |  |  |  |  |  |  |  |  | 7 |
| T1070.006 Timestomp | [DET0591](https://attack.mitre.org/detectionstrategies/DET0591) Cross-Platform Behavioral Detection of File Timestomping via Metadata Tampering | 4 | 6 | 3 | **0** |  |  |  |  |  |  | 13 |
| T1070.007 Clear Network Connection History and Configurations | [DET0049](https://attack.mitre.org/detectionstrategies/DET0049) Behavioral Detection of Network History and Configuration Tampering | **0** | **0** | **0** |  | **0** |  |  |  |  |  | **0** |
| T1070.008 Clear Mailbox Data | [DET0266](https://attack.mitre.org/detectionstrategies/DET0266) Behavioral Detection of Mailbox Data and Log Deletion for Anti-Forensics | **0** | **0** | **0** |  |  |  |  |  | 1 |  | 8 |
| T1070.009 Clear Persistence | [DET0040](https://attack.mitre.org/detectionstrategies/DET0040) Detection of Persistence Artifact Removal Across Host Platforms | **0** | **0** | **0** | **0** |  |  |  |  |  |  | 2 |
| T1070.010 Relocate Malware | [DET0439](https://attack.mitre.org/detectionstrategies/DET0439) Detection of Malware Relocation via Suspicious File Movement | **0** | **0** | **0** |  | **0** |  |  |  |  |  | **0** |
| T1078 Valid Accounts | [DET0560](https://attack.mitre.org/detectionstrategies/DET0560) Detection of Valid Account Abuse Across Platforms | 59 | 32 | 29 |  |  | 14 |  |  |  | 150 | 474 |
| T1078.001 Default Accounts | [DET0465](https://attack.mitre.org/detectionstrategies/DET0465) Detection of Default Account Abuse Across Platforms | 5 | 2 |  | **0** | **0** |  |  |  |  | **0** | 22 |
| T1078.002 Domain Accounts | [DET0210](https://attack.mitre.org/detectionstrategies/DET0210) Abuse of Domain Accounts | 24 | **0** | **0** | **0** |  |  |  |  |  |  | 28 |
| T1078.003 Local Accounts | [DET0407](https://attack.mitre.org/detectionstrategies/DET0407) Detection of Local Account Abuse for Initial Access and Persistence | 9 | 7 | 13 |  |  |  |  |  |  |  | 28 |
| T1078.004 Cloud Accounts | [DET0546](https://attack.mitre.org/detectionstrategies/DET0546) Detection of Abused or Compromised Cloud Accounts for Access and Persistence |  |  |  |  |  |  | 206 | 36 | 11 | 140 | 269 |
| T1127 Trusted Developer Utilities Proxy Execution | [DET0172](https://attack.mitre.org/detectionstrategies/DET0172) Behavior-chain, platform-aware detection strategy for T1127 Trusted Developer Utilities Proxy Execution (Windows) | 45 |  |  |  |  |  |  |  |  |  | 55 |
| T1127.001 MSBuild | [DET0556](https://attack.mitre.org/detectionstrategies/DET0556) Behavior-chain detection strategy for T1127.001 Trusted Developer Utilities Proxy Execution: MSBuild (Windows) | 19 |  |  |  |  |  |  |  |  |  | 21 |
| T1127.002 ClickOnce | [DET0191](https://attack.mitre.org/detectionstrategies/DET0191) Behavior-chain detection strategy for T1127.002 Trusted Developer Utilities Proxy Execution: ClickOnce (Windows) | **0** |  |  |  |  |  |  |  |  |  | **0** |
| T1127.003 JamPlus | [DET0585](https://attack.mitre.org/detectionstrategies/DET0585) Behavior-chain detection strategy for T1127.003 Trusted Developer Utilities Proxy Execution: JamPlus (Windows) | **0** |  |  |  |  |  |  |  |  |  | **0** |
| T1134 Access Token Manipulation | [DET0283](https://attack.mitre.org/detectionstrategies/DET0283) Behavior-chain detection for T1134 Access Token Manipulation on Windows | 22 |  |  |  |  |  |  |  |  |  | 31 |
| T1134.001 Token Impersonation/Theft | [DET0482](https://attack.mitre.org/detectionstrategies/DET0482) Behavior-chain detection for T1134.001 Access Token Manipulation: Token Impersonation/Theft on Windows | 19 |  |  |  |  |  |  |  |  |  | 21 |
| T1134.002 Create Process with Token | [DET0456](https://attack.mitre.org/detectionstrategies/DET0456) Behavior-chain detection for T1134.002 Create Process with Token (Windows) | 13 |  |  |  |  |  |  |  |  |  | 13 |
| T1134.003 Make and Impersonate Token | [DET0498](https://attack.mitre.org/detectionstrategies/DET0498) Behavior‑chain detection for T1134.003 Make and Impersonate Token (Windows) | 6 |  |  |  |  |  |  |  |  |  | 6 |
| T1134.004 Parent PID Spoofing | [DET0489](https://attack.mitre.org/detectionstrategies/DET0489) Behavior-chain detection for T1134.004 Access Token Manipulation: Parent PID Spoofing (Windows) | 6 |  |  |  |  |  |  |  |  |  | 6 |
| T1134.005 SID-History Injection | [DET0136](https://attack.mitre.org/detectionstrategies/DET0136) Behavior-chain detection for T1134.005 Access Token Manipulation: SID-History Injection (Windows) | 5 |  |  |  |  |  |  |  |  |  | 5 |
| T1140 Deobfuscate/Decode Files or Information | [DET0275](https://attack.mitre.org/detectionstrategies/DET0275) Detect Adversary Deobfuscation or Decoding of Files and Payloads | 40 | 24 | 10 |  |  |  |  |  |  |  | 66 |
| T1197 BITS Jobs | [DET0098](https://attack.mitre.org/detectionstrategies/DET0098) Detect abuse of Windows BITS Jobs for download, execution and persistence | 29 |  |  |  |  |  |  |  |  |  | 31 |
| T1202 Indirect Command Execution | [DET0200](https://attack.mitre.org/detectionstrategies/DET0200) Indirect Command Execution – Windows utility abuse behavior chain | 65 |  |  |  |  |  |  |  |  |  | 77 |
| T1205 Traffic Signaling | [DET0524](https://attack.mitre.org/detectionstrategies/DET0524) Traffic Signaling (Port-knock / magic-packet → firewall or service activation) – T1205 | **0** | 2 | **0** |  | **0** |  |  |  |  |  | 2 |
| T1205.001 Port Knocking | [DET0302](https://attack.mitre.org/detectionstrategies/DET0302) Port-knock → rule/daemon change → first successful connect (T1205.001) | **0** | 2 | **0** |  | **0** |  |  |  |  |  | 2 |
| T1205.002 Socket Filters | [DET0162](https://attack.mitre.org/detectionstrategies/DET0162) Socket-filter trigger → on-host raw-socket activity → reverse connection (T1205.002) | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1211 Exploitation for Stealth | [DET0595](https://attack.mitre.org/detectionstrategies/DET0595) Detection Strategy for Exploitation for Stealth | 10 | 3 | 1 |  |  |  | 1 | **0** |  |  | 17 |
| T1216 System Script Proxy Execution | [DET0466](https://attack.mitre.org/detectionstrategies/DET0466) Detection of Script-Based Proxy Execution via Signed Microsoft Utilities | 17 |  |  |  |  |  |  |  |  |  | 19 |
| T1216.001 PubPrn | [DET0528](https://attack.mitre.org/detectionstrategies/DET0528) Detecting Remote Script Proxy Execution via PubPrn.vbs | 2 |  |  |  |  |  |  |  |  |  | 2 |
| T1216.002 SyncAppvPublishingServer | [DET0440](https://attack.mitre.org/detectionstrategies/DET0440) Detecting PowerShell Execution via SyncAppvPublishingServer.vbs Proxy Abuse | **0** |  |  |  |  |  |  |  |  |  | **0** |
| T1218 System Binary Proxy Execution | [DET0081](https://attack.mitre.org/detectionstrategies/DET0081) Detection of Proxy Execution via Trusted Signed Binaries Across Platforms | 262 | 30 | 20 |  |  |  |  |  |  |  | 301 |
| T1218.001 Compiled HTML File | [DET0342](https://attack.mitre.org/detectionstrategies/DET0342) Detection of Suspicious Compiled HTML File Execution via hh.exe | 20 |  |  |  |  |  |  |  |  |  | 25 |
| T1218.002 Control Panel | [DET0194](https://attack.mitre.org/detectionstrategies/DET0194) Detection of Malicious Control Panel Item Execution via control.exe or Rundll32 | 9 |  |  |  |  |  |  |  |  |  | 11 |
| T1218.003 CMSTP | [DET0328](https://attack.mitre.org/detectionstrategies/DET0328) Detection of Malicious Profile Installation via CMSTP.exe | 23 |  |  |  |  |  |  |  |  |  | 25 |
| T1218.004 InstallUtil | [DET0138](https://attack.mitre.org/detectionstrategies/DET0138) Detection of Malicious Code Execution via InstallUtil.exe | 15 |  |  |  |  |  |  |  |  |  | 15 |
| T1218.005 Mshta | [DET0506](https://attack.mitre.org/detectionstrategies/DET0506) Detecting Mshta-based Proxy Execution via Suspicious HTA or Script Invocation | 56 |  |  |  |  |  |  |  |  |  | 60 |
| T1218.007 Msiexec | [DET0158](https://attack.mitre.org/detectionstrategies/DET0158) Detection of Msiexec Abuse for Local, Network, and DLL Execution | 48 |  |  |  |  |  |  |  |  |  | 58 |
| T1218.008 Odbcconf | [DET0486](https://attack.mitre.org/detectionstrategies/DET0486) Detecting Odbcconf Proxy Execution of Malicious DLLs | 17 |  |  |  |  |  |  |  |  |  | 17 |
| T1218.009 Regsvcs/Regasm | [DET0361](https://attack.mitre.org/detectionstrategies/DET0361) Detecting .NET COM Registration Abuse via Regsvcs/Regasm | 17 |  |  |  |  |  |  |  |  |  | 18 |
| T1218.010 Regsvr32 | [DET0282](https://attack.mitre.org/detectionstrategies/DET0282) Detection Strategy for System Binary Proxy Execution: Regsvr32 | 44 |  |  |  |  |  |  |  |  |  | 47 |
| T1218.011 Rundll32 | [DET0475](https://attack.mitre.org/detectionstrategies/DET0475) Detection Strategy for T1218.011 Rundll32 Abuse | 106 |  |  |  |  |  |  |  |  |  | 128 |
| T1218.012 Verclsid | [DET0042](https://attack.mitre.org/detectionstrategies/DET0042) Detection Strategy for T1218.012 Verclsid Abuse | 1 |  |  |  |  |  |  |  |  |  | 1 |
| T1218.013 Mavinject | [DET0433](https://attack.mitre.org/detectionstrategies/DET0433) Detecting Code Injection via mavinject.exe (App-V Injector) | 3 |  |  |  |  |  |  |  |  |  | 3 |
| T1218.014 MMC | [DET0222](https://attack.mitre.org/detectionstrategies/DET0222) Detecting MMC (.msc) Proxy Execution and Malicious COM Activation | 19 |  |  |  |  |  |  |  |  |  | 25 |
| T1218.015 Electron Applications | [DET0025](https://attack.mitre.org/detectionstrategies/DET0025) Detecting Electron Application Abuse for Proxy Execution | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1220 XSL Script Processing | [DET0205](https://attack.mitre.org/detectionstrategies/DET0205) Detect XSL Script Abuse via msxsl and wmic | 14 |  |  |  |  |  |  |  |  |  | 16 |
| T1221 Template Injection | [DET0566](https://attack.mitre.org/detectionstrategies/DET0566) Template Injection Detection - Windows | **0** |  |  |  |  |  |  |  |  |  | 1 |
| T1480 Execution Guardrails | [DET0562](https://attack.mitre.org/detectionstrategies/DET0562) Multi-Platform Execution Guardrails Environmental Validation Detection Strategy | 1 | 1 | 1 | **0** |  |  |  |  |  |  | 1 |
| T1480.001 Environmental Keying | [DET0474](https://attack.mitre.org/detectionstrategies/DET0474) Environmental Keying Discovery-to-Decryption Behavioral Chain Detection Strategy | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1480.002 Mutual Exclusion | [DET0132](https://attack.mitre.org/detectionstrategies/DET0132) Detection of Mutex-Based Execution Guardrails Across Platforms | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1497 Virtualization/Sandbox Evasion | [DET0046](https://attack.mitre.org/detectionstrategies/DET0046) Detection Strategy for T1497 Virtualization/Sandbox Evasion | 8 | 9 | 10 |  |  |  |  |  |  |  | 12 |
| T1497.001 System Checks | [DET0168](https://attack.mitre.org/detectionstrategies/DET0168) Virtualization/Sandbox Evasion via System Checks across Windows, Linux, macOS | 3 | 2 | 4 |  |  |  |  |  |  |  | 11 |
| T1497.002 User Activity Based Checks | [DET0420](https://attack.mitre.org/detectionstrategies/DET0420) Detect User Activity Based Sandbox Evasion via Input & Artifact Probing | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1497.003 Time Based Checks | [DET0141](https://attack.mitre.org/detectionstrategies/DET0141) Detect Time-Based Evasion via Sleep, Timer Loops, and Delayed Execution | 4 | 3 | 3 |  |  |  |  |  |  |  | 4 |
| T1535 Unused/Unsupported Cloud Regions | [DET0247](https://attack.mitre.org/detectionstrategies/DET0247) Detection of Adversary Use of Unused or Unsupported Cloud Regions (IaaS) |  |  |  |  |  |  | 6 |  |  |  | 11 |
| T1542 Pre-OS Boot | [DET0278](https://attack.mitre.org/detectionstrategies/DET0278) Detection Strategy for T1542 Pre-OS Boot | 2 | 9 | 2 |  | **0** |  |  |  |  |  | 9 |
| T1542.001 System Firmware | [DET0099](https://attack.mitre.org/detectionstrategies/DET0099) Detection Strategy for T1542.001 Pre-OS Boot: System Firmware | 6 |  |  |  | **0** |  |  |  |  |  | 6 |
| T1542.002 Component Firmware | [DET0323](https://attack.mitre.org/detectionstrategies/DET0323) Detection Strategy for T1542.002 Pre-OS Boot: Component Firmware | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1542.003 Bootkit | [DET0150](https://attack.mitre.org/detectionstrategies/DET0150) Detection Strategy for File Creation or Modification of Boot Files | 4 | 1 |  |  |  |  |  |  |  |  | 5 |
| T1542.004 ROMMONkit | [DET0175](https://attack.mitre.org/detectionstrategies/DET0175) Detection Strategy for T1542.004 Pre-OS Boot: ROMMONkit |  |  |  |  | **0** |  |  |  |  |  | **0** |
| T1542.005 TFTP Boot | [DET0582](https://attack.mitre.org/detectionstrategies/DET0582) Detection Strategy for T1542.005 Pre-OS Boot: TFTP Boot |  |  |  |  | 1 |  |  |  |  |  | 1 |
| T1564 Hide Artifacts | [DET0502](https://attack.mitre.org/detectionstrategies/DET0502) Detection Strategy for Hidden Artifacts Across Platforms | 33 | 24 | 9 | **0** |  |  |  |  | 2 |  | 71 |
| T1564.001 Hidden Files and Directories | [DET0032](https://attack.mitre.org/detectionstrategies/DET0032) Detection Strategy for Hidden Files and Directories | 9 | 17 | 7 |  |  |  |  |  |  |  | 32 |
| T1564.002 Hidden Users | [DET0353](https://attack.mitre.org/detectionstrategies/DET0353) Detection Strategy for Hidden User Accounts | 6 | 3 | 3 |  |  |  |  |  |  |  | 13 |
| T1564.003 Hidden Window | [DET0128](https://attack.mitre.org/detectionstrategies/DET0128) Detection Strategy for Hidden Windows | 13 | 3 | 3 |  |  |  |  |  |  |  | 14 |
| T1564.004 NTFS File Attributes | [DET0432](https://attack.mitre.org/detectionstrategies/DET0432) Detection Strategy for NTFS File Attribute Abuse (ADS/EAs) | 34 |  |  |  |  |  |  |  |  |  | 37 |
| T1564.005 Hidden File System | [DET0461](https://attack.mitre.org/detectionstrategies/DET0461) Detection Strategy for Hidden File System Abuse | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1564.006 Run Virtual Instance | [DET0321](https://attack.mitre.org/detectionstrategies/DET0321) Detection Strategy for Hidden Virtual Instance Execution | 6 | 2 | 3 | **0** |  |  |  |  |  |  | 6 |
| T1564.007 VBA Stomping | [DET0012](https://attack.mitre.org/detectionstrategies/DET0012) Detection Strategy for VBA Stomping | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1564.008 Email Hiding Rules | [DET0192](https://attack.mitre.org/detectionstrategies/DET0192) Detection Strategy for Email Hiding Rules | **0** | **0** | **0** |  |  |  |  |  | 2 |  | 5 |
| T1564.009 Resource Forking | [DET0584](https://attack.mitre.org/detectionstrategies/DET0584) Detection Strategy for Resource Forking on macOS |  |  | **0** |  |  |  |  |  |  |  | **0** |
| T1564.010 Process Argument Spoofing | [DET0045](https://attack.mitre.org/detectionstrategies/DET0045) Detection Strategy for Process Argument Spoofing on Windows | **0** |  |  |  |  |  |  |  |  |  | **0** |
| T1564.011 Ignore Process Interrupts | [DET0067](https://attack.mitre.org/detectionstrategies/DET0067) Detection Strategy for Ignore Process Interrupts | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1564.012 File/Path Exclusions | [DET0051](https://attack.mitre.org/detectionstrategies/DET0051) Detection Strategy for File/Path Exclusions | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1564.013 Bind Mounts | [DET0428](https://attack.mitre.org/detectionstrategies/DET0428) Detection Strategy for Bind Mounts on Linux |  | **0** |  |  |  |  |  |  |  |  | **0** |
| T1564.014 Extended Attributes | [DET0406](https://attack.mitre.org/detectionstrategies/DET0406) Detection Strategy for Extended Attributes Abuse |  | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1574 Hijack Execution Flow | [DET0218](https://attack.mitre.org/detectionstrategies/DET0218) Detection Strategy for Hijack Execution Flow across OS platforms. | 36 | 55 | 10 |  |  |  |  |  |  |  | 89 |
| T1574.001 DLL | [DET0201](https://attack.mitre.org/detectionstrategies/DET0201) Detection Strategy for Hijack Execution Flow for DLLs | 114 |  |  |  |  |  |  |  |  |  | 115 |
| T1574.004 Dylib Hijacking | [DET0152](https://attack.mitre.org/detectionstrategies/DET0152) Detection Strategy for Hijack Execution Flow: Dylib Hijacking |  |  | **0** |  |  |  |  |  |  |  | **0** |
| T1574.005 Executable Installer File Permissions Weakness | [DET0038](https://attack.mitre.org/detectionstrategies/DET0038) Detection Strategy for Hijack Execution Flow using Executable Installer File Permissions Weakness | 2 |  |  |  |  |  |  |  |  |  | 2 |
| T1574.006 Dynamic Linker Hijacking | [DET0435](https://attack.mitre.org/detectionstrategies/DET0435) Detection Strategy for Hijack Execution Flow: Dynamic Linker Hijacking |  | 25 | 7 |  |  |  |  |  |  |  | 28 |
| T1574.007 Path Interception by PATH Environment Variable | [DET0004](https://attack.mitre.org/detectionstrategies/DET0004) Detection Strategy for Hijack Execution Flow using Path Interception by PATH Environment Variable. | 5 | 5 | 3 |  |  |  |  |  |  |  | 9 |
| T1574.008 Path Interception by Search Order Hijacking | [DET0564](https://attack.mitre.org/detectionstrategies/DET0564) Detection Strategy for Hijack Execution Flow using Path Interception by Search Order Hijacking | 3 |  |  |  |  |  |  |  |  |  | 3 |
| T1574.009 Path Interception by Unquoted Path | [DET0064](https://attack.mitre.org/detectionstrategies/DET0064) Detection Strategy for Hijack Execution Flow through Path Interception by Unquoted Path | 2 |  |  |  |  |  |  |  |  |  | 2 |
| T1574.010 Services File Permissions Weakness | [DET0436](https://attack.mitre.org/detectionstrategies/DET0436) Detection Strategy for Hijack Execution Flow through Services File Permissions Weakness. | 2 |  |  |  |  |  |  |  |  |  | 2 |
| T1574.011 Services Registry Permissions Weakness | [DET0427](https://attack.mitre.org/detectionstrategies/DET0427) Detection Strategy for Hijack Execution Flow through Service Registry Premission Weakness. | 17 |  |  |  |  |  |  |  |  |  | 17 |
| T1574.012 COR_PROFILER | [DET0479](https://attack.mitre.org/detectionstrategies/DET0479) Detection Strategy for Hijack Execution Flow using the Windows COR_PROFILER. | 2 |  |  |  |  |  |  |  |  |  | 2 |
| T1574.013 KernelCallbackTable | [DET0577](https://attack.mitre.org/detectionstrategies/DET0577) Detection Strategy for Hijack Execution Flow through the KernelCallbackTable on Windows. | **0** |  |  |  |  |  |  |  |  |  | 2 |
| T1574.014 AppDomainManager | [DET0517](https://attack.mitre.org/detectionstrategies/DET0517) Detection Strategy for Hijack Execution Flow through the AppDomainManager on Windows. | 1 |  |  |  |  |  |  |  |  |  | 1 |
| T1612 Build Image on Host | [DET0459](https://attack.mitre.org/detectionstrategies/DET0459) Detection Strategy for Build Image on Host |  |  |  |  |  | 2 |  |  |  |  | 2 |
| T1620 Reflective Code Loading | [DET0300](https://attack.mitre.org/detectionstrategies/DET0300) Detection Strategy for Reflective Code Loading | 9 | 10 | 4 |  |  |  |  |  |  |  | 17 |
| T1622 Debugger Evasion | [DET0371](https://attack.mitre.org/detectionstrategies/DET0371) Detection Strategy for Debugger Evasion (T1622) | 1 | **0** | **0** |  |  |  |  |  |  |  | 2 |
| T1678 Delay Execution | [DET0372](https://attack.mitre.org/detectionstrategies/DET0372) Multi-Platform Detection Strategy for T1678 - Delay Execution | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1679 Selective Exclusion | [DET0897](https://attack.mitre.org/detectionstrategies/DET0897) Detection of Selective Exclusion | **0** |  |  |  |  |  |  |  |  |  | **0** |
| T1684 Social Engineering | [DET0899](https://attack.mitre.org/detectionstrategies/DET0899) Detect Social Engineering | **0** | **0** | **0** |  |  |  |  | **0** | **0** |  | **0** |
| T1684.001 Impersonation | [DET0286](https://attack.mitre.org/detectionstrategies/DET0286) Detection Strategy for Impersonation | **0** | **0** | **0** |  |  |  |  | **0** | **0** |  | **0** |
| T1684.002 Email Spoofing | [DET0431](https://attack.mitre.org/detectionstrategies/DET0431) Detection Strategy for Email Spoofing | **0** | **0** | **0** |  |  |  |  |  | **0** |  | **0** |
| T1696 Anti-Automation Evasion | [DET0939](https://attack.mitre.org/detectionstrategies/DET0939) Detection of Anti-Automation Evasion |  |  |  |  |  |  |  | **0** |  |  | **0** |
| T1696.001 Automate CAPTCHA Completion | [DET0937](https://attack.mitre.org/detectionstrategies/DET0937) Detection of Automated CAPTCHA |  |  |  |  |  |  |  | **0** |  |  | **0** |
| T1696.002 Avoid CAPTCHA | [DET0938](https://attack.mitre.org/detectionstrategies/DET0938) Detection of Avoid CAPTCHA |  |  |  |  |  |  |  | **0** |  |  | **0** |

## Gaps

### Strategies without any rule

- [DET0091](https://attack.mitre.org/detectionstrategies/DET0091) Detection Strategy for Dynamic API Resolution via Hash-Based Function Lookups (T1027.007)
- [DET0019](https://attack.mitre.org/detectionstrategies/DET0019) Detection Strategy for Stripped Payloads Across Platforms (T1027.008)
- [DET0405](https://attack.mitre.org/detectionstrategies/DET0405) Detection Strategy for LNK Icon Smuggling (T1027.012)
- [DET0324](https://attack.mitre.org/detectionstrategies/DET0324) Detection Strategy for Polymorphic Code Mutation and Execution (T1027.014)
- [DET0322](https://attack.mitre.org/detectionstrategies/DET0322) Detection Strategy for Junk Code Obfuscation with Suspicious Execution Patterns (T1027.016)
- [DET0510](https://attack.mitre.org/detectionstrategies/DET0510) Detection Strategy for SVG Smuggling with Script Execution and Delivery Behavior (T1027.017)
- [DET0920](https://attack.mitre.org/detectionstrategies/DET0920) Detection Strategy for Invisible Unicode (T1027.018)
- [DET0164](https://attack.mitre.org/detectionstrategies/DET0164) Detection Strategy for Overwritten Process Arguments Masquerading (T1036.011)
- [DET0898](https://attack.mitre.org/detectionstrategies/DET0898) Detection of Spoofed User-Agent (T1036.012)
- [DET0467](https://attack.mitre.org/detectionstrategies/DET0467) Detection Strategy for TLS Callback Injection via PE Memory Modification and Hollowing (T1055.005)
- [DET0448](https://attack.mitre.org/detectionstrategies/DET0448) Detection Strategy for VDSO Hijacking on Linux (T1055.014)
- [DET0331](https://attack.mitre.org/detectionstrategies/DET0331) Detection Strategy for ListPlanting Injection on Windows (T1055.015)
- [DET0049](https://attack.mitre.org/detectionstrategies/DET0049) Behavioral Detection of Network History and Configuration Tampering (T1070.007)
- [DET0439](https://attack.mitre.org/detectionstrategies/DET0439) Detection of Malware Relocation via Suspicious File Movement (T1070.010)
- [DET0191](https://attack.mitre.org/detectionstrategies/DET0191) Behavior-chain detection strategy for T1127.002 Trusted Developer Utilities Proxy Execution: ClickOnce (Windows) (T1127.002)
- [DET0585](https://attack.mitre.org/detectionstrategies/DET0585) Behavior-chain detection strategy for T1127.003 Trusted Developer Utilities Proxy Execution: JamPlus (Windows) (T1127.003)
- [DET0162](https://attack.mitre.org/detectionstrategies/DET0162) Socket-filter trigger → on-host raw-socket activity → reverse connection (T1205.002) (T1205.002)
- [DET0440](https://attack.mitre.org/detectionstrategies/DET0440) Detecting PowerShell Execution via SyncAppvPublishingServer.vbs Proxy Abuse (T1216.002)
- [DET0025](https://attack.mitre.org/detectionstrategies/DET0025) Detecting Electron Application Abuse for Proxy Execution (T1218.015)
- [DET0474](https://attack.mitre.org/detectionstrategies/DET0474) Environmental Keying Discovery-to-Decryption Behavioral Chain Detection Strategy (T1480.001)
- [DET0132](https://attack.mitre.org/detectionstrategies/DET0132) Detection of Mutex-Based Execution Guardrails Across Platforms (T1480.002)
- [DET0420](https://attack.mitre.org/detectionstrategies/DET0420) Detect User Activity Based Sandbox Evasion via Input & Artifact Probing (T1497.002)
- [DET0323](https://attack.mitre.org/detectionstrategies/DET0323) Detection Strategy for T1542.002 Pre-OS Boot: Component Firmware (T1542.002)
- [DET0175](https://attack.mitre.org/detectionstrategies/DET0175) Detection Strategy for T1542.004 Pre-OS Boot: ROMMONkit (T1542.004)
- [DET0461](https://attack.mitre.org/detectionstrategies/DET0461) Detection Strategy for Hidden File System Abuse (T1564.005)
- [DET0012](https://attack.mitre.org/detectionstrategies/DET0012) Detection Strategy for VBA Stomping (T1564.007)
- [DET0584](https://attack.mitre.org/detectionstrategies/DET0584) Detection Strategy for Resource Forking on macOS (T1564.009)
- [DET0045](https://attack.mitre.org/detectionstrategies/DET0045) Detection Strategy for Process Argument Spoofing on Windows (T1564.010)
- [DET0067](https://attack.mitre.org/detectionstrategies/DET0067) Detection Strategy for Ignore Process Interrupts (T1564.011)
- [DET0051](https://attack.mitre.org/detectionstrategies/DET0051) Detection Strategy for File/Path Exclusions (T1564.012)
- [DET0428](https://attack.mitre.org/detectionstrategies/DET0428) Detection Strategy for Bind Mounts on Linux (T1564.013)
- [DET0406](https://attack.mitre.org/detectionstrategies/DET0406) Detection Strategy for Extended Attributes Abuse (T1564.014)
- [DET0152](https://attack.mitre.org/detectionstrategies/DET0152) Detection Strategy for Hijack Execution Flow: Dylib Hijacking (T1574.004)
- [DET0372](https://attack.mitre.org/detectionstrategies/DET0372) Multi-Platform Detection Strategy for T1678 - Delay Execution (T1678)
- [DET0897](https://attack.mitre.org/detectionstrategies/DET0897) Detection of Selective Exclusion (T1679)
- [DET0899](https://attack.mitre.org/detectionstrategies/DET0899) Detect Social Engineering (T1684)
- [DET0286](https://attack.mitre.org/detectionstrategies/DET0286) Detection Strategy for Impersonation (T1684.001)
- [DET0431](https://attack.mitre.org/detectionstrategies/DET0431) Detection Strategy for Email Spoofing (T1684.002)
- [DET0939](https://attack.mitre.org/detectionstrategies/DET0939) Detection of Anti-Automation Evasion (T1696)
- [DET0937](https://attack.mitre.org/detectionstrategies/DET0937) Detection of Automated CAPTCHA (T1696.001)
- [DET0938](https://attack.mitre.org/detectionstrategies/DET0938) Detection of Avoid CAPTCHA (T1696.002)

### Platforms without a rule, for strategies that have rules

- [DET0426](https://attack.mitre.org/detectionstrategies/DET0426) T1006: Network Devices (AN1194)
- [DET0378](https://attack.mitre.org/detectionstrategies/DET0378) T1027: ESXi (AN1068)
- [DET0023](https://attack.mitre.org/detectionstrategies/DET0023) T1027.002: macOS (AN0068)
- [DET0119](https://attack.mitre.org/detectionstrategies/DET0119) T1027.003: macOS (AN0333)
- [DET0189](https://attack.mitre.org/detectionstrategies/DET0189) T1027.005: macOS (AN0542)
- [DET0214](https://attack.mitre.org/detectionstrategies/DET0214) T1027.009: Linux (AN0600), macOS (AN0601)
- [DET0344](https://attack.mitre.org/detectionstrategies/DET0344) T1027.011: Windows (AN0973)
- [DET0281](https://attack.mitre.org/detectionstrategies/DET0281) T1027.015: macOS (AN0784)
- [DET0127](https://attack.mitre.org/detectionstrategies/DET0127) T1036: ESXi (AN0359)
- [DET0031](https://attack.mitre.org/detectionstrategies/DET0031) T1036.001: macOS (AN0090)
- [DET0347](https://attack.mitre.org/detectionstrategies/DET0347) T1036.005: ESXi (AN0987)
- [DET0383](https://attack.mitre.org/detectionstrategies/DET0383) T1036.010: Identity Provider (AN1079), Containers (AN1080)
- [DET0184](https://attack.mitre.org/detectionstrategies/DET0184) T1070: ESXi (AN0524)
- [DET0165](https://attack.mitre.org/detectionstrategies/DET0165) T1070.003: ESXi (AN0470)
- [DET0140](https://attack.mitre.org/detectionstrategies/DET0140) T1070.004: ESXi (AN0395)
- [DET0591](https://attack.mitre.org/detectionstrategies/DET0591) T1070.006: ESXi (AN1629)
- [DET0266](https://attack.mitre.org/detectionstrategies/DET0266) T1070.008: Windows (AN0737), Linux (AN0738), macOS (AN0739)
- [DET0040](https://attack.mitre.org/detectionstrategies/DET0040) T1070.009: Windows (AN0113), Linux (AN0114), macOS (AN0115), ESXi (AN0116)
- [DET0465](https://attack.mitre.org/detectionstrategies/DET0465) T1078.001: Identity Provider (AN1285), ESXi (AN1286), Network Devices (AN1287)
- [DET0210](https://attack.mitre.org/detectionstrategies/DET0210) T1078.002: Linux (AN0591), macOS (AN0592), ESXi (AN0593)
- [DET0524](https://attack.mitre.org/detectionstrategies/DET0524) T1205: Windows (AN1448), macOS (AN1450), Network Devices (AN1451)
- [DET0302](https://attack.mitre.org/detectionstrategies/DET0302) T1205.001: Windows (AN0842), macOS (AN0844), Network Devices (AN0845)
- [DET0595](https://attack.mitre.org/detectionstrategies/DET0595) T1211: SaaS (AN1637)
- [DET0566](https://attack.mitre.org/detectionstrategies/DET0566) T1221: Windows (AN1564)
- [DET0562](https://attack.mitre.org/detectionstrategies/DET0562) T1480: ESXi (AN1554)
- [DET0278](https://attack.mitre.org/detectionstrategies/DET0278) T1542: Network Devices (AN0777)
- [DET0099](https://attack.mitre.org/detectionstrategies/DET0099) T1542.001: Network Devices (AN0276)
- [DET0502](https://attack.mitre.org/detectionstrategies/DET0502) T1564: ESXi (AN1387)
- [DET0321](https://attack.mitre.org/detectionstrategies/DET0321) T1564.006: ESXi (AN0912)
- [DET0192](https://attack.mitre.org/detectionstrategies/DET0192) T1564.008: Windows (AN0551), macOS (AN0552), Linux (AN0553)
- [DET0577](https://attack.mitre.org/detectionstrategies/DET0577) T1574.013: Windows (AN1593)
- [DET0371](https://attack.mitre.org/detectionstrategies/DET0371) T1622: Linux (AN1046), macOS (AN1047)

## How rules were mapped

See `scripts/attack_mapping.py` for the method and the log source table.

| Mapping basis | Rules |
|---|---|
| platform+data component | 2160 |
| platform | 269 |
| data component | 22 |
| technique only | 446 |
| no strategy | 286 |

- *platform+data component*: the rule's OS and log source match the analytic.
- *platform*: the OS matches, but the log source is not one the analytic lists.
- *data component*: a network sensor (proxy, DNS, flow, ...) whose data the analytic uses.
- *technique only*: the platform could not be tied to an analytic (e.g. cloud/SaaS or no OS given); the rule counts for the strategy only.
- *no strategy*: the rule has no technique ID.
