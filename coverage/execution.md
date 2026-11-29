# Detection coverage: Execution (TA0002)

Built from `MITRE ATT&CK Detection Rules - Execution.csv` and MITRE ATT&CK Enterprise v20.1 by `scripts/coverage.py`. Refreshed together with the rules CSV.

- Detection strategies with at least one rule: **56 of 66**
- Analytics (strategy x platform) with at least one rule: **101 of 127**
- Rules that map to a Execution strategy: 2079 of 2252

## Per platform

| Platform | Analytics with rules | Gaps |
|---|---|---|
| Windows | 39 of 44 | 5 |
| Linux | 25 of 27 | 2 |
| macOS | 23 of 28 | 5 |
| ESXi | 0 of 7 | 7 |
| Network Devices | 3 of 5 | 2 |
| Containers | 5 of 6 | 1 |
| IaaS | 4 of 4 | 0 |
| SaaS | 2 of 5 | 3 |
| Office Suite | 0 of 1 | 1 |

## Matrix

Number of rules per analytic. **0** is a gap; a blank cell means ATT&CK has no analytic for that platform. The Strategy column counts every rule for the technique, also rules that could not be tied to a platform. Rules from network sensors (proxy, DNS, flow, web/WAF logs) count for every platform whose analytic uses that data, so those columns can be high for network-observable techniques.

| Technique | Detection strategy | Windows | Linux | macOS | ESXi | Network Devices | Containers | IaaS | SaaS | Office Suite | Strategy |
|---|---|---|---|---|---|---|---|---|---|---|---|
| T1047 Windows Management Instrumentation | [DET0364](https://attack.mitre.org/detectionstrategies/DET0364) Behavioral Detection Strategy for WMI Execution Abuse on Windows | 102 |  |  |  |  |  |  |  |  | 112 |
| T1053 Scheduled Task/Job | [DET0094](https://attack.mitre.org/detectionstrategies/DET0094) Cross-Platform Behavioral Detection of Scheduled Task/Job Abuse | 41 | 22 | 11 | **0** |  | 6 |  |  |  | 71 |
| T1053.002 At | [DET0333](https://attack.mitre.org/detectionstrategies/DET0333) Cross-Platform Detection of Scheduled Task/Job Abuse via `at` Utility | 7 | 10 | 4 |  |  |  |  |  |  | 18 |
| T1053.003 Cron | [DET0290](https://attack.mitre.org/detectionstrategies/DET0290) Cross-Platform Detection of Cron Job Abuse for Persistence and Execution |  | 22 | 4 | **0** |  |  |  |  |  | 35 |
| T1053.005 Scheduled Task | [DET0441](https://attack.mitre.org/detectionstrategies/DET0441) Detection of Suspicious Scheduled Task Creation and Execution on Windows | 87 |  |  |  |  |  |  |  |  | 92 |
| T1053.006 Systemd Timers | [DET0231](https://attack.mitre.org/detectionstrategies/DET0231) Behavioral Detection of Systemd Timer Abuse for Scheduled Execution |  | 6 |  |  |  |  |  |  |  | 6 |
| T1053.007 Container Orchestration Job | [DET0206](https://attack.mitre.org/detectionstrategies/DET0206) Detection of Malicious Kubernetes CronJob Scheduling |  |  |  |  |  | 4 |  |  |  | 5 |
| T1059 Command and Scripting Interpreter | [DET0516](https://attack.mitre.org/detectionstrategies/DET0516) Behavioral Detection of Command and Scripting Interpreter Abuse | 319 | 228 | 102 | **0** | 2 |  |  |  |  | 619 |
| T1059.001 PowerShell | [DET0455](https://attack.mitre.org/detectionstrategies/DET0455) Abuse of PowerShell for Arbitrary Execution | 415 |  |  |  |  |  |  |  |  | 460 |
| T1059.002 AppleScript | [DET0414](https://attack.mitre.org/detectionstrategies/DET0414) Detection of AppleScript-Based Execution on macOS |  |  | 32 |  |  |  |  |  |  | 32 |
| T1059.003 Windows Command Shell | [DET0202](https://attack.mitre.org/detectionstrategies/DET0202) Behavioral Detection of Windows Command Shell Execution | 129 |  |  |  |  |  |  |  |  | 157 |
| T1059.004 Unix Shell | [DET0384](https://attack.mitre.org/detectionstrategies/DET0384) Behavioral Detection of Unix Shell Execution |  | 176 | 41 | **0** | 3 |  |  |  |  | 229 |
| T1059.005 Visual Basic | [DET0076](https://attack.mitre.org/detectionstrategies/DET0076) Behavioral Detection of Visual Basic Execution (VBS/VBA/VBScript) | 57 | 8 | 9 |  |  |  |  |  |  | 64 |
| T1059.006 Python | [DET0063](https://attack.mitre.org/detectionstrategies/DET0063) Cross-Platform Behavioral Detection of Python Execution | 17 | 37 | 27 | **0** |  |  |  |  |  | 63 |
| T1059.007 JavaScript | [DET0264](https://attack.mitre.org/detectionstrategies/DET0264) Cross-Platform Detection of JavaScript Execution Abuse | 55 | 18 | 26 |  |  |  |  |  |  | 77 |
| T1059.008 Network Device CLI | [DET0142](https://attack.mitre.org/detectionstrategies/DET0142) Behavioral Detection of CLI Abuse on Network Devices |  |  |  |  | 2 |  |  |  |  | 2 |
| T1059.009 Cloud API | [DET0078](https://attack.mitre.org/detectionstrategies/DET0078) Behavioral Detection of Malicious Cloud API Scripting |  |  |  |  |  |  | 5 |  |  | 7 |
| T1059.010 AutoHotKey & AutoIT | [DET0332](https://attack.mitre.org/detectionstrategies/DET0332) Detection Strategy for AutoHotKey & AutoIT Abuse | 1 |  |  |  |  |  |  |  |  | 1 |
| T1059.011 Lua | [DET0101](https://attack.mitre.org/detectionstrategies/DET0101) Detection Strategy for Lua Scripting Abuse | 1 | 8 | 1 |  | **0** |  |  |  |  | 10 |
| T1059.012 Hypervisor CLI | [DET0558](https://attack.mitre.org/detectionstrategies/DET0558) Detection Strategy for ESXi Hypervisor CLI Abuse |  |  |  | **0** |  |  |  |  |  | 9 |
| T1059.013 Container CLI/API | [DET0083](https://attack.mitre.org/detectionstrategies/DET0083) Container CLI and API Abuse via Docker/Kubernetes (T1059.013) |  |  |  |  |  | **0** |  |  |  | 1 |
| T1072 Software Deployment Tools | [DET0223](https://attack.mitre.org/detectionstrategies/DET0223) Detection of Adversary Abuse of Software Deployment Tools | 10 | 2 | 2 |  | **0** |  |  | 7 |  | 25 |
| T1106 Native API | [DET0529](https://attack.mitre.org/detectionstrategies/DET0529) Behavioral Detection of Native API Invocation via Unusual DLL Loads and Direct Syscalls | 24 | 6 | 1 |  |  |  |  |  |  | 29 |
| T1127 Trusted Developer Utilities Proxy Execution | [DET0172](https://attack.mitre.org/detectionstrategies/DET0172) Behavior-chain, platform-aware detection strategy for T1127 Trusted Developer Utilities Proxy Execution (Windows) | 45 |  |  |  |  |  |  |  |  | 55 |
| T1127.001 MSBuild | [DET0556](https://attack.mitre.org/detectionstrategies/DET0556) Behavior-chain detection strategy for T1127.001 Trusted Developer Utilities Proxy Execution: MSBuild (Windows) | 19 |  |  |  |  |  |  |  |  | 21 |
| T1127.002 ClickOnce | [DET0191](https://attack.mitre.org/detectionstrategies/DET0191) Behavior-chain detection strategy for T1127.002 Trusted Developer Utilities Proxy Execution: ClickOnce (Windows) | **0** |  |  |  |  |  |  |  |  | **0** |
| T1127.003 JamPlus | [DET0585](https://attack.mitre.org/detectionstrategies/DET0585) Behavior-chain detection strategy for T1127.003 Trusted Developer Utilities Proxy Execution: JamPlus (Windows) | **0** |  |  |  |  |  |  |  |  | **0** |
| T1129 Shared Modules | [DET0018](https://attack.mitre.org/detectionstrategies/DET0018) Behavior-chain, platform-aware detection strategy for T1129 Shared Modules | 13 | 7 | 7 |  |  |  |  |  |  | 15 |
| T1197 BITS Jobs | [DET0098](https://attack.mitre.org/detectionstrategies/DET0098) Detect abuse of Windows BITS Jobs for download, execution and persistence | 29 |  |  |  |  |  |  |  |  | 31 |
| T1203 Exploitation for Client Execution | [DET0287](https://attack.mitre.org/detectionstrategies/DET0287) Exploitation for Client Execution – cross-platform behavior chain (browser/Office/3rd-party apps) | 43 | 34 | 23 |  |  |  |  |  |  | 72 |
| T1204 User Execution | [DET0478](https://attack.mitre.org/detectionstrategies/DET0478) User Execution – multi-surface behavior chain (documents/links → helper/unpacker → LOLBIN/child → egress) | 77 | 40 | 37 |  |  | 26 | 25 |  |  | 115 |
| T1204.001 Malicious Link | [DET0066](https://attack.mitre.org/detectionstrategies/DET0066) User Execution – Malicious Link (click → suspicious egress → download/write → follow-on activity) | 9 | 5 | 4 |  |  |  |  |  |  | 15 |
| T1204.002 Malicious File | [DET0294](https://attack.mitre.org/detectionstrategies/DET0294) User Execution – Malicious File via download/open → spawn chain (T1204.002) | 102 | 36 | 31 |  |  |  |  |  |  | 141 |
| T1204.003 Malicious Image | [DET0248](https://attack.mitre.org/detectionstrategies/DET0248) User Execution – Malicious Image (containers & IaaS) – pull/run → start → anomalous behavior (T1204.003) | 9 | 9 |  |  |  |  |  |  |  | 10 |
| T1204.004 Malicious Copy and Paste | [DET0340](https://attack.mitre.org/detectionstrategies/DET0340) User Execution – Malicious Copy & Paste (browser/email → shell with obfuscated one-liner) – T1204.004 | 11 | 1 | **0** |  |  |  |  |  |  | 12 |
| T1204.005 Malicious Library | [DET0252](https://attack.mitre.org/detectionstrategies/DET0252) User-Initiated Malicious Library Installation via Package Manager (T1204.005) | **0** | 1 | 1 |  |  |  |  |  |  | 1 |
| T1559 Inter-Process Communication | [DET0493](https://attack.mitre.org/detectionstrategies/DET0493) Detect Abuse of Inter-Process Communication (T1559) | 12 | 7 | **0** |  |  |  |  |  |  | 19 |
| T1559.001 Component Object Model | [DET0224](https://attack.mitre.org/detectionstrategies/DET0224) Detect Abuse of Component Object Model (T1559.001) | 16 |  |  |  |  |  |  |  |  | 16 |
| T1559.002 Dynamic Data Exchange | [DET0504](https://attack.mitre.org/detectionstrategies/DET0504) Detect Abuse of Dynamic Data Exchange (T1559.002) | 1 |  |  |  |  |  |  |  |  | 1 |
| T1559.003 XPC Services | [DET0335](https://attack.mitre.org/detectionstrategies/DET0335) Detect Abuse of XPC Services (T1559.003) |  |  | **0** |  |  |  |  |  |  | **0** |
| T1569 System Services | [DET0279](https://attack.mitre.org/detectionstrategies/DET0279) Detection Strategy for System Services across OS platforms. | 15 | 1 | 1 |  |  |  |  |  |  | 17 |
| T1569.001 Launchctl | [DET0265](https://attack.mitre.org/detectionstrategies/DET0265) Detection Strategy for System Services: Launchctl |  |  | 2 |  |  |  |  |  |  | 2 |
| T1569.002 Service Execution | [DET0421](https://attack.mitre.org/detectionstrategies/DET0421) Detection Strategy for System Services Service Execution | 76 |  |  |  |  |  |  |  |  | 82 |
| T1569.003 Systemctl | [DET0073](https://attack.mitre.org/detectionstrategies/DET0073) Detection Strategy for System Services: Systemctl |  | **0** |  |  |  |  |  |  |  | **0** |
| T1574 Hijack Execution Flow | [DET0218](https://attack.mitre.org/detectionstrategies/DET0218) Detection Strategy for Hijack Execution Flow across OS platforms. | 37 | 56 | 11 |  |  |  |  |  |  | 90 |
| T1574.001 DLL | [DET0201](https://attack.mitre.org/detectionstrategies/DET0201) Detection Strategy for Hijack Execution Flow for DLLs | 109 |  |  |  |  |  |  |  |  | 110 |
| T1574.004 Dylib Hijacking | [DET0152](https://attack.mitre.org/detectionstrategies/DET0152) Detection Strategy for Hijack Execution Flow: Dylib Hijacking |  |  | **0** |  |  |  |  |  |  | **0** |
| T1574.005 Executable Installer File Permissions Weakness | [DET0038](https://attack.mitre.org/detectionstrategies/DET0038) Detection Strategy for Hijack Execution Flow using Executable Installer File Permissions Weakness | 2 |  |  |  |  |  |  |  |  | 2 |
| T1574.006 Dynamic Linker Hijacking | [DET0435](https://attack.mitre.org/detectionstrategies/DET0435) Detection Strategy for Hijack Execution Flow: Dynamic Linker Hijacking |  | 25 | 7 |  |  |  |  |  |  | 28 |
| T1574.007 Path Interception by PATH Environment Variable | [DET0004](https://attack.mitre.org/detectionstrategies/DET0004) Detection Strategy for Hijack Execution Flow using Path Interception by PATH Environment Variable. | 5 | 5 | 3 |  |  |  |  |  |  | 9 |
| T1574.008 Path Interception by Search Order Hijacking | [DET0564](https://attack.mitre.org/detectionstrategies/DET0564) Detection Strategy for Hijack Execution Flow using Path Interception by Search Order Hijacking | 3 |  |  |  |  |  |  |  |  | 3 |
| T1574.009 Path Interception by Unquoted Path | [DET0064](https://attack.mitre.org/detectionstrategies/DET0064) Detection Strategy for Hijack Execution Flow through Path Interception by Unquoted Path | 2 |  |  |  |  |  |  |  |  | 2 |
| T1574.010 Services File Permissions Weakness | [DET0436](https://attack.mitre.org/detectionstrategies/DET0436) Detection Strategy for Hijack Execution Flow through Services File Permissions Weakness. | 2 |  |  |  |  |  |  |  |  | 2 |
| T1574.011 Services Registry Permissions Weakness | [DET0427](https://attack.mitre.org/detectionstrategies/DET0427) Detection Strategy for Hijack Execution Flow through Service Registry Premission Weakness. | 17 |  |  |  |  |  |  |  |  | 17 |
| T1574.012 COR_PROFILER | [DET0479](https://attack.mitre.org/detectionstrategies/DET0479) Detection Strategy for Hijack Execution Flow using the Windows COR_PROFILER. | 2 |  |  |  |  |  |  |  |  | 2 |
| T1574.013 KernelCallbackTable | [DET0577](https://attack.mitre.org/detectionstrategies/DET0577) Detection Strategy for Hijack Execution Flow through the KernelCallbackTable on Windows. | **0** |  |  |  |  |  |  |  |  | 2 |
| T1574.014 AppDomainManager | [DET0517](https://attack.mitre.org/detectionstrategies/DET0517) Detection Strategy for Hijack Execution Flow through the AppDomainManager on Windows. | 1 |  |  |  |  |  |  |  |  | 1 |
| T1609 Container Administration Command | [DET0065](https://attack.mitre.org/detectionstrategies/DET0065) Detection Strategy for Container Administration Command Abuse |  |  |  |  |  | 43 |  |  |  | 46 |
| T1610 Deploy Container | [DET0249](https://attack.mitre.org/detectionstrategies/DET0249) Behavior-chain detection for T1610 Deploy Container across Docker & Kubernetes control/node planes |  |  |  |  |  | 36 |  |  |  | 48 |
| T1648 Serverless Execution | [DET0374](https://attack.mitre.org/detectionstrategies/DET0374) Detection Strategy for Serverless Execution (T1648) |  |  |  |  |  |  | 12 | 3 | **0** | 12 |
| T1651 Cloud Administration Command | [DET0545](https://attack.mitre.org/detectionstrategies/DET0545) Detection Strategy for Cloud Administration Command |  |  |  |  |  |  | 16 |  |  | 17 |
| T1674 Input Injection | [DET0568](https://attack.mitre.org/detectionstrategies/DET0568) Detection Strategy for Input Injection | **0** | **0** | **0** |  |  |  |  |  |  | **0** |
| T1675 ESXi Administration Command | [DET0232](https://attack.mitre.org/detectionstrategies/DET0232) Detection Strategy for ESXi Administration Command |  |  |  | **0** |  |  |  |  |  | **0** |
| T1677 Poisoned Pipeline Execution | [DET0533](https://attack.mitre.org/detectionstrategies/DET0533) Detection Strategy for Poisoned Pipeline Execution via SaaS CI/CD Workflows |  |  |  |  |  |  |  | **0** |  | **0** |
| T1698 Indirect Prompt Injection | [DET0942](https://attack.mitre.org/detectionstrategies/DET0942) Retrieved Instruction with Unauthorized Agent Action |  |  |  |  |  |  |  | **0** |  | **0** |
| T1699 Direct Prompt Injection | [DET0941](https://attack.mitre.org/detectionstrategies/DET0941) Instruction Override with Unauthorized AI Activity |  |  |  |  |  |  |  | **0** |  | **0** |

## Gaps

### Strategies without any rule

- [DET0191](https://attack.mitre.org/detectionstrategies/DET0191) Behavior-chain detection strategy for T1127.002 Trusted Developer Utilities Proxy Execution: ClickOnce (Windows) (T1127.002)
- [DET0585](https://attack.mitre.org/detectionstrategies/DET0585) Behavior-chain detection strategy for T1127.003 Trusted Developer Utilities Proxy Execution: JamPlus (Windows) (T1127.003)
- [DET0335](https://attack.mitre.org/detectionstrategies/DET0335) Detect Abuse of XPC Services (T1559.003) (T1559.003)
- [DET0073](https://attack.mitre.org/detectionstrategies/DET0073) Detection Strategy for System Services: Systemctl (T1569.003)
- [DET0152](https://attack.mitre.org/detectionstrategies/DET0152) Detection Strategy for Hijack Execution Flow: Dylib Hijacking (T1574.004)
- [DET0568](https://attack.mitre.org/detectionstrategies/DET0568) Detection Strategy for Input Injection (T1674)
- [DET0232](https://attack.mitre.org/detectionstrategies/DET0232) Detection Strategy for ESXi Administration Command (T1675)
- [DET0533](https://attack.mitre.org/detectionstrategies/DET0533) Detection Strategy for Poisoned Pipeline Execution via SaaS CI/CD Workflows (T1677)
- [DET0942](https://attack.mitre.org/detectionstrategies/DET0942) Retrieved Instruction with Unauthorized Agent Action (T1698)
- [DET0941](https://attack.mitre.org/detectionstrategies/DET0941) Instruction Override with Unauthorized AI Activity (T1699)

### Platforms without a rule, for strategies that have rules

- [DET0094](https://attack.mitre.org/detectionstrategies/DET0094) T1053: ESXi (AN0262)
- [DET0290](https://attack.mitre.org/detectionstrategies/DET0290) T1053.003: ESXi (AN0807)
- [DET0516](https://attack.mitre.org/detectionstrategies/DET0516) T1059: ESXi (AN1431)
- [DET0384](https://attack.mitre.org/detectionstrategies/DET0384) T1059.004: ESXi (AN1083)
- [DET0063](https://attack.mitre.org/detectionstrategies/DET0063) T1059.006: ESXi (AN0175)
- [DET0101](https://attack.mitre.org/detectionstrategies/DET0101) T1059.011: Network Devices (AN0281)
- [DET0558](https://attack.mitre.org/detectionstrategies/DET0558) T1059.012: ESXi (AN1537)
- [DET0083](https://attack.mitre.org/detectionstrategies/DET0083) T1059.013: Containers (AN0233)
- [DET0223](https://attack.mitre.org/detectionstrategies/DET0223) T1072: Network Devices (AN0627)
- [DET0340](https://attack.mitre.org/detectionstrategies/DET0340) T1204.004: macOS (AN0964)
- [DET0252](https://attack.mitre.org/detectionstrategies/DET0252) T1204.005: Windows (AN0699)
- [DET0493](https://attack.mitre.org/detectionstrategies/DET0493) T1559: macOS (AN1359)
- [DET0577](https://attack.mitre.org/detectionstrategies/DET0577) T1574.013: Windows (AN1593)
- [DET0374](https://attack.mitre.org/detectionstrategies/DET0374) T1648: Office Suite (AN1054)

## How rules were mapped

See `scripts/attack_mapping.py` for the method and the log source table.

| Mapping basis | Rules |
|---|---|
| platform+data component | 1639 |
| platform | 211 |
| data component | 76 |
| technique only | 236 |
| no strategy | 90 |

- *platform+data component*: the rule's OS and log source match the analytic.
- *platform*: the OS matches, but the log source is not one the analytic lists.
- *data component*: a network sensor (proxy, DNS, flow, ...) whose data the analytic uses.
- *technique only*: the platform could not be tied to an analytic (e.g. cloud/SaaS or no OS given); the rule counts for the strategy only.
- *no strategy*: the rule has no technique ID.
