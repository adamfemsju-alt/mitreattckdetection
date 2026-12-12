# Detection coverage: Privilege Escalation (TA0004)

Built from `MITRE ATT&CK Detection Rules - Privilege Escalation.csv` and MITRE ATT&CK Enterprise v20.1 by `scripts/coverage.py`. Refreshed together with the rules CSV.

- Detection strategies with at least one rule: **90 of 96**
- Analytics (strategy x platform) with at least one rule: **150 of 177**
- Rules that map to a Privilege Escalation strategy: 2417 of 2594

## Per platform

| Platform | Analytics with rules | Gaps |
|---|---|---|
| Windows | 57 of 63 | 6 |
| Linux | 31 of 33 | 2 |
| macOS | 30 of 33 | 3 |
| ESXi | 0 of 9 | 9 |
| Network Devices | 0 of 4 | 4 |
| Containers | 8 of 8 | 0 |
| IaaS | 7 of 7 | 0 |
| SaaS | 4 of 4 | 0 |
| Office Suite | 3 of 5 | 2 |
| Identity Provider | 10 of 11 | 1 |

## Matrix

Number of rules per analytic. **0** is a gap; a blank cell means ATT&CK has no analytic for that platform. The Strategy column counts every rule for the technique, also rules that could not be tied to a platform. Rules from network sensors (proxy, DNS, flow, web/WAF logs) count for every platform whose analytic uses that data, so those columns can be high for network-observable techniques.

| Technique | Detection strategy | Windows | Linux | macOS | ESXi | Network Devices | Containers | IaaS | SaaS | Office Suite | Identity Provider | Strategy |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| T1037 Boot or Logon Initialization Scripts | [DET0112](https://attack.mitre.org/detectionstrategies/DET0112) Boot or Logon Initialization Scripts Detection Strategy | 6 | 22 | 5 | **0** | **0** |  |  |  |  |  | 33 |
| T1037.001 Logon Script (Windows) | [DET0072](https://attack.mitre.org/detectionstrategies/DET0072) Detect Logon Script Modifications and Execution | 7 |  |  |  |  |  |  |  |  |  | 9 |
| T1037.002 Login Hook | [DET0244](https://attack.mitre.org/detectionstrategies/DET0244) Detection Strategy for Login Hook Persistence on macOS |  |  | 3 |  |  |  |  |  |  |  | 3 |
| T1037.003 Network Logon Script | [DET0367](https://attack.mitre.org/detectionstrategies/DET0367) Detect Network Logon Script Abuse via Multi-Event Correlation on Windows | **0** |  |  |  |  |  |  |  |  |  | **0** |
| T1037.004 RC Scripts | [DET0237](https://attack.mitre.org/detectionstrategies/DET0237) Detection Strategy for Boot or Logon Initialization Scripts: RC Scripts |  | 13 | 2 | **0** | **0** |  |  |  |  |  | 15 |
| T1037.005 Startup Items | [DET0429](https://attack.mitre.org/detectionstrategies/DET0429) Detect Modification of macOS Startup Items |  |  | 3 |  |  |  |  |  |  |  | 3 |
| T1053 Scheduled Task/Job | [DET0094](https://attack.mitre.org/detectionstrategies/DET0094) Cross-Platform Behavioral Detection of Scheduled Task/Job Abuse | 41 | 23 | 11 | **0** |  | 6 |  |  |  |  | 72 |
| T1053.002 At | [DET0333](https://attack.mitre.org/detectionstrategies/DET0333) Cross-Platform Detection of Scheduled Task/Job Abuse via `at` Utility | 7 | 10 | 4 |  |  |  |  |  |  |  | 18 |
| T1053.003 Cron | [DET0290](https://attack.mitre.org/detectionstrategies/DET0290) Cross-Platform Detection of Cron Job Abuse for Persistence and Execution |  | 25 | 4 | **0** |  |  |  |  |  |  | 38 |
| T1053.005 Scheduled Task | [DET0441](https://attack.mitre.org/detectionstrategies/DET0441) Detection of Suspicious Scheduled Task Creation and Execution on Windows | 97 |  |  |  |  |  |  |  |  |  | 102 |
| T1053.006 Systemd Timers | [DET0231](https://attack.mitre.org/detectionstrategies/DET0231) Behavioral Detection of Systemd Timer Abuse for Scheduled Execution |  | 6 |  |  |  |  |  |  |  |  | 6 |
| T1053.007 Container Orchestration Job | [DET0206](https://attack.mitre.org/detectionstrategies/DET0206) Detection of Malicious Kubernetes CronJob Scheduling |  |  |  |  |  | 4 |  |  |  |  | 5 |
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
| T1068 Exploitation for Privilege Escalation | [DET0514](https://attack.mitre.org/detectionstrategies/DET0514) Detection Strategy for Exploitation for Privilege Escalation | 94 | 92 | 56 |  |  | 1 |  |  |  |  | 156 |
| T1078 Valid Accounts | [DET0560](https://attack.mitre.org/detectionstrategies/DET0560) Detection of Valid Account Abuse Across Platforms | 59 | 32 | 29 |  |  | 14 |  |  |  | 150 | 474 |
| T1078.001 Default Accounts | [DET0465](https://attack.mitre.org/detectionstrategies/DET0465) Detection of Default Account Abuse Across Platforms | 5 | 2 |  | **0** | **0** |  |  |  |  | **0** | 22 |
| T1078.002 Domain Accounts | [DET0210](https://attack.mitre.org/detectionstrategies/DET0210) Abuse of Domain Accounts | 24 | **0** | **0** | **0** |  |  |  |  |  |  | 28 |
| T1078.003 Local Accounts | [DET0407](https://attack.mitre.org/detectionstrategies/DET0407) Detection of Local Account Abuse for Initial Access and Persistence | 9 | 7 | 13 |  |  |  |  |  |  |  | 28 |
| T1078.004 Cloud Accounts | [DET0546](https://attack.mitre.org/detectionstrategies/DET0546) Detection of Abused or Compromised Cloud Accounts for Access and Persistence |  |  |  |  |  |  | 206 | 36 | 11 | 140 | 269 |
| T1098 Account Manipulation | [DET0096](https://attack.mitre.org/detectionstrategies/DET0096) Account Manipulation Behavior Chain Detection | 59 | 17 | 5 | **0** |  |  |  | 67 |  | 76 | 403 |
| T1098.001 Additional Cloud Credentials | [DET0531](https://attack.mitre.org/detectionstrategies/DET0531) Detection Strategy for Additional Cloud Credentials in IaaS/IdP/SaaS |  |  |  |  |  |  | 34 | 13 |  | 18 | 50 |
| T1098.002 Additional Email Delegate Permissions | [DET0373](https://attack.mitre.org/detectionstrategies/DET0373) Detection Strategy for Addition of Email Delegate Permissions | 1 |  |  |  |  |  |  |  | 1 |  | 8 |
| T1098.003 Additional Cloud Roles | [DET0277](https://attack.mitre.org/detectionstrategies/DET0277) Detection Strategy for Role Addition to Cloud Accounts |  |  |  |  |  |  | 47 |  | 2 | 36 | 81 |
| T1098.004 SSH Authorized Keys | [DET0126](https://attack.mitre.org/detectionstrategies/DET0126) Detection Strategy for SSH Key Injection in Authorized Keys |  | 14 | 6 | **0** | **0** |  | 3 |  |  |  | 23 |
| T1098.005 Device Registration | [DET0036](https://attack.mitre.org/detectionstrategies/DET0036) Suspicious Device Registration via Entra ID or MFA Platform | **0** |  |  |  |  |  |  |  |  | 22 | 36 |
| T1098.006 Additional Container Cluster Roles | [DET0572](https://attack.mitre.org/detectionstrategies/DET0572) Suspicious RoleBinding or ClusterRoleBinding Assignment in Kubernetes |  |  |  |  |  | 33 |  |  |  |  | 33 |
| T1098.007 Additional Local or Domain Groups | [DET0310](https://attack.mitre.org/detectionstrategies/DET0310) Suspicious Addition to Local or Domain Groups | 3 | 3 | 3 |  |  |  |  |  |  |  | 10 |
| T1134 Access Token Manipulation | [DET0283](https://attack.mitre.org/detectionstrategies/DET0283) Behavior-chain detection for T1134 Access Token Manipulation on Windows | 22 |  |  |  |  |  |  |  |  |  | 31 |
| T1134.001 Token Impersonation/Theft | [DET0482](https://attack.mitre.org/detectionstrategies/DET0482) Behavior-chain detection for T1134.001 Access Token Manipulation: Token Impersonation/Theft on Windows | 19 |  |  |  |  |  |  |  |  |  | 21 |
| T1134.002 Create Process with Token | [DET0456](https://attack.mitre.org/detectionstrategies/DET0456) Behavior-chain detection for T1134.002 Create Process with Token (Windows) | 13 |  |  |  |  |  |  |  |  |  | 13 |
| T1134.003 Make and Impersonate Token | [DET0498](https://attack.mitre.org/detectionstrategies/DET0498) Behavior‑chain detection for T1134.003 Make and Impersonate Token (Windows) | 6 |  |  |  |  |  |  |  |  |  | 6 |
| T1134.004 Parent PID Spoofing | [DET0489](https://attack.mitre.org/detectionstrategies/DET0489) Behavior-chain detection for T1134.004 Access Token Manipulation: Parent PID Spoofing (Windows) | 6 |  |  |  |  |  |  |  |  |  | 6 |
| T1134.005 SID-History Injection | [DET0136](https://attack.mitre.org/detectionstrategies/DET0136) Behavior-chain detection for T1134.005 Access Token Manipulation: SID-History Injection (Windows) | 5 |  |  |  |  |  |  |  |  |  | 5 |
| T1484 Domain or Tenant Policy Modification | [DET0270](https://attack.mitre.org/detectionstrategies/DET0270) Detection of Domain or Tenant Policy Modifications via AD and Identity Provider | 16 |  |  |  |  |  |  |  |  | 9 | 52 |
| T1484.001 Group Policy Modification | [DET0305](https://attack.mitre.org/detectionstrategies/DET0305) Detection of Group Policy Modifications via AD Object Changes and File Activity | 20 |  |  |  |  |  |  |  |  |  | 21 |
| T1484.002 Trust Modification | [DET0458](https://attack.mitre.org/detectionstrategies/DET0458) Detection of Trust Relationship Modifications in Domain or Tenant Policies | **0** |  |  |  |  |  |  |  |  | 4 | 15 |
| T1543 Create or Modify System Process | [DET0571](https://attack.mitre.org/detectionstrategies/DET0571) Detection of System Process Creation or Modification Across Platforms | 47 | 63 | 24 |  |  | 3 |  |  |  |  | 115 |
| T1543.001 Launch Agent | [DET0434](https://attack.mitre.org/detectionstrategies/DET0434) Detection of Launch Agent Creation or Modification on macOS |  |  | 14 |  |  |  |  |  |  |  | 14 |
| T1543.002 Systemd Service | [DET0253](https://attack.mitre.org/detectionstrategies/DET0253) Detection of Systemd Service Creation or Modification on Linux |  | 19 |  |  |  |  |  |  |  |  | 19 |
| T1543.003 Windows Service | [DET0552](https://attack.mitre.org/detectionstrategies/DET0552) Detection of Windows Service Creation or Modification | 83 |  |  |  |  |  |  |  |  |  | 85 |
| T1543.004 Launch Daemon | [DET0401](https://attack.mitre.org/detectionstrategies/DET0401) Detection Strategy for Launch Daemon Creation or Modification (macOS) |  |  | 10 |  |  |  |  |  |  |  | 11 |
| T1543.005 Container Service | [DET0473](https://attack.mitre.org/detectionstrategies/DET0473) Detect persistent or elevated container services via container runtime or cluster manipulation |  |  |  |  |  | 2 |  |  |  |  | 2 |
| T1546 Event Triggered Execution | [DET0010](https://attack.mitre.org/detectionstrategies/DET0010) Behavioral Detection of Event Triggered Execution Across Platforms | 33 | 38 | 19 |  |  |  | 11 | 1 | **0** |  | 90 |
| T1546.001 Change Default File Association | [DET0061](https://attack.mitre.org/detectionstrategies/DET0061) Detect Default File Association Hijack via Registry & Execution Correlation on Windows | 7 |  |  |  |  |  |  |  |  |  | 7 |
| T1546.002 Screensaver | [DET0154](https://attack.mitre.org/detectionstrategies/DET0154) Detect Screensaver-Based Persistence via Registry and Execution Chains | 6 |  |  |  |  |  |  |  |  |  | 8 |
| T1546.003 Windows Management Instrumentation Event Subscription | [DET0086](https://attack.mitre.org/detectionstrategies/DET0086) Detect WMI Event Subscription for Persistence via WmiPrvSE Process and MOF Compilation | 19 |  |  |  |  |  |  |  |  |  | 21 |
| T1546.004 Unix Shell Configuration Modification | [DET0020](https://attack.mitre.org/detectionstrategies/DET0020) Detect Shell Configuration Modification for Persistence via Event-Triggered Execution |  | 14 | 6 |  |  |  |  |  |  |  | 17 |
| T1546.005 Trap | [DET0369](https://attack.mitre.org/detectionstrategies/DET0369) Detection Strategy for Event Triggered Execution via Trap (T1546.005) |  | 1 | 1 |  |  |  |  |  |  |  | 1 |
| T1546.006 LC_LOAD_DYLIB Addition | [DET0216](https://attack.mitre.org/detectionstrategies/DET0216) Detection Strategy for LC_LOAD_DYLIB Modification in Mach-O Binaries on macOS |  |  | **0** |  |  |  |  |  |  |  | **0** |
| T1546.007 Netsh Helper DLL | [DET0575](https://attack.mitre.org/detectionstrategies/DET0575) Detection Strategy for Netsh Helper DLL Persistence via Registry and Child Process Monitoring (Windows) | 5 |  |  |  |  |  |  |  |  |  | 5 |
| T1546.008 Accessibility Features | [DET0033](https://attack.mitre.org/detectionstrategies/DET0033) Detection Strategy for Accessibility Feature Hijacking via Binary Replacement or Registry Modification | 13 |  |  |  |  |  |  |  |  |  | 17 |
| T1546.009 AppCert DLLs | [DET0362](https://attack.mitre.org/detectionstrategies/DET0362) Detection Strategy for AppCert DLLs Persistence via Registry Injection | 5 |  |  |  |  |  |  |  |  |  | 5 |
| T1546.010 AppInit DLLs | [DET0557](https://attack.mitre.org/detectionstrategies/DET0557) Detection Strategy for Event Triggered Execution: AppInit DLLs (Windows) | 2 |  |  |  |  |  |  |  |  |  | 2 |
| T1546.011 Application Shimming | [DET0017](https://attack.mitre.org/detectionstrategies/DET0017) Detection Strategy for Application Shimming via sdbinst.exe and Registry Artifacts (Windows) | 11 |  |  |  |  |  |  |  |  |  | 11 |
| T1546.012 Image File Execution Options Injection | [DET0422](https://attack.mitre.org/detectionstrategies/DET0422) Detection Strategy for IFEO Injection on Windows | 10 |  |  |  |  |  |  |  |  |  | 10 |
| T1546.013 PowerShell Profile | [DET0451](https://attack.mitre.org/detectionstrategies/DET0451) Detection Strategy for PowerShell Profile Persistence via profile.ps1 Modification | 4 |  |  |  |  |  |  |  |  |  | 4 |
| T1546.014 Emond | [DET0555](https://attack.mitre.org/detectionstrategies/DET0555) Detection Strategy for Event Triggered Execution via emond on macOS |  |  | 3 |  |  |  |  |  |  |  | 3 |
| T1546.015 Component Object Model Hijacking | [DET0481](https://attack.mitre.org/detectionstrategies/DET0481) Windows COM Hijacking Detection via Registry and DLL Load Correlation | 19 |  |  |  |  |  |  |  |  |  | 23 |
| T1546.016 Installer Packages | [DET0330](https://attack.mitre.org/detectionstrategies/DET0330) Detection Strategy for T1546.016 - Event Triggered Execution via Installer Packages | **0** | 8 | 1 |  |  |  |  |  |  |  | 9 |
| T1546.017 Udev Rules | [DET0375](https://attack.mitre.org/detectionstrategies/DET0375) Detection Strategy for T1546.017 - Udev Rules (Linux) |  | 3 |  |  |  |  |  |  |  |  | 3 |
| T1546.018 Python Startup Hooks | [DET0258](https://attack.mitre.org/detectionstrategies/DET0258) Linux Python Startup Hook Persistence via .pth and Customize Files (T1546.018) |  | 2 |  |  |  |  |  |  |  |  | 2 |
| T1547 Boot or Logon Autostart Execution | [DET0274](https://attack.mitre.org/detectionstrategies/DET0274) Boot or Logon Autostart Execution Detection Strategy | 37 | 25 | 14 |  |  |  |  |  |  |  | 67 |
| T1547.001 Registry Run Keys / Startup Folder | [DET0365](https://attack.mitre.org/detectionstrategies/DET0365) Detect Registry and Startup Folder Persistence (Windows) | 80 |  |  |  |  |  |  |  |  |  | 89 |
| T1547.002 Authentication Package | [DET0207](https://attack.mitre.org/detectionstrategies/DET0207) Detect LSA Authentication Package Persistence via Registry and LSASS DLL Load | 7 |  |  |  |  |  |  |  |  |  | 12 |
| T1547.003 Time Providers | [DET0122](https://attack.mitre.org/detectionstrategies/DET0122) Detect Abuse of Windows Time Providers for Persistence | 3 |  |  |  |  |  |  |  |  |  | 3 |
| T1547.004 Winlogon Helper DLL | [DET0404](https://attack.mitre.org/detectionstrategies/DET0404) Detect Winlogon Helper DLL Abuse via Registry and Process Artifacts on Windows | 7 |  |  |  |  |  |  |  |  |  | 10 |
| T1547.005 Security Support Provider | [DET0542](https://attack.mitre.org/detectionstrategies/DET0542) Registry and LSASS Monitoring for Security Support Provider Abuse | 6 |  |  |  |  |  |  |  |  |  | 6 |
| T1547.006 Kernel Modules and Extensions | [DET0450](https://attack.mitre.org/detectionstrategies/DET0450) Detection Strategy for Kernel Modules and Extensions Autostart Execution |  | 26 | 10 |  |  |  |  |  |  |  | 31 |
| T1547.007 Re-opened Applications | [DET0125](https://attack.mitre.org/detectionstrategies/DET0125) Detect persistence via reopened application plist modification (macOS) |  |  | **0** |  |  |  |  |  |  |  | **0** |
| T1547.008 LSASS Driver | [DET0225](https://attack.mitre.org/detectionstrategies/DET0225) Detect unauthorized LSASS driver persistence via LSA plugin abuse (Windows) | 2 |  |  |  |  |  |  |  |  |  | 2 |
| T1547.009 Shortcut Modification | [DET0180](https://attack.mitre.org/detectionstrategies/DET0180) Detection Strategy for T1547.009 – Shortcut Modification (Windows) | 7 |  |  |  |  |  |  |  |  |  | 10 |
| T1547.010 Port Monitors | [DET0204](https://attack.mitre.org/detectionstrategies/DET0204) Detection Strategy for T1547.010 – Port Monitor DLL Persistence via spoolsv.exe (Windows) | 7 |  |  |  |  |  |  |  |  |  | 7 |
| T1547.012 Print Processors | [DET0026](https://attack.mitre.org/detectionstrategies/DET0026) Windows Detection Strategy for T1547.012 - Print Processor DLL Persistence | 8 |  |  |  |  |  |  |  |  |  | 8 |
| T1547.013 XDG Autostart Entries | [DET0390](https://attack.mitre.org/detectionstrategies/DET0390) Linux Detection Strategy for T1547.013 - XDG Autostart Entries |  | 5 |  |  |  |  |  |  |  |  | 5 |
| T1547.014 Active Setup | [DET0312](https://attack.mitre.org/detectionstrategies/DET0312) Detect Active Setup Persistence via StubPath Execution | 4 |  |  |  |  |  |  |  |  |  | 4 |
| T1547.015 Login Items | [DET0121](https://attack.mitre.org/detectionstrategies/DET0121) Detection Strategy for T1547.015 – Login Items on macOS |  |  | 1 |  |  |  |  |  |  |  | 2 |
| T1548 Abuse Elevation Control Mechanism | [DET0345](https://attack.mitre.org/detectionstrategies/DET0345) Detection Strategy for Abuse Elevation Control Mechanism (T1548) | 28 | 50 | 19 |  |  |  | 35 |  |  | 8 | 135 |
| T1548.001 Setuid and Setgid | [DET0110](https://attack.mitre.org/detectionstrategies/DET0110) Setuid/Setgid Privilege Abuse Detection (Linux/macOS) |  | 33 | 8 |  |  |  |  |  |  |  | 36 |
| T1548.002 Bypass User Account Control | [DET0388](https://attack.mitre.org/detectionstrategies/DET0388) Detection Strategy for T1548.002 – Bypass User Account Control (UAC) | 103 |  |  |  |  |  |  |  |  |  | 116 |
| T1548.003 Sudo and Sudo Caching | [DET0052](https://attack.mitre.org/detectionstrategies/DET0052) Behavioral Detection Strategy for Abuse of Sudo and Sudo Caching |  | 17 | 41 |  |  |  |  |  |  |  | 59 |
| T1548.004 Elevated Execution with Prompt | [DET0395](https://attack.mitre.org/detectionstrategies/DET0395) macOS AuthorizationExecuteWithPrivileges Elevation Prompt Detection |  |  | 2 |  |  |  |  |  |  |  | 2 |
| T1548.005 Temporary Elevated Cloud Access | [DET0393](https://attack.mitre.org/detectionstrategies/DET0393) Detection Strategy for Temporary Elevated Cloud Access Abuse (T1548.005) |  |  |  |  |  |  | 5 |  | **0** | 2 | 7 |
| T1548.006 TCC Manipulation | [DET0534](https://attack.mitre.org/detectionstrategies/DET0534) TCC Database Manipulation via Launchctl and Unprotected SIP |  |  | 3 |  |  |  |  |  |  |  | 3 |
| T1611 Escape to Host | [DET0219](https://attack.mitre.org/detectionstrategies/DET0219) Detection Strategy for Escape to Host | 2 | 30 |  | **0** |  | 39 |  |  |  |  | 69 |

## Gaps

### Strategies without any rule

- [DET0367](https://attack.mitre.org/detectionstrategies/DET0367) Detect Network Logon Script Abuse via Multi-Event Correlation on Windows (T1037.003)
- [DET0467](https://attack.mitre.org/detectionstrategies/DET0467) Detection Strategy for TLS Callback Injection via PE Memory Modification and Hollowing (T1055.005)
- [DET0448](https://attack.mitre.org/detectionstrategies/DET0448) Detection Strategy for VDSO Hijacking on Linux (T1055.014)
- [DET0331](https://attack.mitre.org/detectionstrategies/DET0331) Detection Strategy for ListPlanting Injection on Windows (T1055.015)
- [DET0216](https://attack.mitre.org/detectionstrategies/DET0216) Detection Strategy for LC_LOAD_DYLIB Modification in Mach-O Binaries on macOS (T1546.006)
- [DET0125](https://attack.mitre.org/detectionstrategies/DET0125) Detect persistence via reopened application plist modification (macOS) (T1547.007)

### Platforms without a rule, for strategies that have rules

- [DET0112](https://attack.mitre.org/detectionstrategies/DET0112) T1037: ESXi (AN0314), Network Devices (AN0315)
- [DET0237](https://attack.mitre.org/detectionstrategies/DET0237) T1037.004: ESXi (AN0660), Network Devices (AN0661)
- [DET0094](https://attack.mitre.org/detectionstrategies/DET0094) T1053: ESXi (AN0262)
- [DET0290](https://attack.mitre.org/detectionstrategies/DET0290) T1053.003: ESXi (AN0807)
- [DET0465](https://attack.mitre.org/detectionstrategies/DET0465) T1078.001: Identity Provider (AN1285), ESXi (AN1286), Network Devices (AN1287)
- [DET0210](https://attack.mitre.org/detectionstrategies/DET0210) T1078.002: Linux (AN0591), macOS (AN0592), ESXi (AN0593)
- [DET0096](https://attack.mitre.org/detectionstrategies/DET0096) T1098: ESXi (AN0269)
- [DET0126](https://attack.mitre.org/detectionstrategies/DET0126) T1098.004: ESXi (AN0353), Network Devices (AN0354)
- [DET0036](https://attack.mitre.org/detectionstrategies/DET0036) T1098.005: Windows (AN0104)
- [DET0458](https://attack.mitre.org/detectionstrategies/DET0458) T1484.002: Windows (AN1259)
- [DET0010](https://attack.mitre.org/detectionstrategies/DET0010) T1546: Office Suite (AN0029)
- [DET0330](https://attack.mitre.org/detectionstrategies/DET0330) T1546.016: Windows (AN0940)
- [DET0393](https://attack.mitre.org/detectionstrategies/DET0393) T1548.005: Office Suite (AN1107)
- [DET0219](https://attack.mitre.org/detectionstrategies/DET0219) T1611: ESXi (AN0615)

## How rules were mapped

See `scripts/attack_mapping.py` for the method and the log source table.

| Mapping basis | Rules |
|---|---|
| platform+data component | 1714 |
| platform | 380 |
| data component | 20 |
| technique only | 442 |
| no strategy | 38 |

- *platform+data component*: the rule's OS and log source match the analytic.
- *platform*: the OS matches, but the log source is not one the analytic lists.
- *data component*: a network sensor (proxy, DNS, flow, ...) whose data the analytic uses.
- *technique only*: the platform could not be tied to an analytic (e.g. cloud/SaaS or no OS given); the rule counts for the strategy only.
- *no strategy*: the rule has no technique ID.
