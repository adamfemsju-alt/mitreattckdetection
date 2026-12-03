# Detection coverage: Persistence (TA0003)

Built from `MITRE ATT&CK Detection Rules - Persistence.csv` and MITRE ATT&CK Enterprise v20.1 by `scripts/coverage.py`. Refreshed together with the rules CSV.

- Detection strategies with at least one rule: **103 of 113**
- Analytics (strategy x platform) with at least one rule: **192 of 253**
- Rules that map to a Persistence strategy: 2479 of 2710

## Per platform

| Platform | Analytics with rules | Gaps |
|---|---|---|
| Windows | 66 of 79 | 13 |
| Linux | 41 of 47 | 6 |
| macOS | 35 of 46 | 11 |
| ESXi | 1 of 12 | 11 |
| Network Devices | 3 of 12 | 9 |
| Containers | 8 of 9 | 1 |
| IaaS | 12 of 12 | 0 |
| SaaS | 7 of 8 | 1 |
| Office Suite | 7 of 15 | 8 |
| Identity Provider | 12 of 13 | 1 |

## Matrix

Number of rules per analytic. **0** is a gap; a blank cell means ATT&CK has no analytic for that platform. The Strategy column counts every rule for the technique, also rules that could not be tied to a platform. Rules from network sensors (proxy, DNS, flow, web/WAF logs) count for every platform whose analytic uses that data, so those columns can be high for network-observable techniques.

| Technique | Detection strategy | Windows | Linux | macOS | ESXi | Network Devices | Containers | IaaS | SaaS | Office Suite | Identity Provider | Strategy |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| T1037 Boot or Logon Initialization Scripts | [DET0112](https://attack.mitre.org/detectionstrategies/DET0112) Boot or Logon Initialization Scripts Detection Strategy | 6 | 21 | 5 | **0** | **0** |  |  |  |  |  | 31 |
| T1037.001 Logon Script (Windows) | [DET0072](https://attack.mitre.org/detectionstrategies/DET0072) Detect Logon Script Modifications and Execution | 7 |  |  |  |  |  |  |  |  |  | 9 |
| T1037.002 Login Hook | [DET0244](https://attack.mitre.org/detectionstrategies/DET0244) Detection Strategy for Login Hook Persistence on macOS |  |  | 3 |  |  |  |  |  |  |  | 3 |
| T1037.003 Network Logon Script | [DET0367](https://attack.mitre.org/detectionstrategies/DET0367) Detect Network Logon Script Abuse via Multi-Event Correlation on Windows | **0** |  |  |  |  |  |  |  |  |  | **0** |
| T1037.004 RC Scripts | [DET0237](https://attack.mitre.org/detectionstrategies/DET0237) Detection Strategy for Boot or Logon Initialization Scripts: RC Scripts |  | 13 | 2 | **0** | **0** |  |  |  |  |  | 15 |
| T1037.005 Startup Items | [DET0429](https://attack.mitre.org/detectionstrategies/DET0429) Detect Modification of macOS Startup Items |  |  | 3 |  |  |  |  |  |  |  | 3 |
| T1053 Scheduled Task/Job | [DET0094](https://attack.mitre.org/detectionstrategies/DET0094) Cross-Platform Behavioral Detection of Scheduled Task/Job Abuse | 41 | 22 | 11 | **0** |  | 6 |  |  |  |  | 71 |
| T1053.002 At | [DET0333](https://attack.mitre.org/detectionstrategies/DET0333) Cross-Platform Detection of Scheduled Task/Job Abuse via `at` Utility | 7 | 10 | 4 |  |  |  |  |  |  |  | 18 |
| T1053.003 Cron | [DET0290](https://attack.mitre.org/detectionstrategies/DET0290) Cross-Platform Detection of Cron Job Abuse for Persistence and Execution |  | 24 | 4 | **0** |  |  |  |  |  |  | 37 |
| T1053.005 Scheduled Task | [DET0441](https://attack.mitre.org/detectionstrategies/DET0441) Detection of Suspicious Scheduled Task Creation and Execution on Windows | 97 |  |  |  |  |  |  |  |  |  | 102 |
| T1053.006 Systemd Timers | [DET0231](https://attack.mitre.org/detectionstrategies/DET0231) Behavioral Detection of Systemd Timer Abuse for Scheduled Execution |  | 6 |  |  |  |  |  |  |  |  | 6 |
| T1053.007 Container Orchestration Job | [DET0206](https://attack.mitre.org/detectionstrategies/DET0206) Detection of Malicious Kubernetes CronJob Scheduling |  |  |  |  |  | 4 |  |  |  |  | 5 |
| T1078 Valid Accounts | [DET0560](https://attack.mitre.org/detectionstrategies/DET0560) Detection of Valid Account Abuse Across Platforms | 59 | 32 | 29 |  |  | 14 |  |  |  | 150 | 474 |
| T1078.001 Default Accounts | [DET0465](https://attack.mitre.org/detectionstrategies/DET0465) Detection of Default Account Abuse Across Platforms | 5 | 2 |  | **0** | **0** |  |  |  |  | **0** | 22 |
| T1078.002 Domain Accounts | [DET0210](https://attack.mitre.org/detectionstrategies/DET0210) Abuse of Domain Accounts | 24 | **0** | **0** | **0** |  |  |  |  |  |  | 28 |
| T1078.003 Local Accounts | [DET0407](https://attack.mitre.org/detectionstrategies/DET0407) Detection of Local Account Abuse for Initial Access and Persistence | 9 | 7 | 13 |  |  |  |  |  |  |  | 28 |
| T1078.004 Cloud Accounts | [DET0546](https://attack.mitre.org/detectionstrategies/DET0546) Detection of Abused or Compromised Cloud Accounts for Access and Persistence |  |  |  |  |  |  | 202 | 36 | 11 | 140 | 264 |
| T1098 Account Manipulation | [DET0096](https://attack.mitre.org/detectionstrategies/DET0096) Account Manipulation Behavior Chain Detection | 59 | 17 | 5 | **0** |  |  |  | 67 |  | 76 | 403 |
| T1098.001 Additional Cloud Credentials | [DET0531](https://attack.mitre.org/detectionstrategies/DET0531) Detection Strategy for Additional Cloud Credentials in IaaS/IdP/SaaS |  |  |  |  |  |  | 33 | 13 |  | 18 | 49 |
| T1098.002 Additional Email Delegate Permissions | [DET0373](https://attack.mitre.org/detectionstrategies/DET0373) Detection Strategy for Addition of Email Delegate Permissions | 1 |  |  |  |  |  |  |  | 1 |  | 8 |
| T1098.003 Additional Cloud Roles | [DET0277](https://attack.mitre.org/detectionstrategies/DET0277) Detection Strategy for Role Addition to Cloud Accounts |  |  |  |  |  |  | 46 |  | 2 | 36 | 80 |
| T1098.004 SSH Authorized Keys | [DET0126](https://attack.mitre.org/detectionstrategies/DET0126) Detection Strategy for SSH Key Injection in Authorized Keys |  | 13 | 6 | **0** | **0** |  | 1 |  |  |  | 20 |
| T1098.005 Device Registration | [DET0036](https://attack.mitre.org/detectionstrategies/DET0036) Suspicious Device Registration via Entra ID or MFA Platform | **0** |  |  |  |  |  |  |  |  | 22 | 36 |
| T1098.006 Additional Container Cluster Roles | [DET0572](https://attack.mitre.org/detectionstrategies/DET0572) Suspicious RoleBinding or ClusterRoleBinding Assignment in Kubernetes |  |  |  |  |  | 33 |  |  |  |  | 33 |
| T1098.007 Additional Local or Domain Groups | [DET0310](https://attack.mitre.org/detectionstrategies/DET0310) Suspicious Addition to Local or Domain Groups | 3 | 3 | 3 |  |  |  |  |  |  |  | 10 |
| T1112 Modify Registry | [DET0280](https://attack.mitre.org/detectionstrategies/DET0280) Behavior-Based Registry Modification Detection on Windows | 231 |  |  |  |  |  |  |  |  |  | 248 |
| T1133 External Remote Services | [DET0354](https://attack.mitre.org/detectionstrategies/DET0354) Behavior-chain detection for T1133 External Remote Services across Windows, Linux, macOS, Containers | 71 | 58 | 54 |  |  | 43 |  |  |  |  | 102 |
| T1136 Create Account | [DET0583](https://attack.mitre.org/detectionstrategies/DET0583) Detection Strategy for T1136 - Create Account across platforms | 8 | 10 | 6 |  |  |  | 19 |  |  | 13 | 64 |
| T1136.001 Local Account | [DET0447](https://attack.mitre.org/detectionstrategies/DET0447) T1136.001 Detection Strategy - Local Account Creation Across Platforms | 25 | 11 | 14 | **0** | 3 | **0** |  |  |  |  | 52 |
| T1136.002 Domain Account | [DET0003](https://attack.mitre.org/detectionstrategies/DET0003) T1136.002 Detection Strategy - Domain Account Creation Across Platforms | 17 | 6 | 5 |  |  |  |  |  |  |  | 22 |
| T1136.003 Cloud Account | [DET0319](https://attack.mitre.org/detectionstrategies/DET0319) Detection Strategy for T1136.003 - Cloud Account Creation across IaaS, IdP, SaaS, Office |  |  |  |  |  |  | 17 | 6 | 1 | 10 | 48 |
| T1137 Office Application Startup | [DET0398](https://attack.mitre.org/detectionstrategies/DET0398) Detect Office Startup-Based Persistence via Macros, Forms, and Registry Hooks | 16 |  |  |  |  |  |  |  | 2 |  | 18 |
| T1137.001 Office Template Macros | [DET0519](https://attack.mitre.org/detectionstrategies/DET0519) Detect Persistence via Office Template Macro Injection or Registry Hijack | 1 |  |  |  |  |  |  |  | **0** |  | 1 |
| T1137.002 Office Test | [DET0315](https://attack.mitre.org/detectionstrategies/DET0315) Detect Persistence via Office Test Registry DLL Injection | 2 |  |  |  |  |  |  |  | **0** |  | 3 |
| T1137.003 Outlook Forms | [DET0029](https://attack.mitre.org/detectionstrategies/DET0029) Detect Persistence via Outlook Custom Forms Triggered by Malicious Email | 1 |  |  |  |  |  |  |  | **0** |  | 1 |
| T1137.004 Outlook Home Page | [DET0177](https://attack.mitre.org/detectionstrategies/DET0177) Detect Persistence via Outlook Home Page Exploitation | 1 |  |  |  |  |  |  |  | **0** |  | 1 |
| T1137.005 Outlook Rules | [DET0095](https://attack.mitre.org/detectionstrategies/DET0095) Detect Persistence via Malicious Outlook Rules | **0** |  |  |  |  |  |  |  | 3 |  | 4 |
| T1137.006 Add-ins | [DET0050](https://attack.mitre.org/detectionstrategies/DET0050) Detect Persistence via Malicious Office Add-ins | 6 |  |  |  |  |  |  |  | **0** |  | 6 |
| T1176 Software Extensions | [DET0092](https://attack.mitre.org/detectionstrategies/DET0092) Detection of Malicious or Unauthorized Software Extensions | 6 | 3 | 5 |  |  |  |  |  |  |  | 10 |
| T1176.001 Browser Extensions | [DET0044](https://attack.mitre.org/detectionstrategies/DET0044) Detecting Malicious Browser Extensions Across Platforms | 7 | 4 | 5 |  |  |  |  |  |  |  | 8 |
| T1176.002 IDE Extensions | [DET0561](https://attack.mitre.org/detectionstrategies/DET0561) Detect malicious IDE extension install/usage and IDE tunneling | 3 | 2 | 3 |  |  |  |  |  |  |  | 3 |
| T1197 BITS Jobs | [DET0098](https://attack.mitre.org/detectionstrategies/DET0098) Detect abuse of Windows BITS Jobs for download, execution and persistence | 29 |  |  |  |  |  |  |  |  |  | 31 |
| T1205 Traffic Signaling | [DET0524](https://attack.mitre.org/detectionstrategies/DET0524) Traffic Signaling (Port-knock / magic-packet → firewall or service activation) – T1205 | **0** | 2 | **0** |  | **0** |  |  |  |  |  | 2 |
| T1205.001 Port Knocking | [DET0302](https://attack.mitre.org/detectionstrategies/DET0302) Port-knock → rule/daemon change → first successful connect (T1205.001) | **0** | 2 | **0** |  | **0** |  |  |  |  |  | 2 |
| T1205.002 Socket Filters | [DET0162](https://attack.mitre.org/detectionstrategies/DET0162) Socket-filter trigger → on-host raw-socket activity → reverse connection (T1205.002) | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1505 Server Software Component | [DET0547](https://attack.mitre.org/detectionstrategies/DET0547) Detection Strategy for T1505 - Server Software Component | 14 | 26 | 8 | 1 |  |  |  |  |  |  | 40 |
| T1505.001 SQL Stored Procedures | [DET0181](https://attack.mitre.org/detectionstrategies/DET0181) Detection Strategy for SQL Stored Procedures Abuse via T1505.001 | 11 | 6 |  |  |  |  |  |  |  |  | 17 |
| T1505.002 Transport Agent | [DET0166](https://attack.mitre.org/detectionstrategies/DET0166) Detection Strategy for T1505.002 - Transport Agent Abuse (Windows/Linux) | 3 | **0** |  |  |  |  |  |  |  |  | 3 |
| T1505.003 Web Shell | [DET0394](https://attack.mitre.org/detectionstrategies/DET0394) Web Shell Detection via Server Behavior and File Execution Chains | 63 | 59 | 11 |  |  |  |  |  |  |  | 89 |
| T1505.004 IIS Components | [DET0068](https://attack.mitre.org/detectionstrategies/DET0068) Detection Strategy for T1505.004 - Malicious IIS Components | 17 |  |  |  |  |  |  |  |  |  | 21 |
| T1505.005 Terminal Services DLL | [DET0212](https://attack.mitre.org/detectionstrategies/DET0212) Detection Strategy for T1505.005 – Terminal Services DLL Modification (Windows) | 1 |  |  |  |  |  |  |  |  |  | 1 |
| T1505.006 vSphere Installation Bundles | [DET0535](https://attack.mitre.org/detectionstrategies/DET0535) Detect Abuse of vSphere Installation Bundles (VIBs) for Persistent Access |  |  |  | **0** |  |  |  |  |  |  | 1 |
| T1525 Implant Internal Image | [DET0334](https://attack.mitre.org/detectionstrategies/DET0334) Detection Strategy for T1525 – Implant Internal Image |  |  |  |  |  | 1 | 9 |  |  |  | 11 |
| T1542 Pre-OS Boot | [DET0278](https://attack.mitre.org/detectionstrategies/DET0278) Detection Strategy for T1542 Pre-OS Boot | 2 | 9 | 2 |  | **0** |  |  |  |  |  | 9 |
| T1542.001 System Firmware | [DET0099](https://attack.mitre.org/detectionstrategies/DET0099) Detection Strategy for T1542.001 Pre-OS Boot: System Firmware | 6 |  |  |  | **0** |  |  |  |  |  | 6 |
| T1542.002 Component Firmware | [DET0323](https://attack.mitre.org/detectionstrategies/DET0323) Detection Strategy for T1542.002 Pre-OS Boot: Component Firmware | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1542.003 Bootkit | [DET0150](https://attack.mitre.org/detectionstrategies/DET0150) Detection Strategy for File Creation or Modification of Boot Files | 4 | 1 |  |  |  |  |  |  |  |  | 5 |
| T1542.004 ROMMONkit | [DET0175](https://attack.mitre.org/detectionstrategies/DET0175) Detection Strategy for T1542.004 Pre-OS Boot: ROMMONkit |  |  |  |  | **0** |  |  |  |  |  | **0** |
| T1542.005 TFTP Boot | [DET0582](https://attack.mitre.org/detectionstrategies/DET0582) Detection Strategy for T1542.005 Pre-OS Boot: TFTP Boot |  |  |  |  | 1 |  |  |  |  |  | 1 |
| T1543 Create or Modify System Process | [DET0571](https://attack.mitre.org/detectionstrategies/DET0571) Detection of System Process Creation or Modification Across Platforms | 47 | 62 | 24 |  |  | 3 |  |  |  |  | 114 |
| T1543.001 Launch Agent | [DET0434](https://attack.mitre.org/detectionstrategies/DET0434) Detection of Launch Agent Creation or Modification on macOS |  |  | 14 |  |  |  |  |  |  |  | 14 |
| T1543.002 Systemd Service | [DET0253](https://attack.mitre.org/detectionstrategies/DET0253) Detection of Systemd Service Creation or Modification on Linux |  | 18 |  |  |  |  |  |  |  |  | 18 |
| T1543.003 Windows Service | [DET0552](https://attack.mitre.org/detectionstrategies/DET0552) Detection of Windows Service Creation or Modification | 83 |  |  |  |  |  |  |  |  |  | 85 |
| T1543.004 Launch Daemon | [DET0401](https://attack.mitre.org/detectionstrategies/DET0401) Detection Strategy for Launch Daemon Creation or Modification (macOS) |  |  | 10 |  |  |  |  |  |  |  | 11 |
| T1543.005 Container Service | [DET0473](https://attack.mitre.org/detectionstrategies/DET0473) Detect persistent or elevated container services via container runtime or cluster manipulation |  |  |  |  |  | 2 |  |  |  |  | 2 |
| T1546 Event Triggered Execution | [DET0010](https://attack.mitre.org/detectionstrategies/DET0010) Behavioral Detection of Event Triggered Execution Across Platforms | 32 | 38 | 19 |  |  |  | 11 | 1 | **0** |  | 89 |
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
| T1554 Compromise Host Software Binary | [DET0336](https://attack.mitre.org/detectionstrategies/DET0336) Detect Compromise of Host Software Binaries | 10 | 8 | 4 | **0** |  |  |  |  |  |  | 17 |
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
| T1653 Power Settings | [DET0417](https://attack.mitre.org/detectionstrategies/DET0417) Detection Strategy for Power Settings Abuse | **0** | 1 | **0** |  |  |  |  |  |  |  | 1 |
| T1668 Exclusive Control | [DET0015](https://attack.mitre.org/detectionstrategies/DET0015) Detection Strategy for Exclusive Control | **0** | **0** | **0** |  |  |  |  |  |  |  | **0** |
| T1671 Cloud Application Integration | [DET0539](https://attack.mitre.org/detectionstrategies/DET0539) Detection Strategy for Cloud Application Integration |  |  |  |  |  |  |  | **0** | **0** |  | **0** |

## Gaps

### Strategies without any rule

- [DET0367](https://attack.mitre.org/detectionstrategies/DET0367) Detect Network Logon Script Abuse via Multi-Event Correlation on Windows (T1037.003)
- [DET0162](https://attack.mitre.org/detectionstrategies/DET0162) Socket-filter trigger → on-host raw-socket activity → reverse connection (T1205.002) (T1205.002)
- [DET0323](https://attack.mitre.org/detectionstrategies/DET0323) Detection Strategy for T1542.002 Pre-OS Boot: Component Firmware (T1542.002)
- [DET0175](https://attack.mitre.org/detectionstrategies/DET0175) Detection Strategy for T1542.004 Pre-OS Boot: ROMMONkit (T1542.004)
- [DET0216](https://attack.mitre.org/detectionstrategies/DET0216) Detection Strategy for LC_LOAD_DYLIB Modification in Mach-O Binaries on macOS (T1546.006)
- [DET0125](https://attack.mitre.org/detectionstrategies/DET0125) Detect persistence via reopened application plist modification (macOS) (T1547.007)
- [DET0271](https://attack.mitre.org/detectionstrategies/DET0271) Detect Domain Controller Authentication Process Modification (Skeleton Key) (T1556.001)
- [DET0589](https://attack.mitre.org/detectionstrategies/DET0589) Detect Modification of Authentication Process via Reversible Encryption (T1556.005)
- [DET0015](https://attack.mitre.org/detectionstrategies/DET0015) Detection Strategy for Exclusive Control (T1668)
- [DET0539](https://attack.mitre.org/detectionstrategies/DET0539) Detection Strategy for Cloud Application Integration (T1671)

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
- [DET0447](https://attack.mitre.org/detectionstrategies/DET0447) T1136.001: ESXi (AN1238), Containers (AN1239)
- [DET0519](https://attack.mitre.org/detectionstrategies/DET0519) T1137.001: Office Suite (AN1437)
- [DET0315](https://attack.mitre.org/detectionstrategies/DET0315) T1137.002: Office Suite (AN0881)
- [DET0029](https://attack.mitre.org/detectionstrategies/DET0029) T1137.003: Office Suite (AN0086)
- [DET0177](https://attack.mitre.org/detectionstrategies/DET0177) T1137.004: Office Suite (AN0503)
- [DET0095](https://attack.mitre.org/detectionstrategies/DET0095) T1137.005: Windows (AN0263)
- [DET0050](https://attack.mitre.org/detectionstrategies/DET0050) T1137.006: Office Suite (AN0138)
- [DET0524](https://attack.mitre.org/detectionstrategies/DET0524) T1205: Windows (AN1448), macOS (AN1450), Network Devices (AN1451)
- [DET0302](https://attack.mitre.org/detectionstrategies/DET0302) T1205.001: Windows (AN0842), macOS (AN0844), Network Devices (AN0845)
- [DET0166](https://attack.mitre.org/detectionstrategies/DET0166) T1505.002: Linux (AN0473)
- [DET0535](https://attack.mitre.org/detectionstrategies/DET0535) T1505.006: ESXi (AN1475)
- [DET0278](https://attack.mitre.org/detectionstrategies/DET0278) T1542: Network Devices (AN0777)
- [DET0099](https://attack.mitre.org/detectionstrategies/DET0099) T1542.001: Network Devices (AN0276)
- [DET0010](https://attack.mitre.org/detectionstrategies/DET0010) T1546: Office Suite (AN0029)
- [DET0330](https://attack.mitre.org/detectionstrategies/DET0330) T1546.016: Windows (AN0940)
- [DET0336](https://attack.mitre.org/detectionstrategies/DET0336) T1554: ESXi (AN0952)
- [DET0454](https://attack.mitre.org/detectionstrategies/DET0454) T1556.003: macOS (AN1251)
- [DET0190](https://attack.mitre.org/detectionstrategies/DET0190) T1556.006: Windows (AN0543), Linux (AN0546), macOS (AN0547)
- [DET0293](https://attack.mitre.org/detectionstrategies/DET0293) T1556.007: Office Suite (AN0817)
- [DET0417](https://attack.mitre.org/detectionstrategies/DET0417) T1653: Windows (AN1174), macOS (AN1176)

## How rules were mapped

See `scripts/attack_mapping.py` for the method and the log source table.

| Mapping basis | Rules |
|---|---|
| platform+data component | 1700 |
| platform | 409 |
| data component | 81 |
| technique only | 459 |
| no strategy | 61 |

- *platform+data component*: the rule's OS and log source match the analytic.
- *platform*: the OS matches, but the log source is not one the analytic lists.
- *data component*: a network sensor (proxy, DNS, flow, ...) whose data the analytic uses.
- *technique only*: the platform could not be tied to an analytic (e.g. cloud/SaaS or no OS given); the rule counts for the strategy only.
- *no strategy*: the rule has no technique ID.
