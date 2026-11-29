# Detection coverage: Reconnaissance (TA0043)

Built from `MITRE ATT&CK Detection Rules - Reconnaissance.csv` and MITRE ATT&CK Enterprise v20.1 by `scripts/coverage.py`. Refreshed together with the rules CSV.

- Detection strategies with at least one rule: **19 of 46**
- Analytics (strategy x platform) with at least one rule: **5 of 46**
- Rules that map to a Reconnaissance strategy: 81 of 87

## Per platform

| Platform | Analytics with rules | Gaps |
|---|---|---|
| PRE | 5 of 46 | 41 |

## Matrix

Number of rules per analytic. **0** is a gap; a blank cell means ATT&CK has no analytic for that platform. The Strategy column counts every rule for the technique, also rules that could not be tied to a platform. Rules from network sensors (proxy, DNS, flow, web/WAF logs) count for every platform whose analytic uses that data, so those columns can be high for network-observable techniques.

| Technique | Detection strategy | PRE | Strategy |
|---|---|---|---|
| T1589 Gather Victim Identity Information | [DET0841](https://attack.mitre.org/detectionstrategies/DET0841) Detection of Gather Victim Identity Information | **0** | 2 |
| T1589.001 Credentials | [DET0813](https://attack.mitre.org/detectionstrategies/DET0813) Detection of Credentials | **0** | 2 |
| T1589.002 Email Addresses | [DET0814](https://attack.mitre.org/detectionstrategies/DET0814) Detection of Email Addresses | **0** | 2 |
| T1589.003 Employee Names | [DET0857](https://attack.mitre.org/detectionstrategies/DET0857) Detection of Employee Names | **0** | **0** |
| T1590 Gather Victim Network Information | [DET0869](https://attack.mitre.org/detectionstrategies/DET0869) Detection of Gather Victim Network Information | **0** | 6 |
| T1590.001 Domain Properties | [DET0847](https://attack.mitre.org/detectionstrategies/DET0847) Detection of Domain Properties | **0** | 2 |
| T1590.002 DNS | [DET0843](https://attack.mitre.org/detectionstrategies/DET0843) Detection of DNS | **0** | 2 |
| T1590.003 Network Trust Dependencies | [DET0828](https://attack.mitre.org/detectionstrategies/DET0828) Detection of Network Trust Dependencies | **0** | **0** |
| T1590.004 Network Topology | [DET0819](https://attack.mitre.org/detectionstrategies/DET0819) Detection of Network Topology | **0** | **0** |
| T1590.005 IP Addresses | [DET0815](https://attack.mitre.org/detectionstrategies/DET0815) Detection of IP Addresses | **0** | 4 |
| T1590.006 Network Security Appliances | [DET0889](https://attack.mitre.org/detectionstrategies/DET0889) Detection of Network Security Appliances | **0** | **0** |
| T1591 Gather Victim Org Information | [DET0890](https://attack.mitre.org/detectionstrategies/DET0890) Detection of Gather Victim Org Information | **0** | **0** |
| T1591.001 Determine Physical Locations | [DET0806](https://attack.mitre.org/detectionstrategies/DET0806) Detection of Determine Physical Locations | **0** | **0** |
| T1591.002 Business Relationships | [DET0855](https://attack.mitre.org/detectionstrategies/DET0855) Detection of Business Relationships | **0** | **0** |
| T1591.003 Identify Business Tempo | [DET0849](https://attack.mitre.org/detectionstrategies/DET0849) Detection of Identify Business Tempo | **0** | **0** |
| T1591.004 Identify Roles | [DET0807](https://attack.mitre.org/detectionstrategies/DET0807) Detection of Identify Roles | **0** | 2 |
| T1592 Gather Victim Host Information | [DET0826](https://attack.mitre.org/detectionstrategies/DET0826) Detection of Gather Victim Host Information | **0** | 4 |
| T1592.001 Hardware | [DET0887](https://attack.mitre.org/detectionstrategies/DET0887) Detection of Hardware | **0** | 1 |
| T1592.002 Software | [DET0888](https://attack.mitre.org/detectionstrategies/DET0888) Detection of Software | **0** | 1 |
| T1592.003 Firmware | [DET0818](https://attack.mitre.org/detectionstrategies/DET0818) Detection of Firmware | **0** | **0** |
| T1592.004 Client Configurations | [DET0820](https://attack.mitre.org/detectionstrategies/DET0820) Detection of Client Configurations | **0** | 4 |
| T1593 Search Open Websites/Domains | [DET0856](https://attack.mitre.org/detectionstrategies/DET0856) Detection of Search Open Websites/Domains | **0** | **0** |
| T1593.001 Social Media | [DET0812](https://attack.mitre.org/detectionstrategies/DET0812) Detection of Social Media | **0** | **0** |
| T1593.002 Search Engines | [DET0811](https://attack.mitre.org/detectionstrategies/DET0811) Detection of Search Engines | **0** | **0** |
| T1593.003 Code Repositories | [DET0805](https://attack.mitre.org/detectionstrategies/DET0805) Detection of Code Repositories | **0** | 2 |
| T1594 Search Victim-Owned Websites | [DET0810](https://attack.mitre.org/detectionstrategies/DET0810) Detection of Search Victim-Owned Websites | **0** | **0** |
| T1595 Active Scanning | [DET0830](https://attack.mitre.org/detectionstrategies/DET0830) Detection of Active Scanning | 24 | 37 |
| T1595.001 Scanning IP Blocks | [DET0817](https://attack.mitre.org/detectionstrategies/DET0817) Detection of Scanning IP Blocks | 10 | 10 |
| T1595.002 Vulnerability Scanning | [DET0867](https://attack.mitre.org/detectionstrategies/DET0867) Detection of Vulnerability Scanning | 13 | 16 |
| T1595.003 Wordlist Scanning | [DET0868](https://attack.mitre.org/detectionstrategies/DET0868) Detection of Wordlist Scanning | 6 | 10 |
| T1596 Search Open Technical Databases | [DET0860](https://attack.mitre.org/detectionstrategies/DET0860) Detection of Search Open Technical Databases | **0** | **0** |
| T1596.001 DNS/Passive DNS | [DET0877](https://attack.mitre.org/detectionstrategies/DET0877) Detection of DNS/Passive DNS | **0** | **0** |
| T1596.002 WHOIS | [DET0832](https://attack.mitre.org/detectionstrategies/DET0832) Detection of WHOIS | **0** | **0** |
| T1596.003 Digital Certificates | [DET0831](https://attack.mitre.org/detectionstrategies/DET0831) Detection of Digital Certificates | **0** | **0** |
| T1596.004 CDNs | [DET0809](https://attack.mitre.org/detectionstrategies/DET0809) Detection of CDNs | **0** | **0** |
| T1596.005 Scan Databases | [DET0858](https://attack.mitre.org/detectionstrategies/DET0858) Detection of Scan Databases | **0** | **0** |
| T1597 Search Closed Sources | [DET0822](https://attack.mitre.org/detectionstrategies/DET0822) Detection of Search Closed Sources | **0** | **0** |
| T1597.001 Threat Intel Vendors | [DET0816](https://attack.mitre.org/detectionstrategies/DET0816) Detection of Threat Intel Vendors | **0** | **0** |
| T1597.002 Purchase Technical Data | [DET0880](https://attack.mitre.org/detectionstrategies/DET0880) Detection of Purchase Technical Data | **0** | **0** |
| T1598 Phishing for Information | [DET0823](https://attack.mitre.org/detectionstrategies/DET0823) Detection of Phishing for Information | 1 | 3 |
| T1598.001 Spearphishing Service | [DET0821](https://attack.mitre.org/detectionstrategies/DET0821) Detection of Spearphishing Service | **0** | **0** |
| T1598.002 Spearphishing Attachment | [DET0865](https://attack.mitre.org/detectionstrategies/DET0865) Detection of Spearphishing Attachment | **0** | 1 |
| T1598.003 Spearphishing Link | [DET0878](https://attack.mitre.org/detectionstrategies/DET0878) Detection of Spearphishing Link | **0** | **0** |
| T1598.004 Spearphishing Voice | [DET0886](https://attack.mitre.org/detectionstrategies/DET0886) Detection of Spearphishing Voice | **0** | **0** |
| T1681 Search Threat Vendor Data | [DET0866](https://attack.mitre.org/detectionstrategies/DET0866) Detection of Search Threat Vendor Data | **0** | **0** |
| T1682 Query Public AI Services | [DET0919](https://attack.mitre.org/detectionstrategies/DET0919) Detection of Query Public AI Services | **0** | **0** |

## Gaps

### Strategies without any rule

- [DET0857](https://attack.mitre.org/detectionstrategies/DET0857) Detection of Employee Names (T1589.003)
- [DET0828](https://attack.mitre.org/detectionstrategies/DET0828) Detection of Network Trust Dependencies (T1590.003)
- [DET0819](https://attack.mitre.org/detectionstrategies/DET0819) Detection of Network Topology (T1590.004)
- [DET0889](https://attack.mitre.org/detectionstrategies/DET0889) Detection of Network Security Appliances (T1590.006)
- [DET0890](https://attack.mitre.org/detectionstrategies/DET0890) Detection of Gather Victim Org Information (T1591)
- [DET0806](https://attack.mitre.org/detectionstrategies/DET0806) Detection of Determine Physical Locations (T1591.001)
- [DET0855](https://attack.mitre.org/detectionstrategies/DET0855) Detection of Business Relationships (T1591.002)
- [DET0849](https://attack.mitre.org/detectionstrategies/DET0849) Detection of Identify Business Tempo (T1591.003)
- [DET0818](https://attack.mitre.org/detectionstrategies/DET0818) Detection of Firmware (T1592.003)
- [DET0856](https://attack.mitre.org/detectionstrategies/DET0856) Detection of Search Open Websites/Domains (T1593)
- [DET0812](https://attack.mitre.org/detectionstrategies/DET0812) Detection of Social Media (T1593.001)
- [DET0811](https://attack.mitre.org/detectionstrategies/DET0811) Detection of Search Engines (T1593.002)
- [DET0810](https://attack.mitre.org/detectionstrategies/DET0810) Detection of Search Victim-Owned Websites (T1594)
- [DET0860](https://attack.mitre.org/detectionstrategies/DET0860) Detection of Search Open Technical Databases (T1596)
- [DET0877](https://attack.mitre.org/detectionstrategies/DET0877) Detection of DNS/Passive DNS (T1596.001)
- [DET0832](https://attack.mitre.org/detectionstrategies/DET0832) Detection of WHOIS (T1596.002)
- [DET0831](https://attack.mitre.org/detectionstrategies/DET0831) Detection of Digital Certificates (T1596.003)
- [DET0809](https://attack.mitre.org/detectionstrategies/DET0809) Detection of CDNs (T1596.004)
- [DET0858](https://attack.mitre.org/detectionstrategies/DET0858) Detection of Scan Databases (T1596.005)
- [DET0822](https://attack.mitre.org/detectionstrategies/DET0822) Detection of Search Closed Sources (T1597)
- [DET0816](https://attack.mitre.org/detectionstrategies/DET0816) Detection of Threat Intel Vendors (T1597.001)
- [DET0880](https://attack.mitre.org/detectionstrategies/DET0880) Detection of Purchase Technical Data (T1597.002)
- [DET0821](https://attack.mitre.org/detectionstrategies/DET0821) Detection of Spearphishing Service (T1598.001)
- [DET0878](https://attack.mitre.org/detectionstrategies/DET0878) Detection of Spearphishing Link (T1598.003)
- [DET0886](https://attack.mitre.org/detectionstrategies/DET0886) Detection of Spearphishing Voice (T1598.004)
- [DET0866](https://attack.mitre.org/detectionstrategies/DET0866) Detection of Search Threat Vendor Data (T1681)
- [DET0919](https://attack.mitre.org/detectionstrategies/DET0919) Detection of Query Public AI Services (T1682)

### Platforms without a rule, for strategies that have rules

- [DET0841](https://attack.mitre.org/detectionstrategies/DET0841) T1589: PRE (AN1973)
- [DET0813](https://attack.mitre.org/detectionstrategies/DET0813) T1589.001: PRE (AN1945)
- [DET0814](https://attack.mitre.org/detectionstrategies/DET0814) T1589.002: PRE (AN1946)
- [DET0869](https://attack.mitre.org/detectionstrategies/DET0869) T1590: PRE (AN2001)
- [DET0847](https://attack.mitre.org/detectionstrategies/DET0847) T1590.001: PRE (AN1979)
- [DET0843](https://attack.mitre.org/detectionstrategies/DET0843) T1590.002: PRE (AN1975)
- [DET0815](https://attack.mitre.org/detectionstrategies/DET0815) T1590.005: PRE (AN1947)
- [DET0807](https://attack.mitre.org/detectionstrategies/DET0807) T1591.004: PRE (AN1939)
- [DET0826](https://attack.mitre.org/detectionstrategies/DET0826) T1592: PRE (AN1958)
- [DET0887](https://attack.mitre.org/detectionstrategies/DET0887) T1592.001: PRE (AN2019)
- [DET0888](https://attack.mitre.org/detectionstrategies/DET0888) T1592.002: PRE (AN2020)
- [DET0820](https://attack.mitre.org/detectionstrategies/DET0820) T1592.004: PRE (AN1952)
- [DET0805](https://attack.mitre.org/detectionstrategies/DET0805) T1593.003: PRE (AN1937)
- [DET0865](https://attack.mitre.org/detectionstrategies/DET0865) T1598.002: PRE (AN1997)

## How rules were mapped

See `scripts/attack_mapping.py` for the method and the log source table.

| Mapping basis | Rules |
|---|---|
| platform+data component | 16 |
| platform | 5 |
| data component | 33 |
| technique only | 27 |
| no strategy | 6 |

- *platform+data component*: the rule's OS and log source match the analytic.
- *platform*: the OS matches, but the log source is not one the analytic lists.
- *data component*: a network sensor (proxy, DNS, flow, ...) whose data the analytic uses.
- *technique only*: the platform could not be tied to an analytic (e.g. cloud/SaaS or no OS given); the rule counts for the strategy only.
- *no strategy*: the rule has no technique ID.
