# Detection coverage: Resource Development (TA0042)

Built from `MITRE ATT&CK Detection Rules - Resource Development.csv` and MITRE ATT&CK Enterprise v20.1 by `scripts/coverage.py`. Refreshed together with the rules CSV.

- Detection strategies with at least one rule: **21 of 51**
- Analytics (strategy x platform) with at least one rule: **0 of 51**
- Rules that map to a Resource Development strategy: 105 of 108

## Per platform

| Platform | Analytics with rules | Gaps |
|---|---|---|
| PRE | 0 of 51 | 51 |

## Matrix

Number of rules per analytic. **0** is a gap; a blank cell means ATT&CK has no analytic for that platform. The Strategy column counts every rule for the technique, also rules that could not be tied to a platform. Rules from network sensors (proxy, DNS, flow, web/WAF logs) count for every platform whose analytic uses that data, so those columns can be high for network-observable techniques.

| Technique | Detection strategy | PRE | Strategy |
|---|---|---|---|
| T1583 Acquire Infrastructure | [DET0895](https://attack.mitre.org/detectionstrategies/DET0895) Detection of Acquire Infrastructure | **0** | 4 |
| T1583.001 Domains | [DET0892](https://attack.mitre.org/detectionstrategies/DET0892) Detection of Domains | **0** | 2 |
| T1583.002 DNS Server | [DET0862](https://attack.mitre.org/detectionstrategies/DET0862) Detection of DNS Server | **0** | **0** |
| T1583.003 Virtual Private Server | [DET0838](https://attack.mitre.org/detectionstrategies/DET0838) Detection of Virtual Private Server | **0** | **0** |
| T1583.004 Server | [DET0871](https://attack.mitre.org/detectionstrategies/DET0871) Detection of Server | **0** | **0** |
| T1583.005 Botnet | [DET0837](https://attack.mitre.org/detectionstrategies/DET0837) Detection of Botnet | **0** | **0** |
| T1583.006 Web Services | [DET0896](https://attack.mitre.org/detectionstrategies/DET0896) Detection of Web Services | **0** | 2 |
| T1583.007 Serverless | [DET0829](https://attack.mitre.org/detectionstrategies/DET0829) Detection of Serverless | **0** | **0** |
| T1583.008 Malvertising | [DET0836](https://attack.mitre.org/detectionstrategies/DET0836) Detection of Malvertising | **0** | **0** |
| T1584 Compromise Infrastructure | [DET0885](https://attack.mitre.org/detectionstrategies/DET0885) Detection of Compromise Infrastructure | **0** | 6 |
| T1584.001 Domains | [DET0863](https://attack.mitre.org/detectionstrategies/DET0863) Detection of Domains | **0** | 3 |
| T1584.002 DNS Server | [DET0891](https://attack.mitre.org/detectionstrategies/DET0891) Detection of DNS Server | **0** | **0** |
| T1584.003 Virtual Private Server | [DET0854](https://attack.mitre.org/detectionstrategies/DET0854) Detection of Virtual Private Server | **0** | **0** |
| T1584.004 Server | [DET0874](https://attack.mitre.org/detectionstrategies/DET0874) Detection of Server | **0** | **0** |
| T1584.005 Botnet | [DET0883](https://attack.mitre.org/detectionstrategies/DET0883) Detection of Botnet | **0** | **0** |
| T1584.006 Web Services | [DET0882](https://attack.mitre.org/detectionstrategies/DET0882) Detection of Web Services | **0** | **0** |
| T1584.007 Serverless | [DET0864](https://attack.mitre.org/detectionstrategies/DET0864) Detection of Serverless | **0** | **0** |
| T1584.008 Network Devices | [DET0859](https://attack.mitre.org/detectionstrategies/DET0859) Detection of Network Devices | **0** | **0** |
| T1585 Establish Accounts | [DET0873](https://attack.mitre.org/detectionstrategies/DET0873) Detection of Establish Accounts | **0** | 1 |
| T1585.001 Social Media Accounts | [DET0851](https://attack.mitre.org/detectionstrategies/DET0851) Detection of Social Media Accounts | **0** | **0** |
| T1585.002 Email Accounts | [DET0835](https://attack.mitre.org/detectionstrategies/DET0835) Detection of Email Accounts | **0** | **0** |
| T1585.003 Cloud Accounts | [DET0846](https://attack.mitre.org/detectionstrategies/DET0846) Detection of Cloud Accounts | **0** | **0** |
| T1586 Compromise Accounts | [DET0876](https://attack.mitre.org/detectionstrategies/DET0876) Detection of Compromise Accounts | **0** | 4 |
| T1586.001 Social Media Accounts | [DET0870](https://attack.mitre.org/detectionstrategies/DET0870) Detection of Social Media Accounts | **0** | 1 |
| T1586.002 Email Accounts | [DET0861](https://attack.mitre.org/detectionstrategies/DET0861) Detection of Email Accounts | **0** | **0** |
| T1586.003 Cloud Accounts | [DET0879](https://attack.mitre.org/detectionstrategies/DET0879) Detection of Cloud Accounts | **0** | 40 |
| T1587 Develop Capabilities | [DET0853](https://attack.mitre.org/detectionstrategies/DET0853) Detection of Develop Capabilities | **0** | 5 |
| T1587.001 Malware | [DET0872](https://attack.mitre.org/detectionstrategies/DET0872) Detection of Malware | **0** | 9 |
| T1587.002 Code Signing Certificates | [DET0833](https://attack.mitre.org/detectionstrategies/DET0833) Detection of Code Signing Certificates | **0** | 1 |
| T1587.003 Digital Certificates | [DET0844](https://attack.mitre.org/detectionstrategies/DET0844) Detection of Digital Certificates | **0** | 1 |
| T1587.004 Exploits | [DET0894](https://attack.mitre.org/detectionstrategies/DET0894) Detection of Exploits | **0** | **0** |
| T1588 Obtain Capabilities | [DET0850](https://attack.mitre.org/detectionstrategies/DET0850) Detection of Obtain Capabilities | **0** | 4 |
| T1588.001 Malware | [DET0845](https://attack.mitre.org/detectionstrategies/DET0845) Detection of Malware | **0** | 2 |
| T1588.002 Tool | [DET0852](https://attack.mitre.org/detectionstrategies/DET0852) Detection of Tool | **0** | 13 |
| T1588.003 Code Signing Certificates | [DET0875](https://attack.mitre.org/detectionstrategies/DET0875) Detection of Code Signing Certificates | **0** | **0** |
| T1588.004 Digital Certificates | [DET0848](https://attack.mitre.org/detectionstrategies/DET0848) Detection of Digital Certificates | **0** | 1 |
| T1588.005 Exploits | [DET0827](https://attack.mitre.org/detectionstrategies/DET0827) Detection of Exploits | **0** | **0** |
| T1588.006 Vulnerabilities | [DET0808](https://attack.mitre.org/detectionstrategies/DET0808) Detection of Vulnerabilities | **0** | **0** |
| T1588.007 Artificial Intelligence | [DET0842](https://attack.mitre.org/detectionstrategies/DET0842) Detection of Artificial Intelligence | **0** | **0** |
| T1608 Stage Capabilities | [DET0839](https://attack.mitre.org/detectionstrategies/DET0839) Detection of Stage Capabilities | **0** | 14 |
| T1608.001 Upload Malware | [DET0824](https://attack.mitre.org/detectionstrategies/DET0824) Detection of Upload Malware | **0** | 3 |
| T1608.002 Upload Tool | [DET0834](https://attack.mitre.org/detectionstrategies/DET0834) Detection of Upload Tool | **0** | 1 |
| T1608.003 Install Digital Certificate | [DET0840](https://attack.mitre.org/detectionstrategies/DET0840) Detection of Install Digital Certificate | **0** | 1 |
| T1608.004 Drive-by Target | [DET0825](https://attack.mitre.org/detectionstrategies/DET0825) Detection of Drive-by Target | **0** | **0** |
| T1608.005 Link Target | [DET0893](https://attack.mitre.org/detectionstrategies/DET0893) Detection of Link Target | **0** | **0** |
| T1608.006 SEO Poisoning | [DET0881](https://attack.mitre.org/detectionstrategies/DET0881) Detection of SEO Poisoning | **0** | **0** |
| T1608.007 AI Result Poisoning | [DET0922](https://attack.mitre.org/detectionstrategies/DET0922) Detection of AI Result Poisoning | **0** | **0** |
| T1650 Acquire Access | [DET0884](https://attack.mitre.org/detectionstrategies/DET0884) Detection of Acquire Access | **0** | **0** |
| T1683 Generate Content | [DET0916](https://attack.mitre.org/detectionstrategies/DET0916) Detection of Generate Content | **0** | **0** |
| T1683.001 Written Content | [DET0917](https://attack.mitre.org/detectionstrategies/DET0917) Detection of Written Content | **0** | **0** |
| T1683.002 Audio-Visual Content | [DET0918](https://attack.mitre.org/detectionstrategies/DET0918) Detection of Audio-Visual Content | **0** | **0** |

## Gaps

### Strategies without any rule

- [DET0862](https://attack.mitre.org/detectionstrategies/DET0862) Detection of DNS Server (T1583.002)
- [DET0838](https://attack.mitre.org/detectionstrategies/DET0838) Detection of Virtual Private Server (T1583.003)
- [DET0871](https://attack.mitre.org/detectionstrategies/DET0871) Detection of Server (T1583.004)
- [DET0837](https://attack.mitre.org/detectionstrategies/DET0837) Detection of Botnet (T1583.005)
- [DET0829](https://attack.mitre.org/detectionstrategies/DET0829) Detection of Serverless (T1583.007)
- [DET0836](https://attack.mitre.org/detectionstrategies/DET0836) Detection of Malvertising (T1583.008)
- [DET0891](https://attack.mitre.org/detectionstrategies/DET0891) Detection of DNS Server (T1584.002)
- [DET0854](https://attack.mitre.org/detectionstrategies/DET0854) Detection of Virtual Private Server (T1584.003)
- [DET0874](https://attack.mitre.org/detectionstrategies/DET0874) Detection of Server (T1584.004)
- [DET0883](https://attack.mitre.org/detectionstrategies/DET0883) Detection of Botnet (T1584.005)
- [DET0882](https://attack.mitre.org/detectionstrategies/DET0882) Detection of Web Services (T1584.006)
- [DET0864](https://attack.mitre.org/detectionstrategies/DET0864) Detection of Serverless (T1584.007)
- [DET0859](https://attack.mitre.org/detectionstrategies/DET0859) Detection of Network Devices (T1584.008)
- [DET0851](https://attack.mitre.org/detectionstrategies/DET0851) Detection of Social Media Accounts (T1585.001)
- [DET0835](https://attack.mitre.org/detectionstrategies/DET0835) Detection of Email Accounts (T1585.002)
- [DET0846](https://attack.mitre.org/detectionstrategies/DET0846) Detection of Cloud Accounts (T1585.003)
- [DET0861](https://attack.mitre.org/detectionstrategies/DET0861) Detection of Email Accounts (T1586.002)
- [DET0894](https://attack.mitre.org/detectionstrategies/DET0894) Detection of Exploits (T1587.004)
- [DET0875](https://attack.mitre.org/detectionstrategies/DET0875) Detection of Code Signing Certificates (T1588.003)
- [DET0827](https://attack.mitre.org/detectionstrategies/DET0827) Detection of Exploits (T1588.005)
- [DET0808](https://attack.mitre.org/detectionstrategies/DET0808) Detection of Vulnerabilities (T1588.006)
- [DET0842](https://attack.mitre.org/detectionstrategies/DET0842) Detection of Artificial Intelligence (T1588.007)
- [DET0825](https://attack.mitre.org/detectionstrategies/DET0825) Detection of Drive-by Target (T1608.004)
- [DET0893](https://attack.mitre.org/detectionstrategies/DET0893) Detection of Link Target (T1608.005)
- [DET0881](https://attack.mitre.org/detectionstrategies/DET0881) Detection of SEO Poisoning (T1608.006)
- [DET0922](https://attack.mitre.org/detectionstrategies/DET0922) Detection of AI Result Poisoning (T1608.007)
- [DET0884](https://attack.mitre.org/detectionstrategies/DET0884) Detection of Acquire Access (T1650)
- [DET0916](https://attack.mitre.org/detectionstrategies/DET0916) Detection of Generate Content (T1683)
- [DET0917](https://attack.mitre.org/detectionstrategies/DET0917) Detection of Written Content (T1683.001)
- [DET0918](https://attack.mitre.org/detectionstrategies/DET0918) Detection of Audio-Visual Content (T1683.002)

### Platforms without a rule, for strategies that have rules

- [DET0895](https://attack.mitre.org/detectionstrategies/DET0895) T1583: PRE (AN2027)
- [DET0892](https://attack.mitre.org/detectionstrategies/DET0892) T1583.001: PRE (AN2024)
- [DET0896](https://attack.mitre.org/detectionstrategies/DET0896) T1583.006: PRE (AN2028)
- [DET0885](https://attack.mitre.org/detectionstrategies/DET0885) T1584: PRE (AN2017)
- [DET0863](https://attack.mitre.org/detectionstrategies/DET0863) T1584.001: PRE (AN1995)
- [DET0873](https://attack.mitre.org/detectionstrategies/DET0873) T1585: PRE (AN2005)
- [DET0876](https://attack.mitre.org/detectionstrategies/DET0876) T1586: PRE (AN2008)
- [DET0870](https://attack.mitre.org/detectionstrategies/DET0870) T1586.001: PRE (AN2002)
- [DET0879](https://attack.mitre.org/detectionstrategies/DET0879) T1586.003: PRE (AN2011)
- [DET0853](https://attack.mitre.org/detectionstrategies/DET0853) T1587: PRE (AN1985)
- [DET0872](https://attack.mitre.org/detectionstrategies/DET0872) T1587.001: PRE (AN2004)
- [DET0833](https://attack.mitre.org/detectionstrategies/DET0833) T1587.002: PRE (AN1965)
- [DET0844](https://attack.mitre.org/detectionstrategies/DET0844) T1587.003: PRE (AN1976)
- [DET0850](https://attack.mitre.org/detectionstrategies/DET0850) T1588: PRE (AN1982)
- [DET0845](https://attack.mitre.org/detectionstrategies/DET0845) T1588.001: PRE (AN1977)
- [DET0852](https://attack.mitre.org/detectionstrategies/DET0852) T1588.002: PRE (AN1984)
- [DET0848](https://attack.mitre.org/detectionstrategies/DET0848) T1588.004: PRE (AN1980)
- [DET0839](https://attack.mitre.org/detectionstrategies/DET0839) T1608: PRE (AN1971)
- [DET0824](https://attack.mitre.org/detectionstrategies/DET0824) T1608.001: PRE (AN1956)
- [DET0834](https://attack.mitre.org/detectionstrategies/DET0834) T1608.002: PRE (AN1966)
- [DET0840](https://attack.mitre.org/detectionstrategies/DET0840) T1608.003: PRE (AN1972)

## How rules were mapped

See `scripts/attack_mapping.py` for the method and the log source table.

| Mapping basis | Rules |
|---|---|
| platform+data component | 36 |
| platform | 8 |
| data component | 4 |
| technique only | 59 |
| no strategy | 1 |

- *platform+data component*: the rule's OS and log source match the analytic.
- *platform*: the OS matches, but the log source is not one the analytic lists.
- *data component*: a network sensor (proxy, DNS, flow, ...) whose data the analytic uses.
- *technique only*: the platform could not be tied to an analytic (e.g. cloud/SaaS or no OS given); the rule counts for the strategy only.
- *no strategy*: the rule has no technique ID.
