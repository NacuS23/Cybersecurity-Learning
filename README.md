# Cybersecurity & SOC Analyst Portfolio

**Based in the UK · Target role: Junior SOC Analyst / Security Operations Centre Analyst · [GitHub profile](https://github.com/NacuS23)**

Practical security investigations focused on Windows endpoints, authentication logs, network analysis and incident triage. My work combines read-only investigations on a Windows computer with clearly labelled simulated SOC cases.

## Selected investigations

| Case study | Evidence type | Skills demonstrated |
| --- | --- | --- |
| [Windows authentication logs](02-endpoint-investigation/day-48-windows-authentication-log-investigation/README.md) | Windows event data | Logon types, 4624/4625, session context |
| [Defender and PowerShell event timeline](02-endpoint-investigation/day-47-windows-event-correlation-timeline/README.md) | Windows event data | Event correlation, timing, evidence limitations |
| [Administrator account review](02-endpoint-investigation/day-50-windows-account-and-admin-membership/README.md) | Windows account checks | Local privilege review, account status, 4720/4732 |
| [Service installation investigation](02-endpoint-investigation/day-52-windows-service-installation-investigation/README.md) | Windows System Event 7045 and executable signatures | Service persistence, publisher validation, SOC triage |
| [Authentication alert investigation with KQL](02-endpoint-investigation/day-53-first-siem-investigation-kql/README.md) | Simulated sign-ins | Failure-to-success patterns, KQL filtering |
| [Password-spraying analysis](02-endpoint-investigation/day-54-kql-password-spraying-triage/README.md) | Simulated aggregated sign-ins | `summarize`, `count()`, `dcount()`, account correlation |
| [Multi-account sign-in correlation](02-endpoint-investigation/day-55-multi-account-signin-correlation/README.md) | Simulated sign-in timeline, worked case | `countif()`, success correlation, incident triage |
| [KQL five-minute window detection](02-endpoint-investigation/day-56-kql-time-window-detection/README.md) | Reproducible synthetic KQL dataset, browser run pending | `bin()`, time windows, threshold filtering |
| [KQL verification and failure-to-success correlation](02-endpoint-investigation/day-57-browser-kql-verification/README.md) | Synthetic query files with locally checked expected results; KQL browser run pending | `count_distinct()`, `join`, query QA and risk interpretation |
| [Executed Windows logon detector](02-endpoint-investigation/day-59-windows-logon-detection-prototype/README.md) | Python code executed against 41 synthetic 4624/4625 logons; 9 passing tests | Rolling windows, login correlation, false-positive tests |
| [Windows Security log collection and validation](02-endpoint-investigation/day-60-windows-authentication-collection/README.md) | Python validator executed on nine synthetic logons; 11 passing tests, PowerShell collection pending | 4624/4625 extraction, privacy, evidence validation |
| [Real Windows logon-type investigation](02-endpoint-investigation/day-61-real-windows-logon-type-investigation/README.md) | User-executed Windows Security event data, 68 grouped successful logons | 4624/4625 triage, type 5/7/11/2, evidence limits |
| [Privileged logon correlation](02-endpoint-investigation/day-62-privileged-logon-correlation/README.md) | User-executed real Windows Security queries: 77 matching 4672 events, 68 service-type | Matching 4624/4672 by Logon ID and host; evidence limits |
| [Sensitive privilege-list triage](02-endpoint-investigation/day-63-windows-privilege-list-triage/README.md) | User-executed 4672 Security-log query: 12 events, 12 privilege names, 135 appearances | Privilege assignment vs. use, risk context, privacy-aware reporting |
| [Windows 4672 account-category ambiguity lab](02-endpoint-investigation/day-64-4672-account-category-hypotheses/README.md) | Two simulated 4672 datasets with identical privilege totals; 12 executed Python tests | Well-known SIDs, account triage, privacy-safe validation |
| [Privileged account correlation and safeguards](02-endpoint-investigation/day-65-privileged-logon-account-correlation/README.md) | Executed Python model on 14 fictional 4624/4672 events; 12 unit tests passed | Host/Logon ID/SID matching, ambiguity detection, private Windows follow-up |
| [Privileged logon baseline comparison](02-endpoint-investigation/day-66-privileged-logon-baseline-triage/README.md) | Python exercised on two fictional 12-event category summaries; 14 unit tests passed | Comparing baselines, type 10 context, safe triage without compromise claims |
| [Windows 4688 process-creation triage](02-endpoint-investigation/day-67-windows-process-creation-triage/README.md) | 13 fictional process events; executed detector and 15 passing Python tests | Office-to-script parent–child detection, false positives, auditing readiness |
| [Real Windows process-audit readiness](02-endpoint-investigation/day-68-real-windows-process-audit-readiness/README.md) | Learner-executed Windows `auditpol`: Process Creation No Auditing, 0 Event 4688 records | Telemetry gap diagnosis, audit configuration, safe optional validation |
| [Real Windows 4688 process logging and Notepad validation](02-endpoint-investigation/day-69-real-windows-process-creation-verified/README.md) | User-executed: auditing enabled, 8 initial records with parent/child names; subsequent 19 records, 2 Notepad matches | Close telemetry gap, validate benign test process, evidence limitations |
| [Privacy-safe 4688 process-chain classification](02-endpoint-investigation/day-70-4688-process-chain-aggregate-triage/README.md) | Python ran on 20 fictional normalized Event 4688 records; 18 passing tests; Windows query pending | Parent–child rules, false-positive controls, incomplete-data and privacy handling |
| [Process and logon context](02-endpoint-investigation/day-71-process-logon-context/README.md) | Seven fictional correlation cases executed in JavaScript | Session matching, ambiguity, time boundaries |
| [SOC incident timeline](02-endpoint-investigation/day-72-incident-timeline/README.md) | Fictional 4624/4672/4688 records; 12 passing assertions | Timeline reconstruction, privilege context, identity and boot boundaries |
| [Day 73 Windows brute-force triage](02-endpoint-investigation/day-73-windows-brute-force-triage/README.md) | Real Windows audit policy and five 4624 service logons; no matching 4625 records; separate simulated case | Authentication triage, evidence limitations, incident response |
| [Day 74 password spraying and incident response](02-endpoint-investigation/day-74-password-spraying-incident-response/README.md) | Learner-run 30-day PowerShell query returned blank output; separate fictional SOC case | Multi-account triage, persistence, email forwarding, exfiltration response |
| [Day 75 data exfiltration triage](02-endpoint-investigation/day-75-data-exfiltration-triage/README.md) | Two real Windows network snapshots and valid Blizzard executable signature; separate fictional case | Traffic counter deltas, attribution limits, process identity, incident response |
| [Day 83 SIEM alert investigation and event correlation](02-endpoint-investigation/day-83-siem-alert-investigation-correlation/README.md) | Assistant-guided fictional SIEM scenario; learner answers and coaching feedback recorded; no live SIEM or telemetry | Alert triage, process/DNS/network correlation, Base64 inspection, evidence preservation and incident response |
| [Day 82 SOC incident report](02-endpoint-investigation/day-82-soc-incident-report/README.md) | Assistant-worked fictional incident report; eight consistency checks passed; no live evidence | Executive summary, evidence register, timeline, severity, escalation and closure criteria |
| [Day 81 DNS incident response and containment](02-endpoint-investigation/day-81-dns-incident-response-containment/README.md) | Assistant-worked fictional incident; five scenario consistency checks passed; no live containment | Alert validation, evidence preservation, scoped containment, recovery and incident reporting |
| [Day 80 DNS beaconing threat hunt](02-endpoint-investigation/day-80-dns-beaconing-threat-hunt/README.md) | Simulated hunt on fictional DNS records; Python hunt script with 5 passing tests; no live telemetry | Hypothesis-driven hunting, beacon timing and jitter, coefficient of variation, Sysmon Event 22, baselining |
| [Day 79 DNS tunnelling detection](02-endpoint-investigation/day-79-dns-tunnelling-detection/README.md) | Assistant-worked fictional dataset; four calculation checks passed; no packet capture | Query length, label entropy, TXT volume, NXDOMAIN and frequency analysis |
| [Day 78 DNS threat detection](02-endpoint-investigation/day-78-dns-threat-detection/README.md) | Assistant-worked fictional DNS dataset; no new Windows DNS telemetry | DNS tunnelling, beaconing, DGA indicators, evidence correlation |
| [Day 77 IP reputation and threat intelligence](02-endpoint-investigation/day-77-ip-reputation-threat-intelligence/README.md) | Assistant-worked fictional case using documentation-range IPs; no live reputation lookups | Threat-intelligence enrichment, confidence, false positives, evidence correlation |
| [Day 76 process-level network monitoring](02-endpoint-investigation/day-76-process-network-monitoring/README.md) | Assistant-worked fictional 60-second sample; five calculation checks passed; live Windows follow-up pending | Process byte attribution, rate interpretation, destination triage |
| [KQL detection unit tests and false-positive controls](02-endpoint-investigation/day-58-kql-detection-unit-tests/README.md) | 24 synthetic sign-ins; independently checked expected outputs, real KQL run pending | `toscalar()`, `materialize()`, joins, positive/negative testing |
| [Windows Security event investigation](practical-labs/2026-09-20-windows-security-event-log-investigation/README.md) | Windows event data | Authentication, privilege context, event correlation |

## Current technical project

**Day 85:** [Wazuh server install and first-access hardening](03-siem-wazuh-lab/day-85-wazuh-server-install/README.md) — prepared procedure for the Wazuh 5.0.0 OVA: hash verification, VirtualBox settings, credential rotation and dashboard access. Not yet executed.

**Day 84:** [Wazuh home lab design and host readiness](03-siem-wazuh-lab/day-84-wazuh-lab-design/README.md) — planned architecture, sizing and security considerations for the Days 84–90 Wazuh lab; host check and learner answers pending. Nothing installed yet.

**Day 83:** [SIEM alert investigation and event correlation](02-endpoint-investigation/day-83-siem-alert-investigation-correlation/README.md) — assistant-guided fictional SIEM investigation; learner answers and feedback recorded; no live SIEM or telemetry.

**Day 82:** [SOC incident report](02-endpoint-investigation/day-82-soc-incident-report/README.md) — assistant-completed fictional incident report; eight report consistency checks passed. No live evidence or containment actions were performed.

**Day 81:** [DNS incident response and containment](02-endpoint-investigation/day-81-dns-incident-response-containment/README.md) — assistant-completed fictional SOC case; five scenario consistency checks passed. No real endpoint telemetry, isolation, blocking or recovery actions were performed.

**Day 80:** [DNS beaconing threat hunt](02-endpoint-investigation/day-80-dns-beaconing-threat-hunt/README.md) — simulated hunt that flagged a 5-minute beacon by timing regularity (CV), separated it from a benign updater, and set out Sysmon Event 22/3 next steps.

**Day 79:** [DNS tunnelling detection](02-endpoint-investigation/day-79-dns-tunnelling-detection/README.md) — assistant-completed fictional dataset with four calculation checks; Windows DNS telemetry and packet capture remain pending.

**Day 78:** [DNS threat detection](02-endpoint-investigation/day-78-dns-threat-detection/README.md) — assistant-completed fictional DNS case; Windows DNS telemetry and live lookups remain pending.

**Day 77:** [IP reputation and network threat intelligence](02-endpoint-investigation/day-77-ip-reputation-threat-intelligence/README.md) — assistant-completed fictional case using documentation-range IPs; live reputation lookups and learner-run Windows checks remain pending.

**Day 76:** [Process-level network monitoring](02-endpoint-investigation/day-76-process-network-monitoring/README.md) — assistant-completed worked simulation with five executed calculation checks. Real process-level traffic measurement and independent learner assessment remain pending.

**Day 75:** [Data exfiltration triage](02-endpoint-investigation/day-75-data-exfiltration-triage/README.md) — real Wi-Fi counter differences of 6.96 MiB sent and 566.87 MiB received, Steam connections increased from 3 to 93, and Battle.net Agent.exe signature verified. Process-level byte attribution remains unverified; no confirmed exfiltration. Assessment: 67%.

**Day 74:** [Password spraying and incident response](02-endpoint-investigation/day-74-password-spraying-incident-response/README.md) — learner ran a 30-day failed-logon grouping query with blank output; suppressed errors limit interpretation. Separate simulated investigation scored 85%.

**Latest real Windows exercise:** [Day 73 authentication triage](02-endpoint-investigation/day-73-windows-brute-force-triage/README.md) — current Success and Failure logon auditing verified, five SYSTEM service logons examined, no matching failed logons in the seven-day query. Combined learning assessment: 93%; no compromise established.

**Day 69 real Windows milestone:** The learner enabled Process Creation Success auditing on their own computer, verified eight initial Event 4688 records with parent and child names, then collected 19 process-creation events including **two Notepad matches** during a benign test. Read the [observations and limitations](02-endpoint-investigation/day-69-real-windows-process-creation-verified/README.md). No suspicious process chains or security compromise have been established.

**Day 68 historical baseline:** [Process Creation auditing was previously disabled](02-endpoint-investigation/day-68-real-windows-process-audit-readiness/README.md) (`No Auditing`, zero Event 4688 records). **Day 69 confirms the learner subsequently enabled auditing and verified new records.** The historical gap is resolved in the observed later sample.

**Latest worked practice:** [Day 70 privacy-safe process-chain triage](02-endpoint-investigation/day-70-4688-process-chain-aggregate-triage/README.md) — locally executed Python categorisation of 20 fictional Event 4688 records, 18 passing tests, and a prepared aggregate-only PowerShell review. Day 69 established real Windows 4688 logging, but Day 70's parent–child categories **have not been collected on the learner's laptop**.

The [Day 61 real-Windows logon review](02-endpoint-investigation/day-61-real-windows-logon-type-investigation/README.md), [Day 62 privileged-logon correlation](02-endpoint-investigation/day-62-privileged-logon-correlation/README.md), and [Day 63 privilege-list analysis](02-endpoint-investigation/day-63-windows-privilege-list-triage/README.md) document read-only, user-executed Security log queries. [Day 66](02-endpoint-investigation/day-66-privileged-logon-baseline-triage/README.md) adds a locally executed, **synthetic** category-baseline comparison: same total events but two new patterns identified for contextual review. This is not a real-Windows finding. [Day 64](02-endpoint-investigation/day-64-4672-account-category-hypotheses/README.md) and [Day 65](02-endpoint-investigation/day-65-privileged-logon-account-correlation/README.md) add **executed synthetic-data tests** illustrating account-category ambiguity and careful 4624/4672 correlation. The genuine account-category check on the Windows PC remains pending. Day 62 correlated **77 Event 4672 records with nearby successful 4624 events**, mainly service logons (68). Only aggregated results were shared; these are genuine endpoint observations, not synthetic SIEM results or evidence of compromise.

The [Day 59 detection prototype](02-endpoint-investigation/day-59-windows-logon-detection-prototype/README.md) and [Day 60 collector/validator](02-endpoint-investigation/day-60-windows-authentication-collection/README.md) have executed Python tests on synthetic data. Day 60's Windows PowerShell collector is supplied for authorised local use, **not yet run on a real PC**. Neither lesson is a deployed SIEM or production detection. The planned Wazuh lab remains the next infrastructure milestone.

### [Windows SIEM and Custom Detection Home Lab](projects/windows-siem-detection-lab/README.md)

**Status: Planned — not yet deployed.** The goal is to set up a free, open-source SIEM using Wazuh, ingest Windows events, investigate authentication activity, create and test an original alert rule, and document the results. No real SIEM ingestion or rule execution is claimed yet.

Reproducible [KQL time-window](02-endpoint-investigation/day-56-kql-time-window-detection/README.md) and [failure-to-success correlation](02-endpoint-investigation/day-57-browser-kql-verification/README.md) exercises are prepared for independent execution in Microsoft's free public Azure Data Explorer environment. Expected results were checked locally, but the **real KQL browser runs remain pending**; these are not production Sentinel investigations.

## Technical skills

**Windows and endpoint investigation:** PowerShell, `Get-WinEvent`, `Get-Process`, `Get-NetTCPConnection`, Windows Defender, Authenticode signatures, service and scheduled-task analysis.

**Network security:** DNS, ARP, TCP/IP, TLS, firewalls, process-to-connection correlation, packet interpretation.

**SOC methods:** Authentication log triage, event timelines, suspicious process investigation, persistence mechanisms, evidence-based reporting, and introductory KQL.

## Evidence and lab status

The [Practical Lab Register](practical-labs/README.md) records **23 dated exercises**: **21 completed**, **one pending evidence**, and **one partial** (audit: 16 November 2026).

Open work:
- [TCP ports and handshake](practical-labs/2026-09-22-tcp-ports-handshake/README.md): actual port numbers and correlated process evidence remain pending.
- [Npcap scheduled-task investigation](practical-labs/2026-11-10-npcap-watchdog-scheduled-task-triage/README.md): task trigger, script contents and execution history remain unverified.

Completing an exercise means completing its stated scope, **not** proving that an entire system is secure. Simulated case studies and collected endpoint evidence are clearly distinguished.

## Repository sections

| Area | Contents |
| --- | --- |
| [Networking fundamentals](01-networking-fundamentals/) | DNS, ARP, TCP/UDP, firewalls, TLS and connection troubleshooting |
| [Windows endpoint investigations](02-endpoint-investigation/) | Processes, services, event logs, persistence, Defender and KQL exercises |
| [Practical lab register](practical-labs/README.md) | Date-organised exercises, evidence types and completion statuses |
| [SIEM home lab project](projects/windows-siem-detection-lab/README.md) | Proposed architecture, checklist and untested detection use case |
| [TryHackMe study record](tryhackme/README.md) | Selected completed beginner learning; platform use is optional |
| [Learning journal](notes/learning-journal.md) | Archived chronological learning notes |

## Professional development

My next priority is independently querying real data in a safe lab, deploying a SIEM and validating one detection rule. **CompTIA Security+** is a possible future certification goal; no professional cybersecurity certification is claimed as completed. I am prioritising practical evidence before deciding whether to purchase an exam or subscription.

---

*Learning portfolio for entry-level SOC work. Case studies are training investigations and are not representations of paid SOC employment.*
