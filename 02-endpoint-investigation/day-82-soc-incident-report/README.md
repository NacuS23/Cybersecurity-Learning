# Day 82 — Writing a SOC incident report

17 December 2026. Assistant-completed simulated SOC report based on the fictional DNS incident from Day 81. No live endpoint, resolver, EDR or packet-capture evidence was collected.

## Objective

Produce a concise, evidence-led incident report suitable for escalation to a senior analyst or incident-response lead. Separate observed facts, interpretation, unknowns and recommended actions.

## 1. Incident summary

| Field | Report entry |
| --- | --- |
| Incident ID | TRAIN-DNS-082 |
| Title | Suspected DNS tunnelling from WS-102 |
| Status | Open — simulated training case |
| Priority | High (provisional; subject to local severity matrix) |
| Confidence | Moderate suspicion; not confirmed |
| Affected asset | WS-102 (fictional workstation) |
| Account | CORP\analyst1 (fictional standard user) |
| Detection source | Fictional DNS analytics alert and endpoint context |
| Primary concern | Possible DNS tunnelling / attempted data exfiltration |
| Report author | Training exercise |

## 2. Executive summary

A fictional workstation, WS-102, generated a high volume of DNS queries to long, random-looking subdomains beneath the unfamiliar parent domain `tunnel.example`. The sample recorded 420 queries in ten minutes, including 180 TXT queries and 12 NXDOMAIN responses. The scenario also supplied a potentially unusual process relationship: `powershell.exe` launched by `invoice_viewer.exe` from a user Downloads folder.

The combined pattern warrants prompt investigation and escalation. DNS tunnelling and possible data exfiltration are hypotheses, not confirmed findings. The scenario contains no packet payload, file-content evidence, confirmed malicious binary, or validated external destination. No conclusion can be made about what data, if any, left the workstation.

**Recommended disposition:** Keep the case open as a high-priority suspected incident. Preserve endpoint and resolver evidence, confirm process identity and timeline, scope for other affected hosts, and use approved EDR/network controls to isolate WS-102 if the activity is ongoing or the incident lead authorises containment.

## 3. Evidence register

All entries below are fictional scenario inputs inherited from Day 81.

| Evidence ID | Source | Simulated finding | Reliability / limitation |
| --- | --- | --- | --- |
| E-01 | DNS analytics | 420 queries to subdomains beneath `tunnel.example` in 10 minutes | Aggregate only; raw query/response records not supplied |
| E-02 | DNS analytics | 180 TXT queries | Record type alone is not proof of tunnelling |
| E-03 | DNS analytics | 12 NXDOMAIN responses | Need raw response correlation and baseline |
| E-04 | Endpoint process context | `powershell.exe` parent reported as `invoice_viewer.exe` | PID, command line, signature, hash and event timestamps not supplied |
| E-05 | Endpoint path context | Parent image path reported under user's Downloads folder | Path is a risk indicator, not proof of maliciousness |
| E-06 | Asset/user context | WS-102 / CORP\analyst1 | Fictional identity; no corroborating identity logs |

No real files, hashes, packet captures, Windows events, DNS resolver logs or EDR records were examined for this exercise.

## 4. Simulated timeline

The case input gives a ten-minute DNS observation window but no exact wall-clock timestamps. The timeline therefore uses relative ordering only; it does not invent event times.

1. **T0 — Activity begins:** WS-102 starts generating queries beneath `tunnel.example` (exact start time unavailable).
2. **T0 to T+10 min — DNS burst:** 420 queries are recorded, including 180 TXT requests and 12 NXDOMAIN responses.
3. **During the same scenario — Process context:** `powershell.exe` is reported as a child of `invoice_viewer.exe`; exact process start time and relation to the DNS burst are unverified.
4. **Triage — Alert assessed:** The combined DNS and process indicators are judged suspicious and escalated for validation.
5. **Current status — Pending evidence:** No actual containment, blocking, credential action or recovery has occurred in this simulated case.

## 5. Analysis and assessment

### Indicators supporting investigation

- High query frequency concentrated on one parent domain.
- Many long, random-looking subdomain labels in the inherited scenario.
- A notable volume of TXT requests.
- A potentially unusual process lineage from a user Downloads location.

### Alternative explanations to test

- A legitimate application or security tool performing DNS-based verification or telemetry.
- A misconfigured application repeatedly retrying failed lookups.
- A script or business workflow that legitimately uses PowerShell.
- Incomplete or duplicated DNS aggregation affecting apparent query volume.

### Unknowns

- Whether the domain is malicious or controlled by an attacker.
- Whether query labels encode data.
- Whether responses contain data or whether any information was exfiltrated.
- The process command line, hash, signature, full path validation and execution events.
- Whether other endpoints or accounts show the same activity.
- The exact incident start/end timestamps and business impact.

**Assessment:** High-priority suspicious activity requiring investigation. The evidence supports a hypothesis of possible DNS tunnelling but does not establish malware, compromise or data loss.

## 6. Recommended response actions

| Priority | Action | Purpose |
| --- | --- | --- |
| P1 | Preserve DNS resolver, EDR, process and network records for WS-102 | Protect evidence and establish a reliable timeline |
| P1 | Confirm process hash, signature, full command line, parent/child IDs and creation time | Validate the unusual process relationship |
| P1 | Search resolver and network telemetry for the same parent domain across other hosts | Determine scope and identify possible spread |
| P1 | If activity is ongoing and confidence/impact justify it, isolate WS-102 using approved EDR/network controls | Limit possible ongoing harm while preserving management access |
| P2 | Validate domain ownership/reputation through approved threat-intelligence sources | Add context without treating reputation as proof |
| P2 | Consider a narrowly scoped DNS block only after domain validation and approval | Reduce exposure while avoiding business disruption |
| P2 | Review user sign-ins, sessions and related endpoint alerts | Identify possible account or endpoint compromise |
| P3 | After confirmed eradication, recover the endpoint and monitor for recurrence | Return to service safely and improve detection |

Containment actions are recommendations only. None has been carried out in this exercise.

## 7. Severity and escalation

**Provisional priority: High.** This reflects the combination of unusual DNS behaviour and potentially suspicious process context, plus the possibility of exfiltration. It is not a formal severity determination: the organisation's incident matrix, asset criticality, data sensitivity, business impact and confidence must be applied.

Escalate to the incident lead / senior SOC analyst for:
- Validation of raw DNS and endpoint evidence.
- Approval of containment and any domain blocking.
- Assessment of possible data exposure and notification obligations.
- Coordination with IT, endpoint owners, privacy/legal and business stakeholders where required.

## 8. Communication-ready update

> **TRAIN-DNS-082 — High-priority suspected DNS tunnelling (simulation).** WS-102 generated 420 DNS queries to long, random-looking subdomains under `tunnel.example` in ten minutes, including 180 TXT queries and 12 NXDOMAIN responses. The scenario also reports PowerShell launched by an executable in the user's Downloads folder. These indicators warrant urgent validation, but DNS tunnelling, malware and exfiltration are not confirmed. Preserve resolver and endpoint evidence, verify process identity and scope other hosts. If activity is ongoing, request approved isolation of WS-102. No containment or data-loss finding has yet been made.

## 9. Closure criteria

Do not close the incident as benign or confirmed malicious until:
- Raw DNS evidence and endpoint process details have been reviewed.
- The domain and process have been validated with reliable sources.
- Scope and potential impact have been assessed.
- Required containment/eradication actions are documented.
- Recovery and monitoring are completed, or the remaining risks are formally accepted.
- The final classification, evidence gaps and rationale are recorded.

## 10. Report quality checks

Eight report checks were completed against the supplied fictional scenario:

1. Report distinguishes facts from hypotheses.
2. Report includes an incident ID, title, status and provisional priority.
3. All supplied query counts are represented accurately.
4. No exact timestamps were invented.
5. No unsupported claim of confirmed malware or exfiltration is made.
6. Evidence gaps and alternative explanations are documented.
7. Containment actions are recommendations, not falsely reported as completed.
8. The communication update is concise and consistent with the detailed assessment.

**Result: 8/8 report consistency checks passed.** These are assistant-run checks of the written simulated report, not a learner assessment or validation against live telemetry.

## Evidence and limitations

- Incident report: assistant-completed simulation based on the Day 81 fictional case.
- DNS and endpoint evidence: fictional scenario inputs only.
- Live packet capture, Windows logs, resolver logs, EDR and threat-intelligence lookups: not performed.
- Containment, blocking, account actions and recovery: not performed.
- No real compromise, malware infection, exfiltration or data loss is claimed.
- No independent learner assessment score is recorded.

## Key takeaway

A strong SOC report tells the reader what happened, what evidence supports it, what remains uncertain, how serious it may be, and what should happen next. Clear uncertainty is a strength—not a weakness—in incident reporting.
