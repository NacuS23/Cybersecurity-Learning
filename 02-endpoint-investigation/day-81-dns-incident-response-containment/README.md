# Day 81 — DNS incident response and containment

16 December 2026. Assistant-completed simulated SOC case study requested by learner. No new Windows telemetry, endpoint isolation or DNS packet capture was performed.

## Objective

Turn a suspicious DNS detection into a defensible incident-response decision: validate the signal, scope the affected endpoint, preserve evidence, contain proportionately, and document recovery.

## Scenario

A fictional alert identifies repeated long, random-looking TXT queries from workstation WS-102 to subdomains beneath `tunnel.example`. Day 79's synthetic sample recorded 420 queries in ten minutes, 180 TXT queries and 12 NXDOMAIN responses.

For this exercise only, the analyst is also given the following fictional endpoint context:

| Field | Simulated observation |
| --- | --- |
| Host | WS-102 |
| User | `CORP\\analyst1` (standard user) |
| DNS resolver | 10.20.0.53 (internal resolver) |
| Queried parent domain | `tunnel.example` |
| Process | `powershell.exe` |
| Parent process | `invoice_viewer.exe` |
| Parent image path | `C:\\Users\\analyst1\\Downloads\\invoice_viewer.exe` |
| Process context | Unusual script child process; command line requires evidence collection |
| Network pattern | 420 DNS queries / 10 minutes; 180 TXT; 12 NXDOMAIN |

All hostnames, users, IP addresses, process observations and domain names in this case are fictional training data. `.example` is a reserved example domain. No live threat-intelligence lookup was performed.

## 1. Validate before declaring an incident

The DNS pattern is suspicious because several indicators occur together:
- High query volume in a short window.
- Many long, random-looking subdomain labels.
- Repeated TXT requests.
- An unusual process lineage in the supplied scenario.

None of these alone proves DNS tunnelling. Confirm timestamps, host identity, resolver logs, query/response pairs, process path, digital signature, parent process, command line, user activity and any approved software deployment. Check whether the domain or process is part of a legitimate business workflow.

## 2. Scope the incident

Establish:
1. Is WS-102 the only affected host, or are other devices querying the same parent domain?
2. Which user was signed in, and was the account active elsewhere?
3. Did the process start before the DNS burst?
4. Are there related connections, downloads, persistence changes or authentication anomalies?
5. Do DNS resolver, firewall, proxy and endpoint logs agree on the timeline?

Use the narrowest reliable time window and preserve original timestamps and time zones. Record gaps in logging rather than treating missing data as proof that activity did not occur.

## 3. Evidence preservation

Before disruptive action where circumstances allow:
- Record alert ID, host, user, timestamps, resolver, domain and query counts.
- Export relevant DNS resolver, endpoint, process and network events using approved tools.
- Preserve the process path, hash, signature status, parent/child relationship and command line.
- Record who collected each item, when, where it was stored and any transfer or access.
- Follow the organisation's evidence-handling and privacy policies.

If active harm is continuing, containment may take priority over a complete collection. Record what could not be preserved and why. Do not run unknown files or paste suspicious command lines into online services.

## 4. Containment decision

For a high-confidence, active compromise, the preferred first containment is usually to isolate the affected endpoint through the organisation's EDR or network access controls while preserving its management/forensic channel where possible.

| Action | When appropriate | Caution |
| --- | --- | --- |
| Isolate WS-102 | Strong evidence of active compromise or ongoing exfiltration | Coordinate with IT/incident lead; preserve management access if possible |
| Block the confirmed domain | Domain validated as malicious and blocking is approved | Scope the block; avoid broad DNS disruption |
| Disable or reset the account | Evidence of credential theft or account misuse | Do not disable accounts solely because DNS looks unusual |
| Terminate a process | Active harm requires immediate interruption and policy permits | Capture volatile evidence first when safe and practical |
| Reimage/rebuild | Compromise is confirmed and eradication plan calls for it | Preserve required evidence and validate backups first |

Do not block the internal DNS resolver just because it appears in the traffic. It is often legitimate infrastructure. Do not claim that a domain is malicious merely because it is unfamiliar.

## 5. Recovery and lessons learned

After eradication and authorisation to return the device to service:
- Rebuild or clean the endpoint using the approved recovery process.
- Patch the exploited software or remove the confirmed malicious persistence mechanism.
- Reset credentials and revoke sessions/tokens if compromise is established.
- Monitor DNS, endpoint and identity telemetry for recurrence.
- Tune detections to combine query rate, label length/entropy, record type, response size and process context.
- Document root cause, impact, actions, approvals, evidence gaps and follow-up owners.

## 6. Simulated analyst decision

**Assessment:** High-priority suspected DNS tunnelling / possible data exfiltration. The combined DNS pattern and unusual process lineage justify immediate escalation and scoped containment planning. The supplied evidence is not sufficient to declare confirmed exfiltration or identify the content of any transferred data.

**Recommended next action:** Escalate to the incident lead, preserve the relevant endpoint and resolver evidence, and isolate WS-102 using approved EDR/network controls if the activity is ongoing or the incident lead assesses the confidence and impact as sufficient. Validate the domain before applying a scoped block.

## 7. Read-only Windows evidence collection examples

These commands are examples for an authorised Windows endpoint. They have not been run on the learner's computer.

Inspect DNS cache:

```powershell
Get-DnsClientCache |
  Select-Object Entry,RecordName,RecordType,Status,TimeToLive |
  Format-Table -AutoSize
```

Review available DNS-related event logs:

```powershell
Get-WinEvent -ListLog '*DNS*' |
  Select-Object LogName,IsEnabled,RecordCount |
  Format-Table -AutoSize
```

Inspect a process if its PID is known from trusted telemetry:

```powershell
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
  Select-Object ProcessId,ParentProcessId,ExecutablePath,CreationDate
```

The last command may expose process metadata but does not by itself provide a complete command line or prove malicious behaviour. Use approved EDR/event telemetry for fuller context. Do not terminate processes or alter firewall/EDR settings as part of this read-only exercise.

## 8. Worked validation checks

Five consistency checks were applied to the fictional case:
1. 420 queries in ten minutes equals an average of 42 queries per minute.
2. TXT queries represent 180 / 420 = 42.9% of the total.
3. NXDOMAIN responses represent 12 / 420 = 2.9% of the total.
4. The query volume and TXT proportion are both elevated enough to justify contextual investigation in this scenario, not an automatic verdict.
5. The decision distinguishes suspected activity from confirmed exfiltration and does not treat the internal resolver as malicious.

**Result: 5/5 scenario consistency checks passed.** These are assistant-run checks of the fictional scenario, not tests on live telemetry or an independently completed learner assessment.

## Evidence and limitations

- Lesson and case: assistant-completed simulation.
- Endpoint/process/DNS observations: fictional; no live collection.
- PowerShell examples: supplied, not run on learner's computer.
- Endpoint isolation, domain blocking, account actions and recovery: not performed.
- Live reputation checks or external lookups: not performed.
- No real compromise, DNS tunnel or data exfiltration is claimed.
- No independent learner assessment score is recorded.

## Key takeaway

Incident response is more than blocking an indicator. Validate the alert, scope it, preserve evidence, choose proportionate containment, and document exactly what is known and unknown. A suspicious DNS pattern is a lead—not proof of compromise.
