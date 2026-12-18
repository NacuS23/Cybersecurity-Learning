# Day 83 — SIEM alert investigation and event correlation

18 December 2026. Assistant-guided training exercise using fictional SIEM events. No live SIEM, endpoint telemetry, threat-intelligence lookup or containment action was performed.

## Objective

Learn how a SOC analyst investigates a SIEM alert by connecting process, DNS, network and endpoint events. Distinguish an alert from proof of compromise, identify useful evidence, and explain initial response priorities.

## 1. What is a SIEM?

A Security Information and Event Management (SIEM) platform collects and analyses security events from sources such as endpoints, Windows logs, firewalls, DNS servers and EDR tools. It can generate alerts when activity matches a rule or analytic pattern.

Examples discussed: Microsoft Sentinel, Splunk and Wazuh. The learner's planned Wazuh home lab is not yet deployed; this lesson does not claim any SIEM was configured or queried.

## 2. Correlation scenario

Fictional events associated with WS-102:

| Time | Event | Finding |
| --- | --- | --- |
| 10:01:05 | Process | `invoice_viewer.exe` launches `powershell.exe` |
| 10:02:10 | DNS | 40 unusual queries to random-looking subdomains under `tunnel.example` |
| 10:03:15 | Network | Outbound connection to an unfamiliar external IP |
| 10:04:00 | Endpoint | Security alert reports unusual PowerShell behaviour |

The events are more concerning together because they involve the same host and occur close together. Correlation is a reason to investigate the relationship, not proof that the events share a malicious cause. A SIEM alert means a rule or analytic detected a pattern; it does not independently establish that activity is malicious.

## 3. SIEM fields to inspect

| Field | Investigation question |
| --- | --- |
| Timestamp | When did the event occur? |
| Hostname | Which endpoint generated it? |
| Username | Which account was involved? |
| Source IP | Where did the activity originate? |
| Destination IP | What system was contacted? |
| Process / process ID | Which program was responsible? |
| Event type | What happened? |
| Severity | How should the alert be prioritised under the organisation's rules? |

Correlate using host, user, process ID, IP address and a sensible time window. Do not assume events are related solely because they happened close together.

## 4. Practical fictional dataset

| Time | Computer | Event | Details |
| --- | --- | --- | --- |
| 10:01 | WS-102 | Process | PowerShell started |
| 10:02 | WS-102 | DNS | 40 unusual queries |
| 10:03 | WS-102 | Network | Connection to unfamiliar external IP |
| 10:04 | WS-102 | Endpoint | Suspicious script detected |
| 10:05 | WS-101 | DNS | Normal Microsoft queries |
| 10:06 | WS-103 | Network | Normal company server connection |

Initial interpretation: WS-102 deserves priority because several different event types appear on the same host in a short period. The other hosts provide limited comparison context; this small sample is not a full baseline.

## 5. Investigation follow-up

Additional fictional findings supplied during the guided questions:

- `invoice_viewer.exe` launched PowerShell.
- The executable was in the user's Downloads folder.
- The executable had no digital signature.
- It connected to an unfamiliar external IP.
- The PowerShell command line used `-EncodedCommand`.
- The decoded command contained instructions to download a file from an external website, save it in a temporary Windows folder and execute it.

These are suspicious indicators, not conclusive proof by themselves.

### What to investigate

1. Preserve the original file and relevant endpoint, DNS and network logs.
2. Calculate the file's SHA-256 hash and compare it with trusted threat-intelligence sources.
3. Check the signature status, publisher, full path, file metadata and process lineage.
4. Decode the PowerShell command as text in a safe analysis environment; do not execute the decoded script.
5. Review the decoded URL, downloaded file hash, destination IP ownership/reputation and observed network behaviour.
6. Determine whether other hosts downloaded the same file or contacted the same domain/IP.
7. Review outbound bytes, destination, timing and responsible process. Traffic volume alone does not prove exfiltration.

A missing signature is not proof of malware; a valid signature is not a guarantee of safety. An unfamiliar IP or website also needs context and validation.

### Base64 note

Base64 is an encoding, not encryption. PowerShell's `-EncodedCommand` commonly uses UTF-16LE text encoded as Base64. Decode for static inspection only; never run unknown decoded commands on a normal workstation.

Example decoding method (replace the placeholder with a complete authorised sample):

```powershell
$encoded = "BASE64_STRING_HERE"
[System.Text.Encoding]::Unicode.GetString(
    [System.Convert]::FromBase64String($encoded)
)
```

## 6. Learner assessment and feedback

### Question 1 — Correlation

**Question:** Why are PowerShell execution, unusual DNS, an unfamiliar outbound connection and an endpoint alert more concerning together than one alert alone?

**Learner answer:** "It shows signs of a possible breach. It starts with the unusual DNS queries then it continues to connect with a unfamiliar external IP in the same time splunk or siem detected it was malicious and alerted for an alert. It is concerning cause they all happened in the same minute."

**Feedback:** Correctly recognised a possible breach and the value of connecting related events on WS-102. Clarification: a SIEM detects a rule/analytic match; it does not prove maliciousness. The supplied events spanned 10:01–10:04, several minutes rather than literally one minute.

### Question 2 — Process context

**Question:** What would you investigate after finding an executable in Downloads, with no signature, making an unfamiliar external connection?

**Learner answer:** The Downloads location makes the activity suspicious; the missing signature adds evidence; the unfamiliar external IP is the final concern.

**Feedback:** Good recognition of three indicators. Follow-up checks: SHA-256 hash, full command line, process parent/child relationship, file metadata, IP ownership/reputation and network activity. Neither Downloads location nor missing signature alone proves malware.

### Question 3 — Encoded PowerShell

**Question:** What would you do with a Base64-encoded PowerShell command, and why might an attacker use it?

**Learner answer:** Decode it in a safe environment, inspect what the script says and look for more evidence.

**Feedback:** Correct. Base64 can make a command less readable at a glance, but it is encoding, not encryption. Decode as text and do not execute it.

### Question 4 — Download and execution

**Question:** If the decoded command downloads a file from an external website, saves it in a temporary folder and executes it, what concerns you and what next?

**Learner answer:** Investigate the external website to see whether it is associated with suspicious or malicious activity.

**Feedback:** Correct first step. Also extract the exact URL, preserve and hash the downloaded file, inspect its signature and behaviour, and search for the same URL/hash on other endpoints. Website reputation alone is not enough.

### Question 5 — Initial response

**Question:** What are your first three actions, in order, and why?

**Learner answer:**
1. Check the downloaded file and its hash to see whether it is malicious.
2. Check the data transferred.
3. Check whether the IP is known for malicious sites.

**Feedback:** All three are useful investigation checks. To make the response operationally complete, put evidence preservation near the start, then validate the file/process and scope the network activity. Escalate promptly. If activity is ongoing or the evidence and risk justify it, request authorised endpoint isolation under the incident response procedure. Do not delete files or wipe the machine before evidence is preserved.

## 7. Recommended SOC response sequence

1. **Validate and preserve:** Confirm the alert and preserve relevant endpoint, process, DNS, network and identity evidence.
2. **Investigate and correlate:** Establish the timeline, inspect the file/hash/command line, validate destinations and scope other affected hosts.
3. **Escalate and contain:** Notify the incident lead. If ongoing risk justifies it, use approved EDR/network controls to isolate the endpoint while preserving evidence.
4. **Recover and document:** Only after investigation and authorised eradication, recover the endpoint and monitor for recurrence.

Exact ordering can change if there is an immediate threat; follow the organisation's incident response playbook and escalation authority.

## 8. Assessment summary

The learner demonstrated a good understanding of:
- Why multiple related events raise concern.
- How process location, signature and external connections contribute context.
- Why encoded PowerShell should be decoded for safe inspection, not executed.
- Why downloaded files, hashes, destinations and transferred data need investigation.

Further practice needed:
- Distinguish a SIEM alert from confirmed malicious activity.
- Include evidence preservation, escalation and authorised containment in the response plan.
- Avoid treating a Downloads path, unsigned file, unfamiliar IP or high traffic volume as proof on its own.

**Coaching result: 43/50 (86%)**, an informal trainer estimate across the guided questions, not an independently administered or machine-graded exam.

## Evidence and limitations

- All SIEM events, process details, DNS/network observations, external destinations and downloaded-file scenario details are fictional training data.
- No live Splunk, Sentinel or Wazuh query was run.
- No real file was downloaded, hashed or scanned.
- No live IP/domain reputation lookup was performed.
- No actual PowerShell command was executed or decoded from a real endpoint.
- No endpoint isolation, blocking, credential action or recovery was performed.

## Key takeaway

A SOC analyst connects events to build a defensible timeline, validates each indicator, preserves evidence and communicates uncertainty. Multiple suspicious indicators justify investigation and escalation; they do not automatically prove compromise or data theft.
