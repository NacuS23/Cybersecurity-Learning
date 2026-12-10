# Day 75 — Data exfiltration triage

Date: 10 December 2026. Completed learner-executed Windows practical and separate fictional assessment.

## Real endpoint evidence

Read-only PowerShell commands: Get-NetTCPConnection -State Established grouped by OwningProcess, Get-Process for process names, and Get-NetAdapterStatistics for cumulative adapter bytes divided by 1MB (MiB).

| Wi-Fi counter | Snapshot 1 | Snapshot 2 | Difference |
|---|---:|---:|---:|
| Sent (MiB) | 26.26 | 33.22 | 6.96 |
| Received (MiB) | 767.59 | 1334.46 | 566.87 |

Ethernet counters were zero in both snapshots. Received/sent delta ratio approximately 81.4. Sampling interval not supplied; no throughput estimate. Connection counts cannot attribute bytes to processes.

### Established TCP connections (actual reported snapshots)

| PID | Process | First | Second |
|---:|---|---:|---:|
|4512|msedge|17|18|
|18732|OneDrive|16|15|
|4168|svchost|9|9|
|2672|svchost|9|8|
|27956|svchost|6|6|
|29660|LockApp|3|1|
|2232|StartMenuExperienceHost|3|2|
|20168|msedge|3|—|
|1564|steam|3|93|
|2008|WUDFHost|2|2|
|23628|steamwebhelper|2|8|
|4920|NVDisplay.Container|2|2|
|6868|ipfsvc|2|2|
|1868|WUDFHost|2|2|
|10872|svchost|2|2|
|13848|backgroundTaskHost|2|—|
|20512|SearchHost|2|—|
|7104|svchost|1|1|
|20816|SoftLandingTask|1|1|
|13796|FileSyncHelper|1|1|
|12800|nahimicNotifSys|1|1|
|7156|MsMpEng|1|1|
|7652|ms-teams|—|8|
|3876|ms-teams|—|6|
|13880|Agent|—|3|
|23948|AdobeCollabSync|—|3|
|11364|msedgewebview2|—|2|
|21104|msedgewebview2|—|2|

Dash means not listed in the snapshot, not proof the process did not exist. Steam increased by 90 connections (3000%). Download-heavy traffic is consistent with normal activity but cannot be attributed to Steam or exclude smaller unauthorised transfers.

## Unknown process investigation

Get-CimInstance Win32_Process -Filter "ProcessId = 13880" returned Agent.exe at C:\ProgramData\Battle.net\Agent\Agent.9886\Agent.exe, parent PID 25080. Session identifier omitted for privacy. Get-AuthenticodeSignature on this path returned Status: Valid; StatusMessage: Signature verified; publisher Blizzard Entertainment, Inc. This supports expected Battle.net software identity, not proof of benign runtime behaviour. Parent identity and destination traffic not verified.

## Fictional SOC case

OneDrive 850 MB approved cloud; Edge 45 MB known sites; PowerShell 2400 MB unknown server at 02:15; Teams 120 MB approved cloud; backup 5000 MB approved server at 03:00; Notepad 85 MB unknown server at 02:20. These are simulated records, not actual endpoint findings.

## My assessment and feedback

1. PID 1564 had most connections/increase. Correct (1).
2. Received more data, estimated nine times. Direction correct; actual delta ratio 81.4 (0.5).
3. Claimed Steam downloaded the 566.87 MiB. Incorrect: adapter counters and connection counts cannot prove attribution (0).
4. PowerShell and Notepad may be abused or renamed to reduce suspicion. Partial: unusual behaviour, unknown destinations and hours are key indicators (0.5).
5. Large outbound transfers do not automatically prove exfiltration. Correct (1).
6. Escalate severe incident and contain account/process access. Correct (1); also consider authorised endpoint isolation, destination blocking and evidence preservation.

Score: 4/6 (67% rounded). No confirmed exfiltration or actual containment. Next: process-level traffic measurement. Time-based progress 75/180 (41.7%), not job readiness.
