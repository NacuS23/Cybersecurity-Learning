# Day 76 — Process-level network monitoring

12 December 2026. Assistant-completed worked simulation requested by learner. No new Windows measurements or independent learner assessment claimed.

## Objective
Distinguish connection counts, adapter totals and process-level byte measurements. Day 75 real evidence did not establish which process transferred the observed bytes.

## Fictional 60-second sample
| Process | Sent MB | Received MB |
|---|---:|---:|
| Steam | 2 | 480 |
| OneDrive | 35 | 12 |
| Edge | 4 | 25 |
| PowerShell | 120 | 1 |
| Teams | 8 | 15 |

Calculated totals: 169 MB sent and 533 MB received. PowerShell sent 120 MB (2 MB/s average), Steam received 480 MB. Five arithmetic and ranking checks executed in JavaScript: 5/5 passed. These checks validate the fictional calculations, not a deployed detector or learner score.

## Worked assessment
1. Highest outbound volume: PowerShell.
2. Highest inbound volume: Steam.
3. Connection count alone cannot establish byte volume.
4. PowerShell requires contextual review: executable identity, parent process, authorised purpose, destination, file access and relevant logs.
5. Large uploads alone do not prove exfiltration.
6. If unauthorised transfer is confirmed, escalate, preserve evidence and contain the endpoint/account or destination as authorised.

## Real Windows follow-up (not executed)
Run resmon.exe, open Network, examine Processes with Network Activity and Network Activity. Compare Send and Receive B/sec and remote addresses over a defined interval. These are sampled rates, not exact historical byte totals. Record process identity and PID, time, destination and units. Avoid publishing private addresses or command-line secrets. Use Get-NetTCPConnection -State Established to correlate TCP endpoints and owning process; it does not measure bytes. TCP-only snapshots omit UDP and transient connections. Wireshark captures packets but does not inherently identify owning Windows processes.

## Limitations
All new traffic data is fictional. No new live endpoint investigation, actual attack, or containment occurred. No personal assessment score assigned. Curriculum position 76/180 (42.2%); not independent completion or job readiness.

Next: destination reputation and network alert triage.
