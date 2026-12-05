# Day 71 — Process creation and logon context

Date: 5 December 2026. AI-assisted worked SOC exercise, synthetic data only.

## Objective
Connect Windows 4688 process creation to 4624 successful logon context. Use the creator subject logon ID (or explicitly selected target subject when investigating the target identity), matching the 4624 TargetLogonId on the same host and boot session. Do not confuse process IDs with logon IDs. A process may execute under a different identity from its creator.

## Practical
The JavaScript model uses fictional normalized host, session ID and relative timestamps. It assumes one boot per host and a one-hour lookback for demonstration, not a production rule. It refuses missing keys, future logons, cross-host matches and ambiguous candidates. Real long-lived sessions may fall outside the window; unmatched does not mean malicious. Real deployments should check boot boundaries, identity/SID consistency and event coverage.

Run: `node correlate.js`.

## Observed execution
The same JavaScript classifier was executed in an isolated JavaScript runtime against seven fictional process records. All seven expected outcomes matched: matched, matched, ambiguous, unmatched, unmatched, unmatched, missing. Two unique matches, one ambiguous, three unmatched, one missing. The saved standalone file was not separately executed with Node.

## SOC assessment
A service or interactive session can explain context, not establish intent. Review unusual process chains alongside account identity, signer, timing and alerts. No real Windows data was collected today; Day 69 verified auditing and Day 70 prepared aggregate triage. No compromise or SIEM deployment claimed.

References: [4688](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688), [4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624).
