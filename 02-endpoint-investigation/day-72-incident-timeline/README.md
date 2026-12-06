# Day 72 — SOC incident timeline correlation

6 December 2026 | AI-assisted worked lab; fictional records only.

## Objective
Reconstruct a timeline from successful logon (4624), special privileges assigned to a new logon (4672), and process creation (4688). Match normalized host, boot session, logon ID and identity. For 4624 use TargetLogonId/TargetUserSid; for 4672 use SubjectLogonId/SubjectUserSid; for 4688 use creator SubjectLogonId/SubjectUserSid. Target identity may differ from creator. The boot identifier is supplied by the fictional fixture, not an assumed native event field.

## Timeline
- t=10: interactive logon (type 2).
- t=11: special privileges assigned.
- t=20: Word creates PowerShell; review required.
- t=25: Explorer creates Notepad; not flagged by this narrow rule.
- t=30–33: cross-host, missing session, cross-boot and different identity cases.

## Results
    [
      {
        "t": 20,
        "status": "matched",
        "logonType": 2,
        "privilegesAssigned": true,
        "review": true
      },
      {
        "t": 25,
        "status": "matched",
        "logonType": 2,
        "privilegesAssigned": true,
        "review": false
      },
      {
        "t": 30,
        "status": "unmatched"
      },
      {
        "t": 31,
        "status": "missing"
      },
      {
        "t": 32,
        "status": "unmatched"
      },
      {
        "t": 33,
        "status": "unmatched"
      }
    ]

12/12 assertions passed in the isolated JavaScript runtime. The standalone Node file reproduces the same classifier and assertions but was not separately executed with Node. Run `node timeline.js`.

## Disposition
One fictional review lead; two matched processes, three unmatched and one missing. Privilege assignment is not proof of privilege use or escalation. Word spawning PowerShell warrants context review, not a malware verdict. The model uses a one-hour lookback and five-second privilege proximity for teaching only; long-lived sessions, clock skew, duplicate records and missing audit data limit inference. False privilegeAssigned means no qualifying record in this fixture, not absence of privileges. No actual laptop records or SIEM were accessed. Next: corroborate with private endpoint evidence and alerts.

References: [4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624), [4672](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4672), [4688](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688).
