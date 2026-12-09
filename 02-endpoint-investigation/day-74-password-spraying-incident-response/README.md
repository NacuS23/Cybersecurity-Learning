# Day 74 — Password spraying and incident response

Date: 9 December 2026. Completed learner exercise; real query outcome and simulated evidence are separated.

## Real Windows practical

I ran the read-only 30-day failed-logon grouping query in PowerShell. Nothing came up. The query suppressed errors, so blank output is not proof of zero failed logons or complete logging coverage. Day 73 established that logon success and failure auditing was enabled at that time. No real attack was identified by this exercise.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName='Security'
    Id=4625
    StartTime=(Get-Date).AddDays(-30)
} -ErrorAction SilentlyContinue |
ForEach-Object {
    $xml = [xml]$_.ToXml()
    $data = @{}
    foreach ($field in $xml.Event.EventData.Data) {
        $data[$field.Name] = $field.'#text'
    }
    [PSCustomObject]@{
        User = $data['TargetUserName']
        SourceIP = $data['IpAddress']
    }
} | Group-Object SourceIP |
Select-Object Name, Count,
@{Name='UniqueUsers';Expression={
    ($_.Group.User | Sort-Object -Unique).Count
}}
```

Follow-up: repeat without error suppression and check log retention; missing source IPs should not be treated as one attacker.

## Simulated SOC case — fictional data

| Source IP | Failures | Unique users | Successes |
|---|---:|---:|---:|
| 192.168.1.20 | 45 | 1 | 0 |
| 203.0.113.45 | 32 | 32 | 1 |
| 192.168.1.35 | 3 | 1 | 1 |
| 198.51.100.82 | 18 | 18 | 0 |

My answers:
1. Traditional brute force: 192.168.1.20.
2. Suspected spraying: 203.0.113.45 and 198.51.100.82.
3. Prioritise the spray source with a successful login (I typed 203.0.113.15 instead of .45; treated as a typo).
4. A successful login does not prove compromise.
5. Investigate source location, unfamiliar IP and subsequent account changes.
6. Temporarily suspend the successful account if the IP is foreign.

Assessment: 5.5/6. Feedback: geography alone is insufficient; correlate the successful account, timing, device, MFA, session activity and normal behaviour. Aggregate counts do not prove the same targeted account authenticated or that a particular password was used.

## Simulated escalation

| Time | Activity |
|---|---|
| 14:05 | Successful login |
| 14:06 | New MFA method registered |
| 14:07 | Mailbox forwarding rule created |
| 14:08 | 350 confidential files downloaded |
| 14:09 | Another login from the same IP |

My answers:
1. The confidential file downloads made me confident the account was compromised.
2. New MFA could make the attacker appear legitimate and evade detection.
3. Forwarding could provide access to email that the attacker did not fully have.
4. Suspend account activity, block forwarding and prevent further data transfer.

Assessment: 3/4. Feedback: combined indicators support high confidence, not absolute proof; new MFA primarily enables persistence; forwarding enables ongoing email collection. Already transferred data may not be recoverable.

Recommended response: escalate and preserve evidence; disable the account and revoke sessions where authorised; remove unauthorised MFA methods and forwarding rules; investigate affected data and accounts; reset credentials, restore secure authentication and monitor. No actual containment actions were performed.

## Learning outcomes

Password spraying vs single-account brute force, prioritisation, evidence correlation, persistence, email collection and potential exfiltration.

MITRE ATT&CK: T1110.003 (Password Spraying), T1098.005 (Device Registration, where applicable to MFA persistence), T1114.003 (Email Forwarding Rule), T1078.004 (Cloud Accounts). Technique mappings are hypotheses for the simulated case, not real findings.

Combined score: 8.5/10 (85%). Time-based progress: 74/180 days (41.1%); not a measure of job readiness.
