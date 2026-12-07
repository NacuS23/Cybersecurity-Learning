# Day 73 — Windows authentication and brute-force triage

Date: 7 December 2026 | Status: Completed | Evidence: learner-executed Windows queries and separate simulated interview case.

## Practical investigation

I used read-only PowerShell queries on my Windows computer. The seven-day Event 4625 query returned `NoMatchingEventsFound`. I checked the current audit policy with `auditpol /get /subcategory:"Logon"`: **Success and Failure**. A subsequent Event 4624 query returned five successful logons. I parsed their XML fields to identify the target account, logon type, source IP and process.

| Local time | Account | Logon type | Source IP | Process |
|---|---|---:|---|---|
| 23:02:14 | SYSTEM | 5 | - | services.exe |
| 23:00:33 | SYSTEM | 5 | - | services.exe |
| 22:56:54 | SYSTEM | 5 | - | services.exe |
| 22:56:35 | SYSTEM | 5 | - | services.exe |
| 22:55:41 | SYSTEM | 5 | - | services.exe |

All five process paths were `C:\Windows\System32\services.exe`.

## My assessment

I identified the events as service logons (type 5), with no source IP recorded. They appeared consistent with normal service activity. Practical assessment: **4/4**. Initial disposition: informational; no brute-force evidence in the queried records. Current audit policy does not prove historical coverage, and service logons alone do not establish legitimacy. Log retention and individual service identity were not verified.

## Simulated SOC interview case (not real endpoint evidence)

Three failed Administrator logons (4625) from the same source were followed by a successful logon (4624) and a special-privileges event (4672). I identified suspected brute force, classified it as high severity, and proposed removing account privileges.

Feedback: the first two answers were correct; the containment answer was partially correct. Event 4672 describes privileges assigned to a session, not necessarily a new administrator grant. Recommended response: escalate, preserve evidence, validate session correlation, disable the account and revoke sessions where authorised, reset credentials, investigate the source and scope, and consider blocking the source.

Interview assessment: 2.5/3. Combined assessment: 6.5/7 (93% rounded).

MITRE ATT&CK: T1110 (suspected brute force in the simulated case only).

## Reproduction

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddDays(-7)} -MaxEvents 20
auditpol /get /subcategory:"Logon"
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} -MaxEvents 5 | ForEach-Object {
    $xml = [xml]$_.ToXml()
    $data = @{}
    foreach ($field in $xml.Event.EventData.Data) {
        $data[$field.Name] = $field.'#text'
    }
    [PSCustomObject]@{
        Time = $_.TimeCreated
        User = $data['TargetUserName']
        LogonType = $data['LogonType']
        SourceIP = $data['IpAddress']
        Process = $data['ProcessName']
    }
} | Format-Table -AutoSize
```

Progress: 73/180 days (40.6%, time-based, not a measure of job readiness).
