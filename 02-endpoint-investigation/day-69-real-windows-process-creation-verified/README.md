# Day 69 — Real Windows Event 4688 Telemetry Verified

**Date:** 30 November 2026  
**Evidence:** Learner-executed `auditpol` and PowerShell commands on their Windows PC.  
**Status:** **Real process-creation auditing enabled; Event 4688 creation verified by a benign Notepad test.**  
**Privacy:** Only policy settings and aggregate counts were shared. No usernames, process paths, logon identifiers, IP addresses or raw Security events committed.

## Objective

Close the monitoring gap identified in [Day 68](../day-68-real-windows-process-audit-readiness/README.md), then verify that the Windows Security log records real process creation (Event **4688**) and provides parent/child process information.

## 1. Prior evidence — process auditing disabled

At Day 68, the learner reported:

```text
Process Creation                        No Auditing
4688 events found: 0
Events with parent name: 0
Events with child name: 0
```

This represented a **telemetry visibility gap**, not evidence of compromise or absence of program activity.

## 2. The learner enabled audit logging themselves

The learner chose to run the optional Windows command on their own authorised computer:

```powershell
auditpol /set /subcategory:"Process Creation" /success:enable
auditpol /get /subcategory:"Process Creation"
```

They reported:

```text
The command was successfully executed.
System audit policy
Category/Subcategory                      Setting
Detailed Tracking
  Process Creation                        Success
```

**This audit policy change was performed by the learner, not ChatGPT.** It enables *Success* auditing of process creation, not the separate policy that adds full command lines to process-creation events.

## 3. First real post-change telemetry sample

The learner next reported:

```text
System audit policy
Category/Subcategory                      Setting
Detailed Tracking
  Process Creation                        Success
4688 events found: 8
Events with parent name: 8
Events with child name: 8
```

This independently shows that the newly enabled audit policy had begun generating retrievable Event 4688 records. All eight returned records carried both parent and new-process name fields. No executable names were shared in this result.

## 4. Controlled Notepad test — actual results

As a benign follow-up, the learner used the earlier **Day 69 Notepad procedure**: launch Notepad, wait briefly, query a bounded recent window of Security Event 4688 and count only the matching Notepad events and records with parent-process information.

The user supplied:

```text
4688 events recorded: 19
Notepad events found: 2
Events with parent information: 19
```

| Item | Actual user result | Interpretation |
| --- | ---: | --- |
| Event 4688 records in this query | **19** | Process creation logging is generating and exposing records |
| Notepad process-creation records | **2** | The queried records include at least one clearly identifiable benign process name |
| Records with parent information | **19** | All returned records had the parent-process name field |

**Finding:** The Notepad launch test was successful **as reported**, and the Security event stream contains real process events with parent information. The report shows **two Notepad-matching 4688 records**, which need not mean the test launched Notepad twice: other program launches, duplicate instances or the chosen query window could account for the count. Without event timestamps and process identifiers, we cannot assign each record to a specific Notepad invocation.

The 8-event and 19-event samples were gathered using **different queries/time windows**, so these are not directly comparable activity-rate measurements. The 19-event output does **not** report a separate child-name completeness count, but the earlier eight-event sample did.

## 5. SOC assessment and limitations

**What was established:**
1. Previously disabled process-creation auditing was enabled using `auditpol` by the learner.
2. Windows Security began returning real Event 4688 records.
3. The first sample contained eight events with parent and child names.
4. The later benign test returned 19 process-creation events, including two Notepad matches, with parent-process information available on all 19.

**What was NOT established:**
- That any specific suspicious Office → PowerShell chain exists on the learner's machine.
- That Notepad was launched twice or by a particular parent process.
- Whether any malware or unauthorised processes are present.
- That the Day 67 Python detector has processed the user's actual Windows logs.
- That a SIEM, Sysmon or endpoint detection service is deployed.
- That process command-line inclusion auditing was enabled (no evidence of this setting).

**Security/privacy considerations:** Process auditing may increase Security log volume and affect retention. Avoid uploading raw process command lines, usernames, account SIDs or full Event 4688 XML to public GitHub. The separate *Include command line in process creation events* setting should not be enabled without considering privacy and operational requirements.

**Verdict:** **Telemetry visibility improved and validated; no security incident confirmed or implied by the counts.**

## 6. Reproducible privacy-safe verification

The relevant command used in the practical lesson is reproduced here as a reference (the user ran the earlier in-chat version):

```powershell
Start-Process notepad.exe
Start-Sleep -Seconds 3

$events = @(Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4688
    StartTime = (Get-Date).AddMinutes(-5)
} -MaxEvents 100 -ErrorAction SilentlyContinue)

$notepadCount = 0
$parentCount = 0
foreach ($ev in $events) {
    [xml]$x = $ev.ToXml()
    $fields = @{}
    foreach ($n in @($x.Event.EventData.Data)) {
        $fields[$n.GetAttribute('Name')] = $n.InnerText
    }
    if ($fields['NewProcessName'] -match 'notepad\.exe$') { $notepadCount++ }
    if ($fields['ParentProcessName']) { $parentCount++ }
}

"4688 events recorded: $($events.Count)"
"Notepad events found: $notepadCount"
"Events with parent information: $parentCount"
```

This test launches Notepad, then reads Security events. It is read-only apart from the benign program start. It prints **only aggregate counts**. Be aware that `-ErrorAction SilentlyContinue` hides some query errors, so interpret zero results with audit-policy state and permissions in mind.

## 7. Next investigation

For **Day 70**, use the new telemetry to examine **privacy-safe category counts of parent → child executable relationships** without exporting paths, identifiers or full command lines. Before any detection claim, correlate and verify actual process chains privately.

## References

- [Microsoft Learn — Windows Security Event 4688](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688)
- [Microsoft Learn — Audit Process Creation](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-process-creation)
- [Microsoft Learn — auditpol /set](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-set)

[Back to SOC portfolio](../../README.md)
