# Day 68 — Real Windows Process-Creation Audit Readiness

**Date:** 30 November 2026  
**Evidence:** Learner-executed, read-only Windows PowerShell and `auditpol` commands on a real Windows computer.  
**Status:** **Real endpoint assessment completed: process creation auditing not enabled, no Event 4688 data returned.**  
**Privacy:** Only a policy status and aggregate event counts were supplied. No process names, account identifiers, IP addresses, event XML or command lines were uploaded.

## Objective

Before applying the [Day 67 process-creation detector](../day-67-windows-process-creation-triage/README.md) to real Windows data, verify whether the machine records **Security Event 4688**, which reports process creation.

## Commands the learner ran

The original lesson instructed the learner to run a read-only query:

```powershell
auditpol /get /subcategory:"Process Creation"

$events = @(
    Get-WinEvent -FilterHashtable @{
        LogName = 'Security'
        Id = 4688
        StartTime = (Get-Date).AddHours(-24)
    } -MaxEvents 1000 -ErrorAction SilentlyContinue
)

"4688 events found: $($events.Count)"

$withParent = 0
$withChild = 0
foreach ($event in $events) {
    [xml]$xml = $event.ToXml()
    $fields = @{}
    foreach ($node in @($xml.Event.EventData.Data)) {
        $fields[$node.GetAttribute('Name')] = $node.InnerText
    }
    if ($fields['ParentProcessName']) { $withParent++ }
    if ($fields['NewProcessName']) { $withChild++ }
}
"Events with parent name: $withParent"
"Events with child name: $withChild"
```

The collection window was the **preceding rolling 24 hours**, with a maximum of 1,000 matching events. These commands did not change Windows settings. Their event query suppressed errors with `-ErrorAction SilentlyContinue`, so a zero count by itself cannot distinguish an empty result from certain query errors.

## Verbatim real output supplied by the learner

```text
System audit policy
Category/Subcategory                      Setting
Detailed Tracking
  Process Creation                        No Auditing
4688 events found: 0
Events with parent name: 0
Events with child name: 0
```

## SOC analysis

| Observation | Value | Interpretation |
| --- | --- | --- |
| Process Creation auditing | **No Auditing** | The queried Windows audit subcategory is not currently configured to generate success process-creation audit records. |
| Event 4688 count | **0** | The bounded last-24-hour Security query returned no 4688 records. This is consistent with the policy state. |
| Events with a named parent process | **0** | No 4688 events were available to inspect for parent-process data. |
| Events with a named child process | **0** | No 4688 events were available to inspect for created-process data. |

**Finding:** A **telemetry visibility / audit-configuration gap** exists on the checked Windows computer. Because the audit subcategory reported **No Auditing**, the lack of Event 4688 process-creation records is expected. This observation does **not** indicate that no processes ran, prove the machine is safe, establish malware presence or confirm any earlier process behavior.

**Disposition:** No incident or compromise established. Process-creation monitoring is unavailable through this Security event type in the observed configuration. The Day 67 detector cannot be validated against native 4688 telemetry until auditing is enabled and new events are created.

**Uncertainty:** We did not independently inspect Group Policy/MDM enforcement, Security log query permissions, event retention, or other process-telemetry sources (e.g., Sysmon/EDR). The audit status itself is directly from the user's machine; no policy changes or Windows commands were executed by the assistant.

## Optional local remediation — requires learner's deliberate action

On a **personally owned or authorised** Windows machine, an administrator can enable **only Success** auditing for the Process Creation subcategory:

```powershell
# CHANGES AUDIT POLICY: run in an elevated PowerShell only if you choose.
auditpol /set /subcategory:"Process Creation" /success:enable
```

Then verify without changing other settings:

```powershell
auditpol /get /subcategory:"Process Creation"
Start-Process notepad.exe
Start-Sleep -Seconds 3
Get-WinEvent -FilterHashtable @{
    LogName='Security'
    Id=4688
    StartTime=(Get-Date).AddMinutes(-5)
} -MaxEvents 20 -ErrorAction SilentlyContinue |
Measure-Object | Select-Object Count
```

This opens Notepad as an intentionally benign test process and prints **only an aggregate event count**. It does not claim Notepad will necessarily produce a record if audit policy is overwritten or other log issues exist. Closing Notepad is optional after verification.

**Caution:** Process Creation success auditing can generate a **medium-to-high volume** of Windows Security records and may affect Security log retention. It may expose program paths and account context to users with log access. The separate **Include command line in process creation events** policy can record full command-line arguments in **plain text**, potentially including sensitive data; **do not enable that additional setting merely for this lesson**. Domain/MDM policy may override local settings.

If the machine's original state was `No Auditing` and you want to restore it after the test, run this command **only if you enabled auditing yourself for this test**:

```powershell
# CHANGES AUDIT POLICY: restore the previously observed No Auditing state.
auditpol /set /subcategory:"Process Creation" /success:disable /failure:disable
auditpol /get /subcategory:"Process Creation"
```

**No commands under “Optional local remediation” were executed as part of Day 68; they are instructions for future authorised, opt-in use.** Historical process-creation events cannot be recovered retroactively just by enabling this setting.

## Outcomes and next step

- [x] Check whether Windows Security process-creation auditing is active.
- [x] Perform a bounded query for Event 4688 and parent/child field coverage.
- [x] Identify and document a **real visibility gap**, rather than inventing process chains.
- [x] Record an evidence-based SOC disposition and monitoring recommendation.
- [x] Prepare privacy-aware optional enabling, test and rollback instructions.
- [ ] Optionally enable Success auditing on the authorised computer.
- [ ] Generate a benign test process and verify that **new** Event 4688 records appear.
- [ ] Run a privacy-safe aggregate process-parent review only after telemetry is available.

**Day 68 real-data monitoring-readiness lesson completed.** If auditing is not enabled, the correct next lab is an alternative observable telemetry source or monitoring policy planning, not a fictitious real 4688 detection.

## Official Microsoft sources

- [Audit Process Creation: policy purpose, event volume and 4688](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-process-creation)
- [Event 4688: a new process has been created](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688)
- [auditpol set: enable and disable auditing](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-set)
- [Command-line process auditing: privacy implications](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing)

[Return to SOC portfolio](../../README.md)
