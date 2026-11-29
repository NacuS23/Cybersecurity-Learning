# Day 67: read-only Windows Event 4688 telemetry readiness check.
# This script intentionally prints only aggregate counts; never dumps process
# paths, process command lines, usernames, hostnames or raw Security events.
# Run locally in Windows PowerShell with permission to read the Security log.
[CmdletBinding()]
param(
    [ValidateRange(1,168)][int]$Hours=24,
    [ValidateRange(1,2000)][int]$MaxEvents=1000
)
$ErrorActionPreference='Stop'
try {
    $events=@(Get-WinEvent -FilterHashtable @{
        LogName='Security'
        Id=4688
        StartTime=(Get-Date).AddHours(-$Hours)
    } -MaxEvents $MaxEvents -ErrorAction Stop)
}
catch {
    Write-Output 'No Event 4688 records returned by the bounded query, or Security log access unavailable.'
    Write-Output 'This does not establish that process auditing is enabled or disabled.'
    return
}
$hasCreator=0
$missingCreator=0
$hasNewName=0
foreach($event in $events) {
    try {
        [xml]$xml=$event.ToXml()
        $fields=@{}
        foreach($node in @($xml.Event.EventData.Data)) {
            if($null -eq $node) { continue }
            $key=[string]$node.GetAttribute('Name')
            if($key) { $fields[$key]=[string]$node.InnerText }
        }
        if($fields.ContainsKey('ParentProcessName') -and $fields['ParentProcessName']) {
            $hasCreator++
        } elseif($fields.ContainsKey('CreatorProcessName') -and $fields['CreatorProcessName']) {
            $hasCreator++
        } else {
            $missingCreator++
        }
        if($fields.ContainsKey('NewProcessName') -and $fields['NewProcessName']) { $hasNewName++ }
    } catch {
        $missingCreator++
    }
}
"4688 records in bounded sample: $($events.Count)"
"With parent process name field: $hasCreator"
"Without parent process name field / unparsable: $missingCreator"
"With new process name field: $hasNewName"
Write-Output 'No raw event content was printed; absence of 4688 can reflect audit settings, retention, time window, or permissions.'
