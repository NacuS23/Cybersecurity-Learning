# Day 70: privacy-safe Windows Event 4688 process-relationship classification
# This script READS the Security log only; it does not enable logging or launch programs.
# It prints aggregate category counts, NOT paths, usernames, commands, SIDs or event XML.
# Requires Windows PowerShell 5.1+ with permission to read Security log events.
[CmdletBinding()]
param(
    [ValidateRange(1,168)][int]$Hours = 24,
    [ValidateRange(1,5000)][int]$MaxEvents = 2000
)

$ErrorActionPreference = 'Stop'
$office = @('winword.exe','excel.exe','powerpnt.exe','outlook.exe')
$scripting = @('powershell.exe','pwsh.exe','cmd.exe','wscript.exe','cscript.exe','mshta.exe')
$shell = @('powershell.exe','pwsh.exe')

try {
    $records = @(Get-WinEvent -FilterHashtable @{
        LogName = 'Security'
        Id = 4688
        StartTime = (Get-Date).AddHours(-$Hours)
    } -MaxEvents $MaxEvents -ErrorAction Stop)
}
catch {
    Write-Warning 'Could not retrieve Event 4688 records. Check Security log permissions, policy, retention and time window.'
    return
}

$counts = @{
    'Office to scripting: REVIEW (not confirmed attack)' = 0
    'PowerShell to Notepad: training example' = 0
    'Other process relationships' = 0
    'Missing process information' = 0
}
$unparsable = 0
foreach ($record in $records) {
    try {
        [xml]$xml = $record.ToXml()
        $fields = @{}
        foreach ($data in @($xml.Event.EventData.Data)) {
            if ($null -eq $data) { continue }
            $name = [string]$data.GetAttribute('Name')
            if ($name) { $fields[$name] = [string]$data.InnerText }
        }
        $parentRaw = if ($fields.ContainsKey('ParentProcessName')) { [string]$fields['ParentProcessName'] } else { '' }
        $childRaw = if ($fields.ContainsKey('NewProcessName')) { [string]$fields['NewProcessName'] } else { '' }
        $parent = [IO.Path]::GetFileName($parentRaw).ToLowerInvariant()
        $child = [IO.Path]::GetFileName($childRaw).ToLowerInvariant()
        if (-not $parent -or -not $child) {
            $counts['Missing process information']++
        }
        elseif (($office -contains $parent) -and ($scripting -contains $child)) {
            $counts['Office to scripting: REVIEW (not confirmed attack)']++
        }
        elseif (($shell -contains $parent) -and ($child -eq 'notepad.exe')) {
            $counts['PowerShell to Notepad: training example']++
        }
        else {
            $counts['Other process relationships']++
        }
    }
    catch {
        # Do not show raw error content potentially containing system metadata.
        $counts['Missing process information']++
        $unparsable++
    }
}
"4688 events analysed: $($records.Count)"
$counts.GetEnumerator() | Sort-Object Name |
    ForEach-Object { [PSCustomObject]@{ Category=$_.Name; Count=$_.Value } } |
    Format-Table -AutoSize
"Unparsable events included in missing-information category: $unparsable"
Write-Output 'Only summary counts printed. REVIEW denotes a triage lead, not proof of malware.'
