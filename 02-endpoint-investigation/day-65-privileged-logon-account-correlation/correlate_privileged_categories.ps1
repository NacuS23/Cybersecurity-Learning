# Day 65 | PRIVACY-SAFE 4624/4672 correlation by host, Logon ID and SID.
# Designed for Windows PowerShell 5.1+. READ ONLY; prints aggregate summaries.
# Do not post raw Windows event XML, SIDs, usernames, IPs or Logon IDs.
# Authoring verified against Microsoft event field documentation; WINDOWS RUNTIME TEST PENDING.
[CmdletBinding()]
param(
    [ValidateRange(1,168)][int]$Hours = 24,
    [ValidateRange(1,5000)][int]$MaxEvents = 3000,
    [ValidateRange(1,300)][int]$MatchSeconds = 60
)
$ErrorActionPreference = 'Stop'
function Get-AccountCategory {
    param([string]$Sid)
    switch ($Sid) {
        'S-1-5-18' { return 'SYSTEM' }
        'S-1-5-19' { return 'LOCAL SERVICE' }
        'S-1-5-20' { return 'NETWORK SERVICE' }
        ''         { return 'MISSING SID' }
        default    { return 'OTHER / UNCLASSIFIED' }
    }
}
function Get-EventFields {
    param($EventRecord)
    [xml]$document = $EventRecord.ToXml()
    $found = @{}
    foreach ($node in @($document.Event.EventData.Data)) {
        if ($null -eq $node) { continue }
        $name = [string]$node.GetAttribute('Name')
        if ($name) { $found[$name] = [string]$node.InnerText }
    }
    return $found
}
try {
    $events = @(Get-WinEvent -FilterHashtable @{
        LogName = 'Security'
        Id = @(4624, 4672)
        StartTime = (Get-Date).AddHours(-$Hours)
    } -MaxEvents $MaxEvents -ErrorAction Stop)
}
catch {
    Write-Warning 'No matching records could be read. This may indicate missing events, permissions, or audit configuration—not safety.'
    return
}
$parsed = @(
    foreach ($event in $events) {
        try {
            $fields = Get-EventFields -EventRecord $event
            if ($event.Id -eq 4624) {
                $idKey = 'TargetLogonId'
                $sidKey = 'TargetUserSid'
            } else {
                $idKey = 'SubjectLogonId'
                $sidKey = 'SubjectUserSid'
            }
            $id = if ($fields.ContainsKey($idKey)) { [string]$fields[$idKey] } else { '' }
            $sid = if ($fields.ContainsKey($sidKey)) { [string]$fields[$sidKey] } else { '' }
            $type = if ($fields.ContainsKey('LogonType')) { [string]$fields['LogonType'] } else { '' }
            [PSCustomObject]@{
                EventId = [int]$event.Id
                Time = $event.TimeCreated
                Host = [string]$event.MachineName
                LogonId = $id
                Sid = $sid
                LogonType = $type
            }
        }
        catch {
            # Avoid writing exception details: they might contain identifiers.
            Write-Warning 'An event could not be parsed; it was excluded from correlation.'
        }
    }
)
$successes = @($parsed | Where-Object { $_.EventId -eq 4624 })
$privileged = @($parsed | Where-Object { $_.EventId -eq 4672 })
$matches = @()
$ambiguous = 0
$sidMismatch = 0
$noNearby = 0
$missingKeys = 0
foreach ($p in $privileged) {
    if (-not $p.LogonId -or -not $p.Sid -or -not $p.Host) {
        $missingKeys++
        continue
    }
    $nearby = @(
        $successes | Where-Object {
            $_.Host -eq $p.Host -and
            $_.LogonId -eq $p.LogonId -and
            [Math]::Abs(($_.Time - $p.Time).TotalSeconds) -le $MatchSeconds
        }
    )
    if ($nearby.Count -eq 0) {
        $noNearby++
        continue
    }
    $sameSid = @($nearby | Where-Object { $_.Sid -eq $p.Sid })
    if ($sameSid.Count -eq 0) {
        $sidMismatch++
        continue
    }
    if ($sameSid.Count -gt 1) {
        $ambiguous++
        continue
    }
    $match = $sameSid[0]
    $matches += [PSCustomObject]@{
        Category = Get-AccountCategory -Sid $p.Sid
        LogonType = if ($match.LogonType) { $match.LogonType } else { 'UNKNOWN' }
    }
}
"4624 records parsed: $($successes.Count)"
"4672 records parsed: $($privileged.Count)"
"Verified single 4624 matches: $($matches.Count)"
"Ambiguous (multiple 4624): $ambiguous"
"SID mismatches: $sidMismatch"
"No nearby 4624: $noNearby"
"Missing identifiers: $missingKeys"
if ($matches.Count -gt 0) {
    $matches | Group-Object Category, LogonType | Sort-Object Name |
        ForEach-Object {
            [PSCustomObject]@{
                CategoryAndLogonType = $_.Name
                Matched4672Events = $_.Count
            }
        } | Format-Table -AutoSize
}
Write-Output 'Privacy: aggregate only; no usernames, SIDs, hostnames or Logon IDs printed.'
Write-Output 'These are matched EVENTS, not necessarily distinct sessions or evidence of compromise.'
