<#
.SYNOPSIS
  Exports the Windows Security events SentinelTriage uses to a JSON-lines file.

.DESCRIPTION
  Reads only these event IDs from THIS computer's Security log:
    4624 successful logon      4625 failed logon        4740 account locked out
    4720 user account created  4728/4732/4756 member added to a security group
    1102 audit log cleared
  Each event becomes one line: {"TimeCreated": ..., "EventID": ..., "Computer": ..., "EventData": {...}}

  Reading the Security log needs an administrator PowerShell
  (right-click PowerShell > "Run as administrator").

  The file contains user names, computer names and IP addresses. Keep it on your own machine.

.EXAMPLE
  .\export-windows-security.ps1 -Hours 24 -Out windows-security.jsonl
#>
param(
    [int]$Hours = 24,
    [string]$Out = "windows-security.jsonl"
)

$ids = 4624, 4625, 4740, 4720, 4728, 4732, 4756, 1102
$since = (Get-Date).AddHours(-$Hours)

$events = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = $ids; StartTime = $since } -ErrorAction SilentlyContinue

$lines = foreach ($event in $events) {
    $xml = [xml]$event.ToXml()
    $data = [ordered]@{}
    # Most events keep their fields in <EventData><Data Name="...">value</Data></EventData>.
    foreach ($field in $xml.Event.EventData.Data) {
        if ($field.Name) { $data[$field.Name] = $field.'#text' }
    }
    # A few (1102) use <UserData><Something><Field>value</Field>...</Something></UserData> instead.
    if ($xml.Event.UserData) {
        foreach ($node in $xml.Event.UserData.FirstChild.ChildNodes) { $data[$node.LocalName] = $node.InnerText }
    }
    [pscustomobject]@{
        TimeCreated = $event.TimeCreated.ToUniversalTime().ToString('o')
        EventID     = $event.Id
        Computer    = $event.MachineName
        EventData   = $data
    } | ConvertTo-Json -Compress -Depth 4
}

$lines | Set-Content -Path $Out -Encoding utf8
Write-Host "$(@($lines).Count) events written to $Out"
