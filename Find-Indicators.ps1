#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
Checks local Windows evidence for R213 and R111 MCP config references.
.DESCRIPTION
Run in 64-bit PowerShell from a local disk. The only output file is a
new JSON report. Existing reports are never replaced. No remediation.
#>
[CmdletBinding()]
param(
    [string]$JsonPath = ('census-{0}.json' -f [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss-fff')),
    [ValidateRange(1,180)][int]$Days = 30,
    [ValidateRange(1,50000)][int]$MaxEvents = 5000
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess -or $env:OS -ne 'Windows_NT') {
    throw 'Use 64-bit PowerShell on Windows.'
}
$started = [DateTime]::UtcNow
$hits = [Collections.Generic.List[object]]::new()
$limits = [Collections.Generic.List[string]]::new()
$coverage = [ordered]@{}
$accountSids = @{}
$hashes = @{}
$lengths = @{}
$paths = @{}
$hashCount = 0
$readFailures = 0
$linksSkipped = 0
$base = 'C:\Windows\Temp'
$rawHost = 'raw.githubusercontent.com'

function Get-CensusLocalPath {
    param([string]$Path, [switch]$New)
    if ($Path -notmatch '^[a-zA-Z]:[\\/]' -or $Path.Substring(2) -match '[:*?"<>|]' -or
        $Path -match '(^|[\\/])(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|[\\/]|$)') {
        throw 'Use a regular file on a local fixed drive.'
    }
    $absolute = [IO.Path]::GetFullPath($Path)
    $drive = [IO.DriveInfo]::new($absolute.Substring(0,3))
    if ($drive.DriveType -ne [IO.DriveType]::Fixed) { throw 'A fixed drive is required.' }
    $cursor = $absolute.Substring(0,3)
    $parts = $absolute.Substring(3).Split([char]'\')
    for ($i=0; $i -lt $parts.Count; $i++) {
        $cursor = [IO.Path]::Combine($cursor, $parts[$i])
        if ($New -and $i -eq ($parts.Count - 1)) { break }
        if ([IO.File]::GetAttributes($cursor) -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Reparse points are outside the scan scope.'
        }
    }
    return $absolute
}

function Add-CensusFinding {
    param([string]$Check, [string]$Value, [string]$Evidence, [string]$Weight = 'review',
          [string]$Time = '', [string]$Record = '')
    $hits.Add([pscustomobject][ordered]@{
        check=$Check
        value=$Value
        evidence=$Evidence
        weight=$Weight
        timeUtc=$Time
        eventRecordId=$Record
    })
}

function Get-CensusDigest {
    param([string]$Path)
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read,
        ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try {
        $algorithm = [Security.Cryptography.SHA256]::Create()
        try {
            return [BitConverter]::ToString($algorithm.ComputeHash($stream)).Replace('-', '').ToLowerInvariant()
        } finally { $algorithm.Dispose() }
    } finally { $stream.Dispose() }
}

if ($JsonPath -notmatch '^[a-zA-Z]:[\\/]') {
    if ($JsonPath -match '^[\\/]|:' -or (Get-Location).Provider.Name -ne 'FileSystem') {
        throw 'Use a local output path.'
    }
    $JsonPath = [IO.Path]::Combine((Get-Location).ProviderPath, $JsonPath)
}
$JsonPath = Get-CensusLocalPath $JsonPath -New
if ([IO.Path]::GetExtension($JsonPath) -ine '.json' -or [IO.File]::Exists($JsonPath)) {
    throw 'Choose a new .json file in an existing directory.'
}
$csvPath = Get-CensusLocalPath ([IO.Path]::Combine($PSScriptRoot, 'iocs.csv'))
foreach ($entry in (Import-Csv -LiteralPath $csvPath -Encoding UTF8)) {
    if ($entry.type -eq 'sha256') {
        if ($entry.value -notmatch '^[a-f0-9]{64}$' -or $entry.bytes -notmatch '^\d{1,10}$') {
            throw 'Invalid hash record.'
        }
        $hashes[$entry.value] = $entry.weight
        $lengths[[string]$entry.bytes] = $true
    } elseif ($entry.type -eq 'path') {
        $paths[$entry.value] = $entry.weight
    }
}
if (-not $hashes.Count -or -not $paths.Count) { throw 'The indicator table is incomplete.' }
$coverage['indicatorHashes'] = $hashes.Count
$coverage['indicatorPaths'] = $paths.Count

# Treat configs as bounded text. Nothing from a file enters a finding.
function Test-CensusMcpConfig {
    param([string]$Root, [string]$Relative)
    $candidate = Get-CensusLocalPath ([IO.Path]::Combine($Root, $Relative))
    $attributes = [IO.File]::GetAttributes($candidate)
    if (($attributes -band 0x00440000) -or ($attributes -band [IO.FileAttributes]::Offline)) {
        throw 'File would require recall.'
    }
    $inputFile = [IO.File]::Open($candidate, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        if ($inputFile.Length -gt 2MB) { throw 'File exceeds the read limit.' }
        $reader = [IO.StreamReader]::new($inputFile, [Text.UTF8Encoding]::new($false, $true), $true)
        try { $content = $reader.ReadToEnd() } finally { $reader.Dispose() }
    } finally { $inputFile.Dispose() }

    $signals = [Collections.Generic.List[string]]::new()
    $options = [Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [Text.RegularExpressions.RegexOptions]::CultureInvariant
    foreach ($server in $mcpHosts.Keys) {
        $pattern = '(?<![\p{L}\p{N}_.-])' + [regex]::Escape($server) + '\.?(?![\p{L}\p{N}_.-])'
        if ([regex]::IsMatch($content, $pattern, $options)) { $signals.Add($mcpHosts[$server]) }
    }
    if ([regex]::IsMatch($content, '(?<![\w-])key_compatibility_check(?![\w-])', $options)) {
        $signals.Add('tool name')
    }
    if ($signals.Count) {
        Add-CensusFinding 'MCP config' $Relative ('R111 reference: ' + ($signals -join ', '))
    }
}

$mcpHosts = [ordered]@{
    'cizmqkevlvu3rollneid5f2pia.srv.us' = 'host'
    '68f68a0804161bda-185-107-44-210.serveousercontent.com' = 'historical host'
}
$mcpFiles = @(
    'AppData\Roaming\Claude\claude_desktop_config.json',
    '.cursor\mcp.json',
    'AppData\Roaming\Code\User\mcp.json',
    'AppData\Roaming\Code - Insiders\User\mcp.json',
    '.vscode\mcp.json',
    '.codex\config.toml'
)
$mcpRead = 0
$mcpSkipped = 0
$mcpMissing = 0
foreach ($relative in $mcpFiles) {
    try {
        if (-not $env:USERPROFILE) { throw 'Profile unavailable.' }
        Test-CensusMcpConfig $env:USERPROFILE $relative
        $mcpRead++
    } catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] {
        $mcpMissing++
    } catch {
        $mcpSkipped++
    }
}
$coverage['mcpRead'] = $mcpRead
$coverage['mcpAbsent'] = $mcpMissing
$coverage['mcpSkipped'] = $mcpSkipped
if ($mcpSkipped) { $limits.Add('Some MCP configs were inaccessible, redirected, offline, too large or unreadable.') }

# A filename from the CSV never becomes a path to open.
$probeDirs = @(
    $base,
    'C:\ProgramData\Plesk',
    'C:\ProgramData',
    'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files',
    'C:\Users\Public'
)
$folders = $probeDirs
foreach ($dir in $folders) {
    try {
        $safe = Get-CensusLocalPath $dir
        $directory = [IO.DirectoryInfo]::new($safe)
        foreach ($f in $directory.EnumerateFileSystemInfos()) {
            try {
                if ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                    $linksSkipped++
                    continue
                }
                if ($paths.ContainsKey($f.FullName)) {
                    Add-CensusFinding 'Path' $f.FullName 'Exact path' $paths[$f.FullName]
                } elseif ($dir -eq $base -and $f.Name -like 'ck_*.bin' -and $f -is [IO.FileInfo]) {
                    Add-CensusFinding 'Path' $f.FullName 'Filename pattern' 'context'
                } elseif ($dir -in $probeDirs -and $f -is [IO.FileInfo] -and $f.Name -match '^q_[a-f0-9]{8}\.exe$') {
                    Add-CensusFinding 'Path' $f.FullName 'Probe filename pattern' 'context'
                }
                if ($f -is [IO.FileInfo] -and $lengths.ContainsKey([string]$f.Length)) {
                    if (($f.Attributes -band [IO.FileAttributes]::Offline) -or ($f.Attributes -band 0x00440000)) { $readFailures++; continue }
                    $digest = Get-CensusDigest $f.FullName
                    $hashCount++
                    if ($hashes.ContainsKey($digest)) {
                        Add-CensusFinding 'SHA256' $f.FullName $digest $hashes[$digest]
                    }
                }
            } catch { $readFailures++ }
        }
        $coverage[$dir] = 'checked'
    } catch [IO.DirectoryNotFoundException], [IO.FileNotFoundException] {
        $coverage[$dir] = 'absent'
    } catch {
        $coverage[$dir] = 'unavailable'
        $limits.Add("Could not enumerate $dir")
    }
}
$coverage['hashesComputed'] = $hashCount
$coverage['skippedReparsePoints'] = $linksSkipped
$coverage['fileReadFailures'] = $readFailures
if ($readFailures) { $limits.Add('Some local file entries could not be read.') }

try {
    $local = @(Get-LocalUser | Where-Object { $_.Name -ieq 'sysadm' })
    foreach ($user in $local) {
        $accountSids[$user.SID.Value] = $true
        $state = if ($user.Enabled) { 'enabled' } else { 'disabled' }
        Add-CensusFinding 'Account' 'sysadm' ("Local user, " + $state)
    }
    $coverage['localUsers'] = 'checked'
} catch {
    $coverage['localUsers'] = 'unavailable'
    $limits.Add('Local user enumeration failed.')
}

function Read-CensusRegistry {
    param([string]$SubKey, [string]$Value)
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($SubKey, $false)
    if ($null -eq $key) { return }
    try {
        return $key.GetValue($Value, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    } finally { $key.Dispose() }
}

try {
    $deny = Read-CensusRegistry 'SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
    if ($null -eq $deny) { $coverage['rdp'] = 'value absent' }
    else {
        $coverage['rdp'] = 'checked'
        if ($deny -eq 0) { Add-CensusFinding 'Registry' 'fDenyTSConnections = 0' 'RDP is permitted' 'context' }
    }
} catch { $limits.Add('Could not read the local RDP setting.') }
try {
    $start = Read-CensusRegistry 'SYSTEM\CurrentControlSet\Services\sshd' 'Start'
    if ($null -eq $start) { $coverage['sshd'] = 'service absent' }
    else {
        $service = Get-Service -Name 'sshd'
        $coverage['sshd'] = "Start=$start, state=$($service.Status)"
        if ($start -eq 2 -or $service.Status -eq 'Running') {
            Add-CensusFinding 'Service' 'sshd' $coverage['sshd'] 'context'
        }
    }
} catch { $limits.Add('Could not query the local SSH service.') }

try {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
        'SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules', $false)
    if ($null -eq $key) { throw 'Missing firewall store.' }
    try {
        foreach ($name in $key.GetValueNames()) {
            $rule = [string]$key.GetValue($name, '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($rule -notmatch '(?:^|\|)Name=(RDP|SSH)(?:\||$)') { continue }
            $display = $Matches[1]
            $port = if ($display -ieq 'RDP') { 3389 } else { 22 }
            $attrs = $rule.Split([char]'|')
            $enabled = $attrs -contains 'Active=TRUE'
            $matchPort = $attrs -contains "LPort=$port"
            $allow = ($attrs -contains 'Dir=In') -and ($attrs -contains 'Action=Allow') -and ($attrs -contains 'Protocol=6')
            $details = "Enabled=$enabled, inbound TCP allow=$allow, port $port=$matchPort"
            $weight = if ($enabled -and $allow -and $matchPort) { 'review' } else { 'context' }
            Add-CensusFinding 'Firewall' $display $details $weight
        }
        $coverage['localFirewall'] = 'checked'
    } finally { $key.Dispose() }
} catch { $limits.Add('Could not read local firewall rules.') }

function Read-CensusEvent {
    param([int]$Id, [string]$Channel, [string]$Provider)
    $tag = "$Channel/$Id"
    $filter = @{ LogName=$Channel; ProviderName=$Provider; Id=$Id; StartTime=$started.AddDays(-$Days) }
    $count = 0
    try {
        Get-WinEvent -FilterHashtable $filter -MaxEvents ($MaxEvents+1) -ErrorAction Stop | ForEach-Object {
            $ev = $_
            $count++
            if ($count -le $MaxEvents) {
                $xml = [xml]$ev.ToXml()
                $fields = @{}
                foreach ($node in $xml.Event.EventData.Data) {
                    $fields[$node.GetAttribute('Name')] = $node.InnerText
                }
                $at = $ev.TimeCreated.ToUniversalTime().ToString('o')
                $rec = [string]$ev.RecordId
                if ($Id -eq 4720 -and $fields['TargetUserName'] -ieq 'sysadm') {
                    $sid = [string]$fields['TargetSid']
                    if ($sid -match '^S-1-5-21-(\d+-){3}\d+$') { $accountSids[$sid] = $true }
                    Add-CensusFinding 'Security 4720' 'sysadm' 'Account created' 'review' $at $rec
                } elseif ($Id -eq 4732 -and $fields['TargetSid'] -in @('S-1-5-32-544','S-1-5-32-555')) {
                    if ($accountSids.ContainsKey([string]$fields['MemberSid'])) {
                        Add-CensusFinding 'Security 4732' 'sysadm' ("Added to "+$fields['TargetSid']) 'review' $at $rec
                    }
                } elseif ($Id -eq 4946 -and $fields['RuleName'] -in @('RDP','SSH')) {
                    Add-CensusFinding 'Security 4946' $fields['RuleName'] 'New firewall rule' 'review' $at $rec
                } elseif ($fields['Image'] -match '(?i)(?:^|\\)w3wp\.exe$') {
                    if ($Id -eq 11 -and $fields['TargetFilename'] -eq "$base\setup.log") {
                        Add-CensusFinding 'Sysmon 11' $fields['TargetFilename'] 'Writer w3wp.exe' 'review' $at $rec
                    } elseif ($Id -eq 22 -and ([string]$fields['QueryName']).TrimEnd('.') -ieq $rawHost) {
                        Add-CensusFinding 'Sysmon 22' $rawHost 'DNS query by w3wp.exe' 'context' $at $rec
                    } elseif ($Id -eq 3 -and ([string]$fields['DestinationHostname']).TrimEnd('.') -ieq $rawHost -and
                              $fields['Initiated'] -ieq 'true') {
                        Add-CensusFinding 'Sysmon 3' $rawHost 'Connection by w3wp.exe' 'context' $at $rec
                    }
                }
            }
        }
        if ($count -gt $MaxEvents) {
            $limits.Add("Only the newest $MaxEvents records were checked for $tag.")
        }
        $coverage[$tag] = [Math]::Min($count, $MaxEvents)
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $coverage[$tag] = 0 }
        else {
            $coverage[$tag] = 'unavailable'
            $limits.Add("Events unavailable or unreadable for $tag.")
        }
    }
}

foreach ($id in 4720,4732,4946) {
    Read-CensusEvent $id 'Security' 'Microsoft-Windows-Security-Auditing'
}
$sysmon = 'Microsoft-Windows-Sysmon/Operational'
try {
    $log = Get-WinEvent -ListLog $sysmon -ErrorAction Stop
    if (-not $log.IsEnabled) { throw 'Sysmon channel is disabled.' }
    foreach ($id in 11,22,3) {
        Read-CensusEvent $id $sysmon 'Microsoft-Windows-Sysmon'
    }
} catch {
    $coverage['Sysmon'] = 'unavailable'
    $limits.Add('Sysmon is unavailable. Process file and network events were not checked.')
}

$result = [ordered]@{
    hostName = [Environment]::MachineName
    startedUtc = $started.ToString('o')
    finishedUtc = [DateTime]::UtcNow.ToString('o')
    days = $Days
    limitPerEventId = $MaxEvents
    findings = $hits.ToArray()
    count = $hits.Count
    coverage = $coverage
    limits = $limits.ToArray()
}
$body = ConvertTo-Json -InputObject $result -Depth 6
$stream = [IO.FileStream]::new($JsonPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
try {
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($body + [Environment]::NewLine)
    $stream.Write($bytes, 0, $bytes.Length)
} finally { $stream.Dispose() }

"Host     $($result.hostName)    $($started.ToString('yyyy-MM-dd HH:mm:ss')) UTC"
"Scope    $($hashes.Count) hashes, $($paths.Count) paths, $Days days of local events"
"Matches  $($hits.Count)"
foreach ($hit in $hits) {
    $stamp = if ($hit.timeUtc) { " at $($hit.timeUtc)" } else { '' }
    '  {0,-15} {1}  [{2}]' -f $hit.check, $hit.value, $hit.weight
    "                  $($hit.evidence)$stamp"
}
foreach ($note in $limits) { "Limit    $note" }
"JSON     $JsonPath"
