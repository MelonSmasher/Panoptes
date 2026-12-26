#requires -Version 5.1
# Run once a minute with read access to Security. See docs/network-signins.md.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][uri]$Endpoint,
    [Parameter(Mandatory)][string]$StateDirectory,
    [Security.SecureString]$Key,
    [string]$Authority,
    [ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$Fingerprint,
    [switch]$Scheduled,
    [switch]$CheckOnly,
    [switch]$Worker
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ([bool]$Authority -ne [bool]$Fingerprint) { throw 'Give both the authority certificate and its SHA-256 fingerprint.' }
$state = [IO.Path]::GetFullPath($StateDirectory)
if ($state.TrimEnd('\','/') -eq [IO.Path]::GetPathRoot($state).TrimEnd('\','/')) {
    throw 'Use a dedicated bookmark directory below the drive root.'
}
if (-not $Worker -and $null -eq $Key) { $Key = Read-Host 'Sign-in server key' -AsSecureString }
$clock = [Diagnostics.Stopwatch]::StartNew()
if ($Endpoint.Scheme -ne 'https' -or $Endpoint.UserInfo -or $Endpoint.Query -or $Endpoint.Fragment) {
    throw 'Use the HTTPS address shown in Settings.'
}
$bookmark = Join-Path $state 'Security.xml'
$next = Join-Path $state 'Security.next.xml'

# A separate process bounds even a stalled event-log read or DNS lookup.
# Pass the key through a private pipe, never on the command line.
if (-not $Worker) {
    try {
        $lock = [IO.File]::Open((Join-Path $state 'sender.lock'), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    } catch [IO.IOException] {
        if (($_.Exception.HResult -band 65535) -in 11,32,33) {
            if ($Scheduled) { return 13 }
            return
        }
        throw
    }
    try {
        $child = [Diagnostics.Process]::new()
        $child.StartInfo.FileName = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        $child.StartInfo.Arguments = '-NoProfile -NonInteractive -File "{0}" -Worker -Endpoint "{1}" -StateDirectory "{2}"' -f $PSCommandPath, $Endpoint.AbsoluteUri, $state.TrimEnd('\')
        if ($Scheduled) { $child.StartInfo.Arguments += ' -Scheduled' }
        if ($CheckOnly) { $child.StartInfo.Arguments += ' -CheckOnly' }
        if ($Authority) {
            $child.StartInfo.Arguments += ' -Authority "{0}" -Fingerprint {1}' -f [IO.Path]::GetFullPath($Authority), $Fingerprint
        }
        $child.StartInfo.UseShellExecute = $false
        $child.StartInfo.RedirectStandardInput = $true
        [void]$child.Start()
        try {
            $child.StandardInput.WriteLine([Net.NetworkCredential]::new('', $Key).Password)
            $child.StandardInput.Close()
            if (-not $child.WaitForExit([Math]::Max(0, [int](44000 - $clock.ElapsedMilliseconds)))) { throw 'Run timed out.' }
            if ($Scheduled) { return $child.ExitCode }
            if ($child.ExitCode -ne 0) { throw 'Could not finish sending network sign-ins.' }
        } finally {
            if (-not $child.HasExited) { $child.Kill(); [void]$child.WaitForExit(500) }
            $child.Dispose()
        }
    } finally {
        $lock.Dispose()
    }
    return
}

function Get-LogGap([long]$previous, $through, $first, $last, $earliest, $now) {
    if ($previous -ge $first -and $previous -le $last -and $through -ge $earliest) { return $null }
    $since = $through
    if ($since -lt $now.AddDays(-89)) { $since = $now.AddDays(-89) }
    if ($since -gt $now) { $since = $now }
    $until = $earliest
    if ($until -lt $since -or $until -gt $now) { $until = $now }
    @{ Since = $since.ToString('o'); Until = $until.ToString('o') }
}

function Convert-SecurityXml([string]$xml, $number, $time) {
    try {
        $clean = $xml -replace '[\x00-\x08\x0b\x0c\x0e-\x1f\uFFFE\uFFFF]', ''
        $clean = [regex]::Replace($clean, '&#(x[0-9a-fA-F]+|[0-9]+);', {
            param($match)
            $digits = $match.Groups[1].Value
            $code = if ($digits.StartsWith('x')) { [Convert]::ToInt32($digits.Substring(1),16) } else { [int]$digits }
            if ($code -in 9,10,13 -or ($code -ge 32 -and $code -le 55295) -or
                ($code -ge 57344 -and $code -le 65533) -or ($code -ge 65536 -and $code -le 1114111)) { return $match.Value }
            return ''
        })
        Convert-Event ([xml]$clean).Event
    } catch { @{ Number = $number; At = $time } }
}

# At the end of a log Windows can answer ERROR_NOT_FOUND (MS-EVEN6, EvtRpcQuerySeek).
# .NET shows that code only through Windows' own text for it.
function Test-LogEnd($failure) {
    $failure.Exception.GetBaseException().Message -ceq [ComponentModel.Win32Exception]::new(1168).Message
}

# Read Windows' own bookmark. The serializer is restricted to EventBookmark.
function Get-BookmarkCodec {
    [Runtime.Serialization.DataContractSerializer]::new([Diagnostics.Eventing.Reader.EventBookmark])
}
function Get-Bounds {
    $first = Get-WinEvent -LogName Security -Oldest -MaxEvents 1 -ErrorAction Stop
    $last = Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop
    try {
        @{ First = $first.RecordId; Earliest = $first.TimeCreated.ToUniversalTime()
           Last = $last.RecordId; Time = $last.TimeCreated.ToUniversalTime(); Mark = $last.Bookmark }
    } finally { $first.Dispose(); $last.Dispose() }
}
function Open-Reader($mark) {
    $query = [Diagnostics.Eventing.Reader.EventLogQuery]::new('Security', [Diagnostics.Eventing.Reader.PathType]::LogName, '*[System[(EventID=6272 or EventID=6273)]]')
    [Diagnostics.Eventing.Reader.EventLogReader]::new($query, $mark)
}

# What the bookmark points to now.
function Read-Marked($mark) {
    $query = [Diagnostics.Eventing.Reader.EventLogQuery]::new('Security', [Diagnostics.Eventing.Reader.PathType]::LogName)
    $reader = [Diagnostics.Eventing.Reader.EventLogReader]::new($query)
    try {
        $reader.BatchSize = 1
        $reader.Seek($mark, 0)
        $item = $reader.ReadEvent()
        if ($null -eq $item) { return $null }
        try { @{ Number = $item.RecordId; Time = $item.TimeCreated.ToUniversalTime() } } finally { $item.Dispose() }
    } finally { $reader.Dispose() }
}

function Save-Position($number, $time, $mark) {
    $buffer = [IO.MemoryStream]::new()
    try {
        $codec.WriteObject($buffer, $mark)
        $position = @{ Number = $number; Ticks = $time.Ticks; Token = [Convert]::ToBase64String($buffer.ToArray()) }
        [IO.File]::WriteAllText($next, (ConvertTo-Json -InputObject $position -Compress))
    } finally { $buffer.Dispose() }
}

# Read just the system fields until a matching event needs XML. Stop at
# the high-water mark from before the read, including in a quiet minute.
function Read-Page($reader, $bounds, $after) {
    $records = [Collections.Generic.List[object]]::new()
    $scanned = 0
    while ($true) {
        $item = $reader.ReadEvent()
        # Filtered reads can finish without matching the last Security
        # record. Commit only through the snapshot taken before this read.
        if ($null -eq $item -or $item.RecordId -gt $bounds.Last) {
            if ($null -ne $item) { $item.Dispose() }
            Save-Position $bounds.Last $bounds.Time $bounds.Mark
            return @{ Through = $bounds.Last; Records = $records.ToArray() }
        }
        try {
            $number = $item.RecordId
            # Without a newer sign-in, Windows can start at the last one again.
            if ($number -le $after) { continue }
            $time = $item.TimeCreated.ToUniversalTime()
            if ($item.Id -in 6272,6273) {
                try { $record = Convert-SecurityXml $item.ToXml() $number $time.ToString('o') }
                catch { $record = @{ Number = $number; At = $time.ToString('o') } }
                if ($null -ne $record) { $records.Add($record) }
            }
            $scanned++
            if ($number -eq $bounds.Last -or $records.Count -ge 100 -or $scanned -ge 4096 -or $clock.ElapsedMilliseconds -ge 27000) {
                Save-Position $number $time $item.Bookmark
                return @{ Through = $number; Records = $records.ToArray() }
            }
        } finally { $item.Dispose() }
    }
}

function Convert-Event($event) {
    $fields = @{}
    foreach ($field in $event.EventData.Data) { $fields[$field.GetAttribute('Name')] = $field.InnerText }
    $id = [int]$event.System.GetElementsByTagName('EventID')[0].InnerText
    $sent = [string]$fields['SubjectUserName']
    $port = switch -Regex ([string]$fields['NASPortType']) {
        '^(15|Ethernet|IEEE 802\.3)$' { 'Ethernet'; break }
        '^(18|19|Wireless.*|Wi-Fi|WLAN|Drahtlos.*)$|802\.11' { 'Wi-Fi'; break }
    }
    if (-not $port -or $id -notin 6272,6273) { return $null }
    # Never put arbitrary log strings in an oversized request. Keep a bad
    # record's number and time so the receiver can count it as refused.
    $row = @{
        Event = $id
        Number = [long]$event.System.EventRecordID
        At = [string]$event.System.TimeCreated.SystemTime
        MAC = [string]$fields['CallingStationID']
        Port = $port
        NAS = [string]$fields['NASIdentifier']
        NASAddress = [string]$fields['NASIPv4Address']
        Authentication = [string]$fields['AuthenticationType']
        Provider = [string]$fields['AuthenticationProvider']
    }
    if (-not $row.NASAddress -or $row.NASAddress -eq '-') { $row.NASAddress = [string]$fields['NASIPv6Address'] }
    # The Wi-Fi's name is behind the radio's address here. An odd one costs
    # only the name, so it never reaches the check of sizes below.
    $station = [string]$fields['CalledStationID']
    if ($port -eq 'Wi-Fi' -and $station -and [Text.Encoding]::UTF8.GetByteCount($station) -le 512) {
        $row.CalledStationID = $station
    }
    $row.Policy = [string]$fields['NetworkPolicyName']
    if (-not $row.Policy) { $row.Policy = [string]$fields['PolicyName'] }
    if ($id -eq 6273) {
        # It costs only the name of the policy if that is too long.
        if ([Text.Encoding]::UTF8.GetByteCount($row.Policy) -gt 512) { $row.Policy = '' }
        if ([string]$fields['ReasonCode'] -match '^[0-9]{1,6}$') { $row.Reason = [int]$fields['ReasonCode'] }
        if ($port -eq 'Ethernet' -and [string]$fields['NASPort'] -match '^[0-9]{1,10}$') { $row.NASPort = [long]$fields['NASPort'] }
        if ($sent -match '^host/') { $row.Host = $sent }
        else {
            # Nobody here can tell whether that is an account or a password in the
            # wrong field. Panoptes keeps it only if it is somebody's account.
            $row.Name = $sent
            $row.Account = [string]$fields['FullyQualifiedSubjectUserName']
            $row.SID = [string]$fields['SubjectUserSid']
            # A name that is too long for an account costs only the name.
            foreach ($name in 'Name','Account','SID') {
                if ([Text.Encoding]::UTF8.GetByteCount($row[$name]) -gt 512) { $row[$name] = '' }
            }
        }
    } else {
        $row.Computer = $sent.EndsWith('$')
        $row.HostSyntax = $sent -match '^host/'
        $row.SID = [string]$fields['SubjectUserSid']
        $row.Account = [string]$fields['FullyQualifiedSubjectUserName']
    }
    foreach ($value in $row.Values) {
        if ($value -is [string] -and [Text.Encoding]::UTF8.GetByteCount($value) -gt 512) {
            return @{ Number = $row.Number; At = $row.At }
        }
    }
    $row
}

# Windows PowerShell says so itself. Newer ones only have the exception below it.
function Test-Untrusted($failure) {
    for ($fault = $failure.Exception; $fault; $fault = $fault.InnerException) {
        if ($fault -is [Net.WebException]) { return $fault.Status -eq 'TrustFailure' }
        if ($fault -is [Security.Authentication.AuthenticationException]) { return $true }
    }
    return $false
}

function Send-Page([object[]]$records) {
    $json = ConvertTo-Json -Compress -Depth 5 -InputObject @{ Oldest = $oldest; Gap = $gap; Records = $records }
    if ([Text.Encoding]::UTF8.GetByteCount($json) -gt 65536) {
        if ($records.Count -eq 1) { throw 'A record exceeds the post size.' }
        $half = [int][Math]::Floor($records.Count / 2)
        Send-Page $records[0..($half-1)]
        Send-Page $records[$half..($records.Count-1)]
        return
    }
    if ($clock.ElapsedMilliseconds -gt 40000) { throw 'No time for another post.' }
    $content = [Net.Http.StringContent]::new($json, [Text.Encoding]::UTF8, 'application/json')
    try {
        try { $reply = $client.PostAsync($Endpoint, $content).GetAwaiter().GetResult() }
        catch { if ($Scheduled) { exit $(if (Test-Untrusted $_) { 16 } else { 11 }) }; throw }
        try {
            if ([int]$reply.StatusCode -ne 200) {
                if ($Scheduled) { exit ([int]$reply.StatusCode) }
                throw "Server answered $([int]$reply.StatusCode)."
            }
            $answer = $reply.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json
            if ($answer.accepted -isnot [int] -and $answer.accepted -isnot [long]) { throw 'Incomplete answer.' }
            if ($answer.refused -isnot [int] -and $answer.refused -isnot [long]) { throw 'Incomplete answer.' }
            if ($answer.accepted -lt 0 -or $answer.refused -lt 0 -or ($answer.accepted + $answer.refused) -ne $records.Count) {
                throw 'Incomplete answer.'
            }
        } catch { if ($Scheduled) { exit 14 }; throw }
        finally { $reply.Dispose() }
    } finally { $content.Dispose() }
}

function Commit-Position {
    if ([IO.File]::Exists($bookmark)) { [IO.File]::Replace($next, $bookmark, [System.Management.Automation.Language.NullString]::Value, $true) }
    else { [IO.File]::Move($next, $bookmark) }
}

Add-Type -AssemblyName System.Net.Http -ErrorAction Stop
Add-Type -AssemblyName System.Runtime.Serialization -ErrorAction Stop
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
# The download has Panoptes' own root if Windows may not know it. It counts for this process only.
if ([IO.File]::Exists("$PSScriptRoot/root.cer")) {
    Add-Type -Path "$PSScriptRoot/OwnRoot.cs" -ErrorAction Stop
    [Net.ServicePointManager]::ServerCertificateValidationCallback = [Panoptes.OwnRoot]::Beside([Security.Cryptography.X509Certificates.X509Certificate2]::new("$PSScriptRoot/root.cer"))
}
if ($Authority) {
    if (-not [Net.Http.HttpClientHandler].GetProperty('ServerCertificateCustomValidationCallback')) {
        throw 'This runtime needs the authority installed in the Windows certificate store.'
    }
    $options = @{ Path = (Join-Path $PSScriptRoot 'Authority.cs') }
    if ($PSVersionTable.PSVersion.Major -eq 5) { $options.ReferencedAssemblies = @('System.dll','System.Security.dll','System.Net.Http.dll') }
    if ('System.Security.Cryptography.X509Certificates.X509CertificateLoader' -as [type]) {
        $options.CompilerOptions = '/define:HAS_CERTIFICATE_LOADER'
    }
    Add-Type @options -ErrorAction Stop
    $handler = [SignInAuthority]::Create($Authority, $Fingerprint)
} else { $handler = [Net.Http.HttpClientHandler]::new() }
$handler.AllowAutoRedirect = $false
$client = [Net.Http.HttpClient]::new($handler)
$client.Timeout = [TimeSpan]::FromSeconds(10)
$client.MaxResponseContentBufferSize = 4096
$client.DefaultRequestHeaders.Authorization = [Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', [Console]::ReadLine().TrimStart([char]0xfeff))
try {
    $codec = Get-BookmarkCodec
    try { $bounds = Get-Bounds } catch { if ($Scheduled) { exit 10 }; throw }
    $now = [datetime]::UtcNow
    $earliest = $bounds.Earliest
    if ($earliest -lt $now.AddDays(-89)) { $earliest = $now.AddDays(-89) }
    if ($earliest -gt $now) { $earliest = $now }
    $oldest = $earliest.ToString('o')
    $gap = $null
    $mark = $null
    $seed = -not [IO.File]::Exists($bookmark)
    if (-not $seed -and -not $CheckOnly) {
        try {
            $position = [IO.File]::ReadAllText($bookmark) | ConvertFrom-Json
            $previous = [long]$position.Number
            $through = [datetime]::new([long]$position.Ticks, [DateTimeKind]::Utc)
            $buffer = [IO.MemoryStream]::new([Convert]::FromBase64String($position.Token))
            try { $mark = $codec.ReadObject($buffer) } finally { $buffer.Dispose() }
            if ($null -eq $mark) { throw 'Missing bookmark.' }
            $gap = Get-LogGap $previous $through $bounds.First $bounds.Last $bounds.Earliest $now
            if ($gap) { $mark = $null }
        } catch {
            $gap = Get-LogGap (-1) ([IO.File]::GetLastWriteTimeUtc($bookmark)) $bounds.First $bounds.Last $now $now
            $seed = $true
        }
    }
    # A log that was restored or started over can have the same number for another event.
    # Then nothing says what is new in it, so read it from its start.
    if ($null -ne $mark) {
        if ($previous -eq $bounds.Last) { $time = $bounds.Time }
        else {
            try { $marked = Read-Marked $mark }
            catch [Diagnostics.Eventing.Reader.EventLogException] {
                if (-not (Test-LogEnd $_)) { throw }
                $marked = $null
            }
            $time = if ($null -ne $marked -and $marked.Number -eq $previous) { $marked.Time }
        }
        if ($null -eq $time -or $time.Ticks -ne $through.Ticks) {
            $gap = Get-LogGap (-1) $through $bounds.First $bounds.Last $bounds.Earliest $now
            $mark = $null
        }
    }
    # The heartbeat and gap must reach Panoptes even if reading the log stalls.
    Send-Page @()
    if ($Scheduled) { [IO.File]::WriteAllText((Join-Path $state 'last-send'), '') }
    # An update checks delivery without replaying events or advancing the existing bookmark.
    if ($CheckOnly -and -not $seed) { return }
    $gap = $null
    if ($seed) {
        Save-Position $bounds.Last $bounds.Time $bounds.Mark
        Commit-Position
        return
    }
    if ($null -ne $mark -and $previous -eq $bounds.Last) { return }
    try {
        $reader = Open-Reader $mark
    } catch [Diagnostics.Eventing.Reader.EventLogException] {
        # Then nothing is new up to the snapshot from before.
        if ($null -eq $mark -or -not (Test-LogEnd $_)) { throw }
        Save-Position $bounds.Last $bounds.Time $bounds.Mark
        Commit-Position
        return
    }
    $after = if ($null -ne $mark) { $previous } else { 0 }
    try {
        while ($clock.ElapsedMilliseconds -lt 27000) {
            $page = Read-Page $reader $bounds $after
            if ($page.Records.Count) { Send-Page $page.Records }
            Commit-Position
            if ($page.Through -eq $bounds.Last) { break }
        }
    } finally { $reader.Dispose() }
} finally { $client.Dispose() }
