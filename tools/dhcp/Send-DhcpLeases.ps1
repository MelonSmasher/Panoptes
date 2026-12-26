#requires -Version 5.1
# Reads the IPv4 scopes and leases on this Windows DHCP server once. Only a scheduled run writes status files.
# See docs/dhcp-leases.md.
[CmdletBinding()]
param(
    # Where to send them, as shown under Settings > DHCP servers.
    [Parameter(Mandatory)][uri]$Endpoint,
    # The key of this server. Without it, the script asks.
    [Security.SecureString]$Key,
    # Only count, and send nothing.
    [switch]$CountOnly,
    # The installed task gets a result code instead of a message.
    [switch]$Scheduled,
    [switch]$CheckOnly,
    [string]$StateDirectory,
    # After this long, it ends its own PowerShell process, whatever it's waiting for.
    [ValidateRange(1, 3600)][int]$MostSeconds = 600
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($CheckOnly -and -not $Scheduled) { throw 'Only the scheduled task checks the server key.' }
if (-not $Endpoint.IsAbsoluteUri -or $Endpoint.Scheme -ne 'https' -or $Endpoint.UserInfo -or $Endpoint.Query -or $Endpoint.Fragment) {
    throw 'Use the HTTPS address shown in Settings.'
}

function ConvertTo-UtcText($time) {
    if ($null -eq $time) { return $null }
    return ([datetime]$time).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
}

# Gives a network the way that everybody else writes it, such as 192.0.2.0/24.
function ConvertTo-NetworkText($address, $mask) {
    $bits = 0
    foreach ($byte in ([Net.IPAddress]"$mask").GetAddressBytes()) {
        $rest = [int]$byte
        while ($rest -ne 0) { $bits += $rest -band 1; $rest = $rest -shr 1 }
    }
    return '{0}/{1}' -f $address, $bits
}

# Takes over only what Panoptes needs. Descriptions, policies and DNS settings stay where they are.
function ConvertTo-LeaseEntry($lease, $network) {
    $state = switch ([string]$lease.AddressState) {
        'Active' { 'active' }
        'ActiveReservation' { 'reserved_active' }
        'InactiveReservation' { 'reserved_inactive' }
        default { '' }
    }
    if ($state -eq '') { return $null }
    $name = [string]$lease.HostName
    if ($state -eq 'reserved_inactive') { $name = '' } # somebody has typed that in, and not the client
    return @{
        mac = [string]$lease.ClientId
        ip = [string]$lease.IPAddress
        name = $name
        state = $state
        until = ConvertTo-UtcText $lease.LeaseExpiryTime
        network = $network
    }
}

# A network that can't be read is named, so that what's known of it stays. What's missing without that counts as ended.
function Read-DhcpLeaseList {
    $entries = New-Object 'Collections.Generic.List[object]'
    $unread = New-Object 'Collections.Generic.List[string]'
    $scopes = New-Object 'Collections.Generic.List[object]'
    $networks = 0
    foreach ($scope in @(Get-DhcpServerv4Scope -ErrorAction Stop)) {
        $network = ConvertTo-NetworkText $scope.ScopeId $scope.SubnetMask
        $networks++
        $scopes.Add(@{ id = [string]$scope.ScopeId; network = $network; from = [string]$scope.StartRange; to = [string]$scope.EndRange; active = [string]$scope.State -eq 'Active' })
        try { $leases = @(Get-DhcpServerv4Lease -ScopeId $scope.ScopeId -ErrorAction Stop) } catch { $unread.Add($network); continue }
        foreach ($lease in $leases) {
            $entry = ConvertTo-LeaseEntry $lease $network
            if ($null -ne $entry) { $entries.Add($entry) }
        }
    }
    if ($networks -eq $unread.Count) { throw 'No network could be read.' }
    return @{ Networks = $networks; Unread = $unread.ToArray(); Leases = $entries.ToArray(); Scopes = $scopes.ToArray() }
}

# How full the networks are. It runs beside the script, so that a server that takes too long with it still sends its leases.
# First come the plain numbers of all networks. Then those that have a failover partner get the totals of the pair: all in one call,
# or one at a time if that fails. The call with -Failover would fail for all of them if just one had no partner, so it only names those.
$readScopeUse = {
    $ErrorActionPreference = 'Stop'
    function ConvertTo-ScopeUse($statistics, $failover, $counted) {
        foreach ($one in $statistics) {
            @{ id = [string]$one.ScopeId; in_use = [int]$one.AddressesInUse; free = [int]$one.AddressesFree; reserved = [int]$one.ReservedAddress
                failover = $failover -contains [string]$one.ScopeId; counted = $counted }
        }
    }
    $plain = @(Get-DhcpServerv4ScopeStatistics)
    $ids = @(Get-DhcpServerv4Failover | ForEach-Object -Process { $_.ScopeId } | ForEach-Object -Process { [string]$_ })
    ConvertTo-ScopeUse $plain $ids 'server'
    if (-not $ids.Count) { return }
    try { $both = @(Get-DhcpServerv4ScopeStatistics -ScopeId $ids -Failover) }
    catch {
        $both = $null
        foreach ($id in $ids) { try { ConvertTo-ScopeUse @(Get-DhcpServerv4ScopeStatistics -ScopeId $id -Failover) $ids 'pair' } catch { continue } }
    }
    if ($both) { ConvertTo-ScopeUse $both $ids 'pair' }
}

# Adds that to the networks, as far as it came in time. Later answers for a network take the place of earlier ones.
function Add-ScopeUse($scopes, [int]$seconds) {
    $reader = [PowerShell]::Create()
    $answers = New-Object 'Management.Automation.PSDataCollection[psobject]'
    $nothing = New-Object 'Management.Automation.PSDataCollection[psobject]'
    $nothing.Complete()
    $waiting = $reader.AddScript($readScopeUse.ToString()).BeginInvoke($nothing, $answers)
    # Never wait for it to stop: a command that hangs doesn't.
    if ($waiting.AsyncWaitHandle.WaitOne($seconds * 1000)) { $reader.Dispose() } else { $null = $reader.BeginStop($null, $null) }
    $uses = @{}
    foreach ($answer in $answers.ReadAll()) { $uses[$answer.id] = $answer }
    if (-not $uses.Count) { return }
    foreach ($scope in $scopes) {
        $use = $uses[$scope.id]
        if ($use) { foreach ($name in 'in_use','free','reserved','failover','counted') { $scope[$name] = $use[$name] } }
        $scope.Remove('id')
        $scope
    }
}

# Splits the list into posts of a size that proxies let through.
function New-PostList($list, $sentAt, [int]$most) {
    $posts = New-Object 'Collections.Generic.List[object]'
    $parts = [Math]::Max(1, [int][Math]::Ceiling($list.Leases.Length / $most))
    $snapshot = [guid]::NewGuid().ToString()
    $unread = $list.Unread
    $scopes = $list.Scopes
    for ($part = 1; $part -le $parts; $part++) {
        $first = ($part - 1) * $most
        $count = [Math]::Min($most, $list.Leases.Length - $first)
        $some = [object[]]::new($count)
        [Array]::Copy($list.Leases, $first, $some, 0, $count)
        $post = @{ form = 1; snapshot = $snapshot; part = $part; parts = $parts; sent_at = $sentAt; unread = $unread; leases = $some }
        if ($scopes) { $post.scopes = $scopes }
        $posts.Add($post)
        $unread = @() # only the first part has the networks
        $scopes = $null
    }
    return ,$posts.ToArray()
}

function ConvertTo-PackedJson($value) {
    $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $value -Depth 6 -Compress))
    $packed = New-Object IO.MemoryStream
    $stream = New-Object IO.Compression.GZipStream($packed, [IO.Compression.CompressionMode]::Compress)
    try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
    return ,$packed.ToArray()
}

# How many seconds to wait before another try, or 0 for none.
function Get-RetryDelay([int]$status, [int]$attempt) {
    if ($status -ne 429 -and $status -ne 503) { return 0 }
    if ($attempt -eq 1) { return 5 }
    if ($attempt -eq 2) { return 30 }
    return 0
}

function Test-Untrusted($failure) {
    for ($fault = $failure.Exception; $fault; $fault = $fault.InnerException) {
        if ($fault -is [Net.WebException]) { return $fault.Status -eq 'TrustFailure' }
        if ($fault -is [Security.Authentication.AuthenticationException]) { return $true }
    }
    return $false
}

function Send-LeasePost($client, [uri]$address, $post) {
    [byte[]]$packed = ConvertTo-PackedJson $post
    for ($attempt = 1; ; $attempt++) {
        $content = [Net.Http.ByteArrayContent]::new($packed) # a new one each time: sending it uses it up
        $content.Headers.ContentType = [Net.Http.Headers.MediaTypeHeaderValue]::new('application/json')
        $content.Headers.ContentEncoding.Add('gzip')
        try {
            try { $reply = $client.PostAsync($address, $content).GetAwaiter().GetResult() }
            catch {
                if (-not $Scheduled) { throw }
                if (Test-Untrusted $_) { return 16 }
                return 11
            }
            try {
                $status = [int]$reply.StatusCode
                if ($status -eq 200) {
                    $answer = $reply.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                    if ($answer -cmatch '^\s*\{\s*"accepted"\s*:\s*true\s*\}\s*$') { return 0 }
                    if ($Scheduled) { return 14 }
                    throw 'Panoptes did not confirm the part.'
                }
            } finally { $reply.Dispose() }
        } finally { $content.Dispose() }
        $delay = Get-RetryDelay $status $attempt
        if ($delay -eq 0 -and $Scheduled) { return $status }
        if ($delay -eq 0) { throw "Panoptes answered $status to part $($post.part) of $($post.parts)." }
        Start-Sleep -Seconds $delay
    }
}

# Closing an SSH connection doesn't end what was started over it. This ends the process even while a command hangs or a question
# waits for its answer, which a check between two steps couldn't. It has to be a thread of its own for that.
$ended = New-Object Threading.ManualResetEvent($false)
$guard = [powershell]::Create()
$null = $guard.AddScript({
    param($ended, $most)
    if (-not $ended.WaitOne($most)) { [Diagnostics.Process]::GetCurrentProcess().Kill() }
}.ToString()).AddArgument($ended).AddArgument($MostSeconds * 1000)
$null = $guard.BeginInvoke()
$lock = $null
try {
    if ($Scheduled) {
        if (-not $StateDirectory -or $null -eq $Key -or $CountOnly) { throw 'The task needs its key and state directory.' }
        [Diagnostics.Process]::GetCurrentProcess().PriorityClass = [Diagnostics.ProcessPriorityClass]::BelowNormal
        try { $lock = [IO.File]::Open("$StateDirectory/sender.lock", 'OpenOrCreate', 'ReadWrite', 'None') }
        catch [IO.IOException] {
            if (($_.Exception.HResult -band 65535) -in 11,32,33) { return 13 }
            throw
        }
    }
    $sentAt = ConvertTo-UtcText ([datetime]::UtcNow)
    try { $list = Read-DhcpLeaseList } catch { if ($Scheduled) { return 10 }; throw }
    if ($CheckOnly -and $list.Unread.Length) { return 10 }
    if (-not $CheckOnly) { $list.Scopes = @(Add-ScopeUse $list.Scopes 20) }
    if (-not $Scheduled) {
        Write-Output "$($list.Leases.Length) leases in $($list.Networks) networks, of which $($list.Unread.Length) couldn't be read."
    }
    if ($CountOnly) {
        Write-Output 'Nothing was sent.'
        return
    }
    if ($null -eq $Key) { $Key = Read-Host 'The key of this DHCP server' -AsSecureString }

    Add-Type -AssemblyName System.Net.Http
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    # The download has Panoptes' own root if Windows may not know it. It counts for this process only.
    if ([IO.File]::Exists("$PSScriptRoot/root.cer")) {
        Add-Type -Path "$PSScriptRoot/OwnRoot.cs" -ErrorAction Stop
        [Net.ServicePointManager]::ServerCertificateValidationCallback = [Panoptes.OwnRoot]::Beside([Security.Cryptography.X509Certificates.X509Certificate2]::new("$PSScriptRoot/root.cer"))
    }
    $handler = New-Object Net.Http.HttpClientHandler
    $handler.AllowAutoRedirect = $false
    $client = New-Object Net.Http.HttpClient($handler)
    try {
        $client.Timeout = [TimeSpan]::FromSeconds(60)
        $client.MaxResponseContentBufferSize = 4096
        # Only .NET sees the key from here on. Windows can log what commands are called with.
        $secret = [Net.NetworkCredential]::new('', $Key).Password
        $client.DefaultRequestHeaders.Authorization = [Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $secret)
        # The installer must read every scope, but only checks the endpoint and key.
        if ($CheckOnly) { $posts = @(@{ form = 1; check = $true }) }
        else { $posts = New-PostList $list $sentAt 5000 }
        foreach ($post in $posts) {
            $result = Send-LeasePost $client $Endpoint $post
            if ($result -ne 0) { return $result }
        }
        if ($Scheduled) {
            [IO.File]::WriteAllText("$StateDirectory/last-send", '')
            return 0
        }
        Write-Output 'Each part was accepted.'
    } finally { $client.Dispose() }
} finally {
    $null = $ended.Set()
    if ($lock) { $lock.Dispose() }
}
