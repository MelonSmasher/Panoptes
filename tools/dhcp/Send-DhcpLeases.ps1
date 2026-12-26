#requires -Version 5.1
# Sends the leases of this Windows DHCP server to Panoptes, once, and ends. It runs on the DHCP server itself, needs nothing
# installed, and leaves nothing behind. It only reads, with Get-DhcpServerv4Scope and Get-DhcpServerv4Lease. See
# docs/dhcp-leases.md.
[CmdletBinding()]
param(
    # Where to send them, as shown under Settings > DHCP servers.
    [Parameter(Mandatory)][uri]$Endpoint,
    # The key of this server. Without it, the script asks.
    [Security.SecureString]$Key,
    # Only count, and send nothing.
    [switch]$CountOnly,
    # After this long, it ends its own PowerShell process, whatever it's waiting for.
    [ValidateRange(1, 3600)][int]$MostSeconds = 600
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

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
    $networks = 0
    foreach ($scope in @(Get-DhcpServerv4Scope -ErrorAction Stop)) {
        $network = ConvertTo-NetworkText $scope.ScopeId $scope.SubnetMask
        $networks++
        try { $leases = @(Get-DhcpServerv4Lease -ScopeId $scope.ScopeId -ErrorAction Stop) } catch { $unread.Add($network); continue }
        foreach ($lease in $leases) {
            $entry = ConvertTo-LeaseEntry $lease $network
            if ($null -ne $entry) { $entries.Add($entry) }
        }
    }
    if ($networks -eq $unread.Count) { throw 'No network could be read.' }
    return @{ Networks = $networks; Unread = $unread.ToArray(); Leases = $entries.ToArray() }
}

# Splits the list into posts of a size that proxies let through.
function New-PostList($list, $sentAt, [int]$most) {
    $posts = New-Object 'Collections.Generic.List[object]'
    $parts = [Math]::Max(1, [int][Math]::Ceiling($list.Leases.Length / $most))
    $snapshot = [guid]::NewGuid().ToString()
    $unread = $list.Unread
    for ($part = 1; $part -le $parts; $part++) {
        $first = ($part - 1) * $most
        $count = [Math]::Min($most, $list.Leases.Length - $first)
        $some = [object[]]::new($count)
        [Array]::Copy($list.Leases, $first, $some, 0, $count)
        $posts.Add(@{ form = 1; snapshot = $snapshot; part = $part; parts = $parts; sent_at = $sentAt; unread = $unread; leases = $some })
        $unread = @() # only the first part lists the networks that could not be read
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

function Send-LeasePost($client, [uri]$address, $post) {
    [byte[]]$packed = ConvertTo-PackedJson $post
    for ($attempt = 1; ; $attempt++) {
        $content = [Net.Http.ByteArrayContent]::new($packed) # a new one each time: sending it uses it up
        $content.Headers.ContentType = [Net.Http.Headers.MediaTypeHeaderValue]::new('application/json')
        $content.Headers.ContentEncoding.Add('gzip')
        $reply = $client.PostAsync($address, $content).GetAwaiter().GetResult()
        try { $status = [int]$reply.StatusCode } finally { $reply.Dispose() }
        if ($status -eq 200) { return }
        $delay = Get-RetryDelay $status $attempt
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
try {
    $sentAt = ConvertTo-UtcText ([datetime]::UtcNow)
    $list = Read-DhcpLeaseList
    Write-Output "$($list.Leases.Length) leases in $($list.Networks) networks, of which $($list.Unread.Length) couldn't be read."
    if ($CountOnly) {
        Write-Output 'Nothing was sent.'
        return
    }
    if ($null -eq $Key) { $Key = Read-Host 'The key of this DHCP server' -AsSecureString }

    Add-Type -AssemblyName System.Net.Http
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $handler = New-Object Net.Http.HttpClientHandler
    $handler.AllowAutoRedirect = $false
    $client = New-Object Net.Http.HttpClient($handler)
    try {
        $client.Timeout = [TimeSpan]::FromSeconds(60)
        $client.MaxResponseContentBufferSize = 4096
        # Only .NET sees the key from here on. Windows can log what commands are called with.
        $secret = [Net.NetworkCredential]::new('', $Key).Password
        $client.DefaultRequestHeaders.Authorization = [Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $secret)
        foreach ($post in (New-PostList $list $sentAt 5000)) { Send-LeasePost $client $Endpoint $post }
        Write-Output 'Each part was accepted.'
    } finally { $client.Dispose() }
} finally { $null = $ended.Set() }
