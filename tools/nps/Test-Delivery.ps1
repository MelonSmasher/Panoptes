# Use loopback and made-up events only. Replace Windows log
# access in a temporary copy. Keep the production HTTP client and file operations.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.Serialization
$dir = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
[void][IO.Directory]::CreateDirectory($dir)
$script = Join-Path $dir 'Sender.ps1'
$state = Join-Path $dir 'state'
[void][IO.Directory]::CreateDirectory($state)
$current = Join-Path $state 'Security.xml'
$candidate = Join-Path $state 'Security.next.xml'
$original = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Send-NetworkSignIns.ps1'))
$fake = @'
function Get-BookmarkCodec { [Runtime.Serialization.DataContractSerializer]::new([string]) }
function Get-Bounds {
    $today = [datetime]::UtcNow.Date
    $end = if ($env:LOG_CASE -eq 'batch') { 103 } else { 3 }
    @{ First = 1; Earliest = $today.AddDays(-2); Last = $end; Time = $today; Mark = [string]$end }
}
function Open-Reader($mark) {
    if ($env:LOG_CASE -eq 'seed') { throw 'First run scanned the log.' }
    $reader = [pscustomobject]@{ Number = [int]$mark }
    $reader | Add-Member ScriptMethod Dispose {}
    $reader | Add-Member ScriptMethod ReadEvent {
        $this.Number++
        if ($env:LOG_CASE -eq 'quiet') { return $null }
        $id = 6272
        $item = [pscustomobject]@{ Id=$id; RecordId=$this.Number; TimeCreated=[datetime]::UtcNow.Date; Bookmark=[string]$this.Number }
        $item | Add-Member ScriptMethod Dispose {}
        $item | Add-Member ScriptMethod ToXml {
            $pad = if ($env:LOG_CASE -eq 'batch') { 'a' * 490 } else { 'Example' }
            '<Event><System><EventID>6272</EventID><EventRecordID>' + $this.RecordId + '</EventRecordID><TimeCreated SystemTime="2026-01-03T00:00:00Z"/></System><EventData><Data Name="NASPortType">15</Data><Data Name="FullyQualifiedSubjectUserName">EXAMPLE\sam</Data><Data Name="SubjectUserSid">S-1-5-21-1-2-3-4</Data><Data Name="NetworkPolicyName">' + $pad + '</Data><Data Name="CallingStationID">02-00-5E-00-53-01</Data></EventData></Event>'
        }
        $item
    }
    $reader
}
'@
$source = $original.Substring(0, $original.IndexOf('function Get-BookmarkCodec')) + $fake + "`n" + $original.Substring($original.IndexOf('function Save-Position'))
$source = $source.Replace("-ne 'https'", "-ne 'http'")
$listener = [Net.HttpListener]::new()
$url = 'http://127.0.0.1:18923/'
$listener.Prefixes.Add($url)
$listener.Start()

function Start-TestSender {
    $p = [Diagnostics.Process]::new()
    $p.StartInfo.FileName = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    $p.StartInfo.Arguments = '-NoProfile -NonInteractive -Command "& ''{0}'' -Endpoint ''{1}'' -StateDirectory ''{2}'' -Key (ConvertTo-SecureString ''nps_example'' -AsPlainText -Force)"' -f $script,$url,$state
    $p.StartInfo.UseShellExecute = $false
    $p.StartInfo.RedirectStandardError = $true
    [void]$p.Start()
    $p
}
function Finish-TestSender($p, [bool]$success) {
    if (-not $p.WaitForExit(46000)) { $p.Kill(); throw 'Exceeded the run limit.' }
    $detail = $p.StandardError.ReadToEnd()
    if (($p.ExitCode -eq 0) -ne $success) { throw "Exit $($p.ExitCode) $detail" }
    $p.Dispose()
    return $detail
}
function Reset-State([int]$number = 2) {
    $codec = [Runtime.Serialization.DataContractSerializer]::new([string])
    $buffer = [IO.MemoryStream]::new()
    $codec.WriteObject($buffer, [string]$number)
    $data = @{Number=$number; Ticks=[datetime]::UtcNow.Date.AddDays(-1).Ticks; Token=[Convert]::ToBase64String($buffer.ToArray())}
    [IO.File]::WriteAllText($current, (ConvertTo-Json -InputObject $data))
    $buffer.Dispose()
}
function Check-State([int]$want) {
    $seen = ([IO.File]::ReadAllText($current) | ConvertFrom-Json).Number
    if ($seen -ne $want -or @(Get-ChildItem $state -Filter 'Security*').Count -gt 2) { throw "Expected bookmark $want, got $seen" }
}
$stored = @{}
function Receive-Post([string]$mode) {
    $read = $listener.GetContextAsync()
    if (-not $read.Wait(15000)) { if ($p.HasExited) { throw $p.StandardError.ReadToEnd() }; throw 'No post.' }
    $exchange = $read.Result
    if ($exchange.Request.Headers['Authorization'] -ne 'Bearer nps_example') { throw 'Wrong authorization.' }
    $raw = [IO.StreamReader]::new($exchange.Request.InputStream).ReadToEnd()
    $data = $raw | ConvertFrom-Json
    $items = $data.Records
    if ($mode -eq 'gap' -and -not $data.Gap) { throw 'No gap.' }
    if ($mode -eq 'heartbeat' -and ($items.Count -or $data.Gap)) { throw 'Expected heartbeat.' }
    if ($items.Count -gt 100 -or [Text.Encoding]::UTF8.GetByteCount($raw) -gt 65536) { throw 'Oversize post.' }
    $reply = $exchange.Response
    if ($mode -eq 'hang') { return }
    if ($mode -eq 'reject') {
        $reply.StatusCode = 401
        $bytes = [Text.Encoding]::UTF8.GetBytes('secret-body-never-logged')
        $reply.OutputStream.Write($bytes, 0, $bytes.Length)
    }
    else {
        foreach ($item in $items) { $stored["$($item.Number)-$($item.At)"] = $true }
        if ($mode -eq 'lost') { $reply.StatusCode = 503 }
        $body = if ($mode -eq 'partial') { '{}' } else { '{"accepted":' + $items.Count + ',"refused":0}' }
        $bytes = [Text.Encoding]::UTF8.GetBytes($body)
        $reply.OutputStream.Write($bytes, 0, $bytes.Length)
    }
    $reply.Close()
}

try {
    [IO.File]::WriteAllText($script, $source)
    $env:LOG_CASE = 'seed'
    $p = Start-TestSender
    Receive-Post 'heartbeat'
    $null = Finish-TestSender $p $true
    Check-State 3
    Write-Output 'First run starts at the last event'
    Reset-State
    $env:LOG_CASE = 'ordinary'
    foreach ($mode in 'reject','partial','lost','hang','accept','empty') {
        $p = Start-TestSender
        Receive-Post 'heartbeat'
        if ($mode -ne 'empty') { Receive-Post $mode }
        if ($mode -eq 'hang') { $null = Finish-TestSender (Start-TestSender) $true }
        $ok = $mode -in 'accept','empty'
        $detail = Finish-TestSender $p $ok
        if ($mode -eq 'reject' -and ($detail -notmatch 'Server answered 401' -or $detail -match 'secret-body-never-logged')) {
            throw "Unexpected error detail: $detail"
        }
        if ($ok) { Check-State 3 } else { Check-State 2 }
        Write-Output "$mode passed"
    }
    if ($stored.Count -ne 1) { throw 'Retry changed what was stored.' }
    foreach ($case in 'quiet','corrupt','clear','batch') {
        $env:LOG_CASE = $case
        Reset-State
        if ($case -eq 'corrupt') { [IO.File]::WriteAllText($current, '{') }
        if ($case -eq 'clear') { Reset-State 200 }
        $p = Start-TestSender
        if ($case -in 'corrupt','clear') { Receive-Post 'gap' } else { Receive-Post 'heartbeat' }
        if ($case -eq 'clear') { Receive-Post 'accept' }
        if ($case -eq 'batch') { 1..3 | ForEach-Object { Receive-Post 'accept' } }
        $null = Finish-TestSender $p $true
        if ($case -eq 'batch') { Check-State 103 } else { Check-State 3 }
        Write-Output "$case passed"
    }
    $env:LOG_CASE = 'ordinary'
    foreach ($mark in '    Send-Page @()', '    $reader = Open-Reader', '            $page = Read-Page', '            if ($page.Records.Count)', '            Commit-Position', '            if ($page.Through') {
        Reset-State
        $cut = $source.LastIndexOf($mark)
        if ($cut -lt 0) { throw "No cut at $mark" }
        [IO.File]::WriteAllText($script, $source.Insert($cut, "        [Diagnostics.Process]::GetCurrentProcess().Kill()`n"))
        $p = Start-TestSender
        if ($cut -gt $source.LastIndexOf('    Send-Page @()')) { Receive-Post 'heartbeat' }
        if ($cut -gt $source.LastIndexOf('            if ($page.Records.Count)')) { Receive-Post 'accept' }
        $null = Finish-TestSender $p $false
        if ($cut -gt $source.LastIndexOf('            Commit-Position')) { Check-State 3 } else { Check-State 2 }
        Write-Output "Killed before $mark passed"
    }
} finally {
    $listener.Close()
    [IO.Directory]::Delete($dir, $true)
}
