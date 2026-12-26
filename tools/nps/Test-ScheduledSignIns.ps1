# Exercise the actual SYSTEM task only on a disposable GitHub-hosted Windows runner.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:PANOPTES_NPS_INSTALL_TEST -ne '1') { return }
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $PSVersionTable.PSEdition -ne 'Desktop') { throw 'Requires hosted Windows PowerShell.' }
. "$PSScriptRoot/PanoptesSignIns.ps1"
$base = Get-SignInFolder
$scheduler = Get-SignInScheduler
if ((Get-SignInTask $scheduler $base) -or (Test-Path -LiteralPath $base) -or (Test-Path -LiteralPath "$base.lock")) {
    throw 'The runner already has a sender.'
}

# Only the prompts are simulated. The task has no access to this session.
function Read-Host {
    [CmdletBinding()]
    param([string]$Prompt, [switch]$AsSecureString)
    if (-not $AsSecureString) { return $testUrl }
    $value = [Security.SecureString]::new()
    foreach ($character in $testKey.ToCharArray()) { $value.AppendChar($character) }
    $value.MakeReadOnly()
    $value
}

function Get-TestPosition { [long]([IO.File]::ReadAllText("$base/state/Security.xml") | ConvertFrom-Json).Number }

# The runner has no sign-ins over NPS. Search the real log with the sender's own functions for another kind of event,
# from a bookmark on something else. That also gives the log something newer than the sender's bookmark.
function Test-LogSearch {
    $text = [IO.File]::ReadAllText("$PSScriptRoot/Send-NetworkSignIns.ps1")
    $filter = 'EventID=6272 or EventID=6273'
    if (-not $text.Contains($filter)) { throw 'The sender filters in another way' }
    $tree = [Management.Automation.Language.Parser]::ParseInput($text.Replace($filter, 'EventID=4625'), [ref]$null, [ref]$null)
    foreach ($name in 'Open-Reader','Read-Marked','Test-LogEnd') {
        $function = $tree.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $true)
        . ([scriptblock]::Create($function.Extent.Text))
    }
    $before = Get-WinEvent -LogName Security -MaxEvents 20 -ErrorAction Stop | Where-Object -FilterScript { $_.Id -ne 4625 } | Select-Object -First 1
    $marked = Read-Marked $before.Bookmark
    if ($marked.Number -ne $before.RecordId -or $marked.Time.Ticks -ne $before.TimeCreated.ToUniversalTime().Ticks) {
        throw "A bookmark on $($before.RecordId) leads to $($marked.Number)"
    }
    $name = "panoptes-test-$PID"
    $code = [Panoptes.TestReceiver]::RefusedSignIn($name)
    if ($code -ne 1326) { throw "Windows answered $code to a made-up name" }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $found = $null
    while (-not $found) {
        if ($timer.Elapsed.TotalSeconds -gt 30) { throw 'No refused sign-in (4625) after the bookmark. Check whether Windows audits them.' }
        Start-Sleep -Seconds 1
        $reader = $null
        try {
            $reader = Open-Reader $before.Bookmark
            while ($event = $reader.ReadEvent()) {
                if ($event.RecordId -gt $before.RecordId -and $event.ToXml().Contains($name)) { $found = $event; break }
            }
        } catch [Diagnostics.Eventing.Reader.EventLogException] { if (-not (Test-LogEnd $_)) { throw } }
        finally { if ($reader) { $reader.Dispose() } }
    }
    # Nothing of this kind comes after the newest one. Say what Windows does then, because its documents disagree.
    $newest = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625 } -MaxEvents 1 -ErrorAction Stop
    $reader = $null
    try {
        $reader = Open-Reader $newest.Bookmark
        $event = $reader.ReadEvent()
        $answer = if ($null -eq $event) { 'nothing' } elseif ($event.RecordId -le $newest.RecordId) { 'the last one again' } else { 'a newer one' }
    } catch [Diagnostics.Eventing.Reader.EventLogException] {
        if (-not (Test-LogEnd $_)) { throw }
        $answer = 'error 1168'
    } finally { if ($reader) { $reader.Dispose() } }
    Write-Output "Found 4625 after a bookmark on $($before.Id). After the last one, Windows gives $answer."
}

Add-Type -Path "$PSScriptRoot/TestReceiver.cs" -ErrorAction Stop
$first = 'nps_' + ('a' * 43)
$second = 'nps_' + ('b' * 43)
$store = [Security.Cryptography.X509Certificates.X509Store]::new('Root', 'LocalMachine')
$certificate = New-SelfSignedCertificate -Subject 'CN=127.0.0.1' -TextExtension '2.5.29.17={text}DNS=127.0.0.1&IPAddress=127.0.0.1' -CertStoreLocation 'Cert:\LocalMachine\My' -NotAfter ([datetime]::Now.AddHours(1)) -ErrorAction Stop
try {
    $public = [Security.Cryptography.X509Certificates.X509Certificate2]::new($certificate.RawData)
    $store.Open('ReadWrite')
    try {
        $store.Add($public)
        $receiver = [Panoptes.TestReceiver]::new($certificate, $first, $second)
        try {
            $testUrl = "https://127.0.0.1:$($receiver.Port)/api/v1/network-signins"
            $testKey = $first
            & "$PSScriptRoot/Install-PanoptesSignIns.ps1"
            if ($receiver.FirstCount -lt 1 -or -not [IO.File]::Exists("$base/state/Security.xml")) { throw 'No first report or bookmark' }
            $count = $receiver.FirstCount
            $position = Get-TestPosition
            Test-LogSearch
            $timer = [Diagnostics.Stopwatch]::StartNew()
            do {
                Start-Sleep -Seconds 1
                $task = Get-SignInTask $scheduler $base
                if ($timer.Elapsed.TotalSeconds -gt 180) {
                    $newest = Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop
                    throw "$($receiver.FirstCount - $count) automatic reports, result $($task.LastTaskResult), bookmark $position, now $(Get-TestPosition), log $($newest.RecordId)"
                }
            } while ($receiver.FirstCount -le $count -or $task.State -in 2,4 -or (Get-TestPosition) -le $position)
            $status = & "$PSScriptRoot/Get-PanoptesSignIns.ps1"
            if (-not $status.Working -or $status.LastError) { throw "Automatic run failed. $($status.Result)" }

            $testKey = $second
            & "$PSScriptRoot/Install-PanoptesSignIns.ps1"
            if ($receiver.SecondCount -lt 1) { throw 'The updated task did not use the second key' }
        } finally {
            try { & "$PSScriptRoot/Remove-PanoptesSignIns.ps1" }
            finally { $receiver.Dispose() }
        }
        if ((Get-SignInTask $scheduler $base) -or (Test-Path -LiteralPath $base) -or (Test-Path -LiteralPath "$base.lock")) {
            throw 'Removal left a task, folder or lock.'
        }
    } finally {
        try { $store.Remove($public) } finally { $store.Close() }
    }
} finally {
    Remove-Item -LiteralPath "Cert:\LocalMachine\My\$($certificate.Thumbprint)" -DeleteKey -Force -ErrorAction Stop
}
# The job fails unless it sees this.
$env:PANOPTES_NPS_INSTALL_TEST = 'done'
Write-Output 'Installed, reported, updated and removed.'
