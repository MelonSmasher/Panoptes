# Exercise the actual SYSTEM task only on a disposable GitHub-hosted Windows runner.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:PANOPTES_NPS_INSTALL_TEST -ne '1') { return }
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $PSVersionTable.PSEdition -ne 'Desktop') { throw 'Requires hosted Windows PowerShell.' }
. "$PSScriptRoot/PanoptesSignIns.ps1"
$base = Get-SenderFolder
$scheduler = Get-SenderScheduler
if ((Get-SenderTask $scheduler $base) -or (Test-Path -LiteralPath $base) -or (Test-Path -LiteralPath "$base.lock")) {
    throw 'The runner already has a sender.'
}

# Only the prompts are simulated. The task has no access to this session.
function Read-Host {
    [CmdletBinding()]
    param([string]$Prompt, [switch]$AsSecureString)
    if (-not $AsSecureString) { throw "Asked for more than the key: $Prompt" }
    $value = [Security.SecureString]::new()
    foreach ($character in $testKey.ToCharArray()) { $value.AppendChar($character) }
    $value.MakeReadOnly()
    $value
}

# The download as Panoptes makes it: the files that it has, and its address. Windows marks what comes from a browser.
$download = [IO.Path]::Combine([Environment]::GetFolderPath('UserProfile'), "panoptes-test-$PID")
function New-TestDownload($Url, $Root) {
    foreach ($old in "$download/panoptes-signins-dev.zip", "$download/panoptes-signins") {
        if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Recurse -Force -ErrorAction Stop }
    }
    $folder = "$download/pack/panoptes-signins"
    $null = [IO.Directory]::CreateDirectory($folder)
    foreach ($from in $PSScriptRoot, "$PSScriptRoot/../shared") {
        $list = [regex]::Match([IO.File]::ReadAllText("$from/files.go"), '(?m)^//go:embed (.+)$').Groups[1].Value.Trim() -split ' '
        if ($list.Count -lt 2) { throw 'Cannot read the list of files' }
        foreach ($file in $list) { [IO.File]::Copy("$from/$file", "$folder/$file") }
    }
    [IO.File]::WriteAllText("$folder/address.txt", "$Url`r`n")
    if ($Root) { [IO.File]::WriteAllBytes("$folder/root.cer", $Root.RawData) }
    Compress-Archive -Path $folder -DestinationPath "$download/panoptes-signins-dev.zip" -ErrorAction Stop
    Remove-Item -LiteralPath "$download/pack" -Recurse -Force -ErrorAction Stop
    Set-Content -LiteralPath "$download/panoptes-signins-dev.zip" -Stream Zone.Identifier -Value "[ZoneTransfer]", "ZoneId=3" -ErrorAction Stop
}

# Exactly what the page says, in the folder with the download.
function Start-TestInstallation {
    Push-Location -LiteralPath $download -ErrorAction Stop
    try { Unblock-File .\panoptes-signins-dev.zip; Expand-Archive .\panoptes-signins-dev.zip . -Force; .\panoptes-signins\Install-PanoptesSignIns.ps1 }
    finally { Pop-Location }
}

function Assert-TestFailure($Reason, [scriptblock]$Action) {
    try { & $Action } catch {
        if ($_.Exception.Message -notlike "*$Reason*") { throw }
        if ((Get-SenderTask $scheduler $base) -or (Test-Path -LiteralPath $base) -or (Test-Path -LiteralPath "$base.lock")) { throw "Something is left after: $Reason" }
        return
    }
    throw "Expected: $Reason"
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
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope Process -Force -ErrorAction Stop
$store = [Security.Cryptography.X509Certificates.X509Store]::new('Root', 'LocalMachine')
# An authority of its own and a certificate from it, as setup.sh makes them.
$authority = New-SelfSignedCertificate -Subject 'CN=Panoptes test authority' -KeyUsage CertSign, CRLSign -TextExtension '2.5.29.19={critical}{hex}30030101FF' -CertStoreLocation 'Cert:\LocalMachine\My' -NotAfter ([datetime]::Now.AddHours(1)) -ErrorAction Stop
$other = New-SelfSignedCertificate -Subject 'CN=Another test authority' -KeyUsage CertSign, CRLSign -TextExtension '2.5.29.19={critical}{hex}30030101FF' -CertStoreLocation 'Cert:\LocalMachine\My' -NotAfter ([datetime]::Now.AddHours(1)) -ErrorAction Stop
$certificate = $receiver = $null
try {
    $certificate = New-SelfSignedCertificate -Signer $authority -Subject 'CN=Panoptes test' -TextExtension '2.5.29.17={text}DNS=127.0.0.1&IPAddress=127.0.0.1' -CertStoreLocation 'Cert:\LocalMachine\My' -NotAfter ([datetime]::Now.AddHours(1)) -ErrorAction Stop
    $receiver = [Panoptes.TestReceiver]::new($certificate, $first, $second)
    $null = [IO.Directory]::CreateDirectory($download)
    $testUrl = "https://127.0.0.1:$($receiver.Port)/api/v1/network-signins"
    New-TestDownload $testUrl
    $testKey = $first
    $public = [Security.Cryptography.X509Certificates.X509Certificate2]::new($authority.RawData)

    # A script with the mark does not run. That is why the command takes it off first.
    [IO.File]::WriteAllText("$download/marked.ps1", '1')
    Set-Content -LiteralPath "$download/marked.ps1" -Stream Zone.Identifier -Value "[ZoneTransfer]", "ZoneId=3" -ErrorAction Stop
    Assert-TestFailure 'marked.ps1' { & "$download/marked.ps1" }
    # Windows does not know the certificate yet. The real task has to say so, and everything has to go again.
    Assert-TestFailure 'does not trust the certificate' { Start-TestInstallation }
    if ($receiver.FirstCount) { throw 'The sender trusted an unknown certificate' }

    # The root of another authority changes nothing about that.
    New-TestDownload $testUrl $other
    Assert-TestFailure 'does not trust the certificate' { Start-TestInstallation }
    if ($receiver.FirstCount) { throw 'The sender trusted the root of another authority' }

    # If it is refused below, the made-up certificates themselves are not the reason.
    $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
    $chain.ChainPolicy.RevocationMode = 'NoCheck'
    $chain.ChainPolicy.VerificationFlags = 'AllowUnknownCertificateAuthority'
    $null = $chain.ChainPolicy.ExtraStore.Add($public)
    if (-not $chain.Build($certificate) -or $chain.ChainElements.Count -ne 2) { throw "The test certificates make no chain: $($chain.ChainStatus | ForEach-Object { $_.Status })" }

    New-TestDownload $testUrl $public
    $store.Open('ReadWrite')
    try {
        # Others could change what SYSTEM runs. The new download has to be unpacked for that first.
        Unblock-File -LiteralPath "$download/panoptes-signins-dev.zip" -ErrorAction Stop
        Expand-Archive -LiteralPath "$download/panoptes-signins-dev.zip" -DestinationPath $download -Force -ErrorAction Stop
        $open = [IO.Directory]::GetAccessControl("$download/panoptes-signins")
        $users = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
        $open.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($users, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        [IO.Directory]::SetAccessControl("$download/panoptes-signins", $open)
        Assert-TestFailure 'can change' { & "$download/panoptes-signins/Install-PanoptesSignIns.ps1" }
        Remove-Item -LiteralPath "$download/panoptes-signins" -Recurse -Force -ErrorAction Stop
        try {
            Start-TestInstallation
            if ($receiver.FirstCount -lt 1 -or -not [IO.File]::Exists("$base/state/Security.xml")) { throw 'No first report or bookmark' }
            $count = $receiver.FirstCount
            $position = Get-TestPosition
            Test-LogSearch
            $timer = [Diagnostics.Stopwatch]::StartNew()
            do {
                Start-Sleep -Seconds 1
                $task = Get-SenderTask $scheduler $base
                if ($timer.Elapsed.TotalSeconds -gt 180) {
                    $newest = Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop
                    throw "$($receiver.FirstCount - $count) automatic reports, result $($task.LastTaskResult), bookmark $position, now $(Get-TestPosition), log $($newest.RecordId)"
                }
            } while ($receiver.FirstCount -le $count -or $task.State -in 2,4 -or (Get-TestPosition) -le $position)
            $status = & "$download/panoptes-signins/Get-PanoptesSignIns.ps1"
            if (-not $status.Working -or $status.LastError) { throw "Automatic run failed. $($status.Result)" }

            # The sender knew the root from the download. Nothing has gone into the store of Windows.
            if (Test-Path -LiteralPath "Cert:\LocalMachine\Root\$($authority.Thumbprint)") { throw 'The root got into the store of Windows' }

            # An update with only Enter keeps the key.
            $count = $receiver.FirstCount
            $testKey = ''
            Start-TestInstallation
            if ($receiver.FirstCount -le $count) { throw 'Enter did not keep the key' }
            # Without it in the download, what Windows trusts still counts.
            New-TestDownload $testUrl
            $store.Add($public)
            $testKey = $second
            Start-TestInstallation
            if ([IO.File]::Exists("$base/current/root.cer")) { throw 'Kept the root of the earlier download' }
            if ($receiver.SecondCount -lt 1) { throw 'The updated task did not use the second key' }
        } finally {
            & "$PSScriptRoot/Remove-PanoptesSignIns.ps1"
        }
        if ((Get-SenderTask $scheduler $base) -or (Test-Path -LiteralPath $base) -or (Test-Path -LiteralPath "$base.lock")) {
            throw 'Removal left a task, folder or lock.'
        }
    } finally {
        try { $store.Remove($public) } finally { $store.Close() }
    }
} finally {
    if ($receiver) { $receiver.Dispose() }
    if ([IO.Directory]::Exists($download)) { Remove-Item -LiteralPath $download -Recurse -Force -ErrorAction Stop }
    foreach ($made in $certificate, $other, $authority) {
        if ($made) { Remove-Item -LiteralPath "Cert:\LocalMachine\My\$($made.Thumbprint)" -DeleteKey -Force -ErrorAction Stop }
    }
}
# The job fails unless it sees this.
$env:PANOPTES_NPS_INSTALL_TEST = 'done'
Write-Output 'Installed, reported, updated and removed.'
