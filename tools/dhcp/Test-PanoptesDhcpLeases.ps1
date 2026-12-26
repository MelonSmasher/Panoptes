# This test does not register a task, contact a server or use any local DHCP tools.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/PanoptesDhcpLeases.ps1"

if ($taskName -ne 'Panoptes DHCP Leases' -or $senderSettings.Folder -ne 'Panoptes-DHCP' -or $serviceSid -ne 'S-1-5-18') { throw 'Wrong task or account.' }
if ($senderSettings.Priority -ne 8) { throw 'Wrong DHCP task priority.' }
if ($every.TotalMinutes -ne 15 -or $limit.TotalMinutes -le 10 -or $limit -ge $every) { throw 'Unexpected frequency or time limit.' }
if ($senderSettings.Send -cne 'Send-DhcpLeases.ps1' -or ($stateFiles -join ' ') -cne 'sender.lock last-send last-error confirmation') { throw 'Wrong sender files.' }
if ((Get-SenderArguments 'C:\Program Files\Panoptes-DHCP') -cne '-NoProfile -NonInteractive -File "C:\Program Files\Panoptes-DHCP\current\Invoke-PanoptesDhcpLeases.ps1"') {
    throw 'Unexpected task arguments.'
}
if ((Get-SenderResult 10) -notlike '*SYSTEM could not read*' -or (Get-SenderResult 15) -notlike '*Install-PanoptesDhcpLeases.ps1*') { throw 'Unclear check result.' }
$address = 'https://inventory.example.net/api/v1/dhcp-leases'
if ((ConvertTo-SenderAddress $address) -cne $address) { throw 'Changed endpoint.' }
foreach ($bad in 'https://inventory.example.net/api/v1/network-signins', 'http://inventory.example.net/api/v1/dhcp-leases', "$address#test") {
    try { $null = ConvertTo-SenderAddress $bad } catch { continue }
    throw 'Accepted the wrong endpoint.'
}

# Run the actual administrator commands against stand-ins for the shared installer, without elevation.
$folder = [IO.Path]::Combine([IO.Path]::GetTempPath(), [guid]::NewGuid().ToString())
$null = [IO.Directory]::CreateDirectory($folder)
try {
    foreach ($verb in 'Install','Get','Remove') {
        $name = "$verb-PanoptesDhcpLeases.ps1"
        $command = [IO.File]::ReadAllText("$PSScriptRoot/$name")
        if ($command -match 'ExecutionPolicy|LocalGroupMember|Set-Service|Start-Service|Invoke-Expression|AsPlainText|DhcpServerv4') { throw "Unexpected command in $name." }
        [IO.File]::WriteAllText("$folder/$name", $command)
    }
    [IO.File]::WriteAllText("$folder/PanoptesDhcpLeases.ps1", @'
$taskName = 'Fake task'
function Get-SenderFolder { $PSScriptRoot }
function Assert-SenderSource($Source) { if ($Source -ne $PSScriptRoot) { throw 'Wrong folder.' } }
function Get-SenderAddress($Source) { 'https://inventory.example.net/api/v1/dhcp-leases' }
function Test-SenderKey($Base,$Address) { $updating }
function Read-Host {
    [CmdletBinding()] param([string]$Prompt, [switch]$AsSecureString)
    if (-not $AsSecureString) { throw 'Visible key prompt.' }
    $value = [Security.SecureString]::new()
    for ($j=0; $j -lt $length; $j++) { $value.AppendChar('x') }
    $value
}
function Get-SenderScheduler { 'fake' }
function Open-SenderLock($Base) { [IO.MemoryStream]::new() }
function Install-Sender($Scheduler, $Base, $Source, $Address, $Key) {
    if ($Scheduler -ne 'fake' -or $Source -ne $Base -or $Address -ne 'https://inventory.example.net/api/v1/dhcp-leases') { throw 'Installer parameters.' }
    if ($Key) { return $Key.Length }
    return 'kept'
}
function Get-SenderTask($Scheduler,$Base) { 'task' }
function Test-SenderInstallation($Task,$Base) { $Task -eq 'task' }
function Assert-SenderSchedule($Task) { if ($Task -ne 'task') { throw 'Wrong schedule.' } }
function Get-SenderStatus($Task,$State) { 'status' }
function Remove-Sender($Scheduler,$Base) { 'removed' }
'@)
    $updating = $false
    $length = 48
    if ((& "$folder/Install-PanoptesDhcpLeases.ps1") -ne 48) { throw 'The key did not reach the installer.' }
    $length = 0
    $refused = $false
    try { $null = & "$folder/Install-PanoptesDhcpLeases.ps1" } catch { $refused = $_.Exception.Message -like '*wrong length*' }
    if (-not $refused) { throw 'A new sender needs a key.' }
    $updating = $true
    if ((& "$folder/Install-PanoptesDhcpLeases.ps1") -ne 'kept') { throw 'An update lost the installed key.' }
    if ((& "$folder/Get-PanoptesDhcpLeases.ps1") -ne 'status') { throw 'No status.' }
    if ('removed' -notin @(& "$folder/Remove-PanoptesDhcpLeases.ps1")) { throw 'The task remains.' }
} finally { [IO.Directory]::Delete($folder, $true) }
