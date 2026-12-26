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
function Get-EarlierSender($Scheduler, $Base) { if ($earlierAddress) { @{ Address = $earlierAddress } } }
function Get-EarlierKey { $value = [Security.SecureString]::new(); foreach ($j in 1..48) { $value.AppendChar('y') }; $value }
function Switch-EarlierSender($Scheduler, $Base, $Earlier, $Install) { 'switched'; & $Install }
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
    $earlierAddress = $null
    $length = 48
    if ((& "$folder/Install-PanoptesDhcpLeases.ps1") -ne 48) { throw 'The key did not reach the installer.' }
    $length = 0
    $refused = $false
    try { $null = & "$folder/Install-PanoptesDhcpLeases.ps1" } catch { $refused = $_.Exception.Message -like '*wrong length*' }
    if (-not $refused) { throw 'A new sender needs a key.' }
    $updating = $true
    if ((& "$folder/Install-PanoptesDhcpLeases.ps1") -ne 'kept') { throw 'An update lost the installed key.' }
    # Only Enter keeps the key of a sender that was set up by hand, unless it was for another address.
    $updating = $false
    $earlierAddress = 'https://inventory.example.net/api/v1/dhcp-leases'
    if ((@(& "$folder/Install-PanoptesDhcpLeases.ps1") -join ' ') -ne 'switched 48') { throw 'The earlier key was not taken over.' }
    $earlierAddress = 'https://other.example.net/api/v1/dhcp-leases'
    $refused = $false
    try { $null = & "$folder/Install-PanoptesDhcpLeases.ps1" } catch { $refused = $_.Exception.Message -like '*wrong length*' }
    if (-not $refused) { throw 'The earlier key would go to another address.' }
    if ((& "$folder/Get-PanoptesDhcpLeases.ps1") -ne 'status') { throw 'No status.' }
    if ('removed' -notin @(& "$folder/Remove-PanoptesDhcpLeases.ps1")) { throw 'The task remains.' }
} finally { [IO.Directory]::Delete($folder, $true) }

# Take over a task that was set up by hand, with a stand-in for Task Scheduler. The temporary folder holds everything.
function Get-SenderAccount { 'SYSTEM' }
$folder = [IO.Path]::Combine([IO.Path]::GetTempPath(), [guid]::NewGuid().ToString())
$base = "$folder/program"
$earlierStore = "$folder/store"
$action = [pscustomobject]@{ Count = 1; Type = 0; Path = "$PSHOME\powershell.exe"; Arguments = '' }
$action | Add-Member ScriptMethod Item { param($number) $this }
$byHand = [pscustomobject]@{ Name = 'Panoptes DHCP leases'; Enabled = $true; State = 3
    Definition = [pscustomobject]@{ Actions = $action; Principal = @{ LogonType = 5; UserId = 'S-1-5-18' } } }
$byHand | Add-Member ScriptMethod GetInstances { param($flags) [pscustomobject]@{ Count = 0 } }
$fake = [pscustomobject]@{ Tasks = @($byHand); Again = 0 }
$fake | Add-Member ScriptMethod GetFolder { param($path) $this }
$fake | Add-Member ScriptMethod GetTasks { param($flags) $this.Tasks }
$fake | Add-Member ScriptMethod DeleteTask { param($name, $flags) $this.Tasks = @() }
$fake | Add-Member ScriptMethod RegisterTaskDefinition { param($name, $definition) $this.Again++; $this.Tasks = @([pscustomobject]@{ Name = $name; Definition = $definition }) }
$ours = '-NoProfile -NonInteractive -File "' + $base + '\Invoke-DhcpLeases.ps1" -Endpoint "' + $address + '"'
function Get-TestFiles { (Get-ChildItem -LiteralPath $folder -Recurse -File | ForEach-Object -Process { $_.Directory.Name + '/' + $_.Name } | Sort-Object) -join ' ' }
try {
    foreach ($path in $base, $earlierStore) { $null = [IO.Directory]::CreateDirectory($path) }
    foreach ($file in 'program/Send-DhcpLeases.ps1','program/Send-DhcpLeases.before.ps1','program/Invoke-DhcpLeases.ps1','store/key.bin','store/last-run.txt') { [IO.File]::WriteAllText("$folder/$file", $file) }
    $before = Get-TestFiles
    foreach ($other in $ours.Replace('-File', '-ExecutionPolicy Bypass -File'), $ours.Replace($base, '/elsewhere'), "$ours -Verbose") {
        $action.Arguments = $other
        if (Get-EarlierSender $fake $base) { throw "Would take over $other" }
    }
    $action.Arguments = $ours
    $byHand.Definition.Principal.UserId = 'S-1-5-20'
    if (Get-EarlierSender $fake $base) { throw 'Would take over the task of another account.' }
    $byHand.Definition.Principal.UserId = 'S-1-5-18'
    [IO.File]::WriteAllText("$base/mine.txt", '')
    $refused = $false
    try { $null = Get-EarlierSender $fake $base } catch { $refused = $_.Exception.Message -like '*Unexpected file*mine.txt*' }
    if (-not $refused) { throw 'Would delete a file that is not ours.' }
    [IO.File]::Delete("$base/mine.txt")

    $earlier = Get-EarlierSender $fake $base
    if ($earlier.Address -cne $address) { throw 'Did not recognize the earlier sender.' }
    $refused = $false
    try { Switch-EarlierSender $fake $base $earlier { if ($fake.Tasks -or [IO.Directory]::Exists($base)) { throw 'In the way' }; throw 'Refused key' } }
    catch { $refused = $_.Exception.Message -eq 'Refused key' }
    if (-not $refused -or $fake.Again -ne 1 -or $fake.Tasks[0].Definition -ne $byHand.Definition -or (Get-TestFiles) -cne $before) { throw 'The earlier sender is not back.' }
    $byHand.Enabled = $true
    $fake.Tasks = @($byHand)
    $said = Switch-EarlierSender $fake $base (Get-EarlierSender $fake $base) { $null = [IO.Directory]::CreateDirectory("$base/current"); 'installed' }
    if ($said -ne 'installed' -or $fake.Tasks -or $fake.Again -ne 1 -or (Get-TestFiles) -or -not [IO.Directory]::Exists("$base/current") -or [IO.Directory]::Exists("$base.before") -or [IO.Directory]::Exists($earlierStore)) { throw 'Something of the earlier sender is left.' }
    if (Get-EarlierSender $fake $base) { throw 'Would take over its own installation.' }
} finally { [IO.Directory]::Delete($folder, $true) }
