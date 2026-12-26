# The shared part with a made-up sender that is unlike any real one, so that nothing about one of them stays in here.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$senderSettings = @{
    Task = 'Panoptes Example'; Description = 'Example.'; Folder = 'Panoptes-Example'; Path = '/api/v1/example'
    Send = 'Send-Example.ps1'; Action = 'Invoke-Example.ps1'; State = @('position.txt', 'position.next.txt')
    Every = 'PT15M'; Limit = 'PT5M'; Commands = 'PanoptesExample'; Results = @{ 20 = 'Words of its own.' }
}
. "$PSScriptRoot/PanoptesSender.ps1"

function Assert-Failure([scriptblock]$Action, $Reason) {
    try { & $Action } catch {
        if ($_.Exception.Message -notlike "*$Reason*") { throw }
        return
    }
    throw "Expected $Reason"
}

if (($files -join ' ') -cne 'key.bin Send-Example.ps1 Invoke-Example.ps1 endpoint.txt checking root.cer OwnRoot.cs' -or
    ($stateFiles -join ' ') -cne 'position.txt position.next.txt last-send last-error confirmation' -or $trialSeconds -ne 295) { throw 'Files or time' }
if ((ConvertTo-SenderAddress 'https://inventory.example.net/api/v1/example') -cne 'https://inventory.example.net/api/v1/example') { throw 'Address' }
Assert-Failure { ConvertTo-SenderAddress 'https://inventory.example.net/api/v1/other' } '/api/v1/example'
if ((Get-SenderArguments 'C:\Program Files\Panoptes-Example') -cne '-NoProfile -NonInteractive -File "C:\Program Files\Panoptes-Example\current\Invoke-Example.ps1"') { throw 'Arguments' }
if ((Get-SenderResult 20) -cne 'Words of its own.' -or (Get-SenderResult 15) -notmatch 'Install-PanoptesExample\.ps1' -or
    (Get-SenderResult 401) -notmatch 'refused the key' -or (Get-SenderResult 10) -notmatch 'result 10') { throw 'Results' }

# What Task Scheduler says has to fit this sender, not another one.
$repetition = @{ Interval = 'PT15M'; Duration = '' }
$trigger = [pscustomobject]@{ Count = 1; Type = 1; Enabled = $true; StartBoundary = '2020-01-01T00:00:00'; EndBoundary = ''; Repetition = $repetition }
$trigger | Add-Member ScriptMethod Item { param($index) $this }
$settings = @{ MultipleInstances = 2; ExecutionTimeLimit = 'PT5M'; AllowDemandStart = $true }
$task = [pscustomobject]@{ Enabled = $true; LastTaskResult = 0; LastRunTime = [datetime]::Now; Definition = [pscustomobject]@{ Triggers = $trigger; Settings = $settings } }
Assert-SenderSchedule $task
$repetition.Interval = 'PT1M'
Assert-Failure { Assert-SenderSchedule $task } 'every 15 minutes'
$repetition.Interval = 'PT15M'
$settings.ExecutionTimeLimit = 'PT1M'
Assert-Failure { Assert-SenderSchedule $task } 'every 15 minutes'

$folder = [IO.Path]::Combine([IO.Path]::GetTempPath(), [guid]::NewGuid().ToString())
$null = [IO.Directory]::CreateDirectory("$folder/state")
$null = [IO.Directory]::CreateDirectory("$folder/current")
try {
    # It runs every 15 minutes, so half an hour without a report is fine and an hour is not.
    [IO.File]::WriteAllText("$folder/state/last-send", '')
    foreach ($case in @(@(30, $true), @(60, $false))) {
        [IO.File]::SetLastWriteTimeUtc("$folder/state/last-send", [datetime]::UtcNow.AddMinutes(-$case[0]))
        if ((Get-SenderStatus $task "$folder/state").Working -ne $case[1]) { throw "Status after $($case[0]) minutes" }
    }
    # Its own files are known, those of another sender are not.
    foreach ($name in 'position.txt','position.next.txt','position.txt~RF1a2b.TMP') { [IO.File]::WriteAllText("$folder/state/$name", '') }
    Assert-SenderDirectory "$folder/state" @() $stateFiles
    [IO.File]::WriteAllText("$folder/state/Security.xml", '')
    Assert-Failure { Remove-SenderFiles "$folder/state" $stateFiles } 'Unexpected file'
    [IO.File]::Delete("$folder/state/Security.xml")
    Remove-SenderFiles "$folder/state" $stateFiles
    if ([IO.Directory]::Exists("$folder/state")) { throw 'Left files behind' }
} finally { [IO.Directory]::Delete($folder, $true) }

# Only a sender that asks for a priority sets or checks it. The scheduler's default belongs to Windows.
function Get-SenderAccount { 'SYSTEM' }
function New-TestTask {
    $triggers = [pscustomobject]@{ Count = 1; Type = 1; Enabled = $true; EndBoundary = ''; StartBoundary = ''; Repetition = @{ Duration = '' } }
    $triggers | Add-Member ScriptMethod Create { param($type) $this }
    $triggers | Add-Member ScriptMethod Item { param($number) $this }
    $actions = [pscustomobject]@{ Path = ''; Arguments = '' }
    $actions | Add-Member ScriptMethod Create { param($type) $this }
    $fake = [pscustomobject]@{ Triggers = $triggers; Actions = $actions; Principal = @{}; RegistrationInfo = @{}
        Settings = @{ AllowDemandStart = $true; Priority = 6 } }
    $fake | Add-Member ScriptMethod NewTask { param($flags) $this }
    $fake | Add-Member ScriptMethod GetFolder { param($path) $this }
    $fake | Add-Member ScriptMethod RegisterTaskDefinition { param($name, $definition) [pscustomobject]@{ Definition = $definition } }
    Register-SenderTask $fake 'C:\Program Files\Panoptes-Example'
}
$plain = New-TestTask
if ($plain.Definition.Settings.Priority -ne 6) { throw 'Changed the default task priority.' }
Assert-SenderSchedule $plain
$senderSettings.Priority = 8
$quiet = New-TestTask
if ($quiet.Definition.Settings.Priority -ne 8) { throw 'Did not set the requested task priority.' }
Assert-SenderSchedule $quiet
Assert-Failure { Assert-SenderSchedule $plain } 'priority'
