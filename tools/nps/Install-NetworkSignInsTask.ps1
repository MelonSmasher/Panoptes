#requires -Version 5.1
# Run in the reader's own Windows PowerShell console, with its profile loaded.
[CmdletBinding(SupportsShouldProcess)]
param([Parameter(Mandatory)][uri]$Endpoint)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($PSVersionTable.PSEdition -ne 'Desktop' -or $Host.Name -ne 'ConsoleHost') {
    throw 'Use the Windows PowerShell 5.1 console.'
}
if (-not $Endpoint.IsAbsoluteUri -or $Endpoint.Scheme -ne 'https' -or $Endpoint.UserInfo -or
    $Endpoint.Query -or $Endpoint.Fragment -or $Endpoint.AbsolutePath -cne '/api/v1/network-signins') {
    throw 'Use the HTTPS endpoint from Network sign-ins.'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if ($identity.IsSystem -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
    'S-1-5-32-544' -in $identity.Groups.Value -or 'S-1-5-32-544' -in $identity.Claims.Value) {
    throw 'Sign in as the dedicated non-administrator reader.'
}
$account = $identity.Name
$taskName = 'Panoptes Network Sign-ins'
$profileDir = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
if (-not $profileDir -or $profileDir.StartsWith('\\') -or $PSScriptRoot.StartsWith('\\')) {
    throw 'Use a local reader profile and a local script directory.'
}
$state = Join-Path $profileDir 'Panoptes-NPS'
$blob = Join-Path $state 'key.dpapi'
$runner = Join-Path $PSScriptRoot 'Run-NetworkSignInsTask.ps1'
foreach ($file in $runner, (Join-Path $PSScriptRoot 'Send-NetworkSignIns.ps1')) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing $file" }
}
if (Test-Path -LiteralPath $state) { throw "Already exists: $state" }
$service = New-Object -ComObject 'Schedule.Service'
$service.Connect()
$root = $service.GetFolder('\')
foreach ($existing in $root.GetTasks(1)) {
    if ($existing.Name -eq $taskName) { throw "Task already exists: $taskName" }
}
if (-not $PSCmdlet.ShouldProcess("$account on $env:COMPUTERNAME", "Create $state and task '$taskName' for $Endpoint every minute")) { return }

# Make the action point only at the reviewed scripts. No secret in its arguments.
$TASK_CREATE = 2
$TASK_LOGON_PASSWORD = 1
$task = $service.NewTask(0)
$task.RegistrationInfo.Description = 'Send existing Windows NPS sign-ins to Panoptes.'
$task.Principal.UserId = $account
$task.Principal.LogonType = $TASK_LOGON_PASSWORD
$task.Principal.RunLevel = 0
$task.Settings.MultipleInstances = 2 # IgnoreNew
$task.Settings.ExecutionTimeLimit = 'PT1M'
$task.Settings.DisallowStartIfOnBatteries = $false
$task.Settings.StopIfGoingOnBatteries = $false
$trigger = $task.Triggers.Create(1) # TASK_TRIGGER_TIME
$trigger.Repetition.Interval = 'PT1M'
$action = $task.Actions.Create(0) # TASK_ACTION_EXEC
$action.Path = Join-Path $PSHOME 'powershell.exe'
$action.Arguments = '-NoProfile -NonInteractive -File "{0}" -Endpoint "{1}"' -f $runner, $Endpoint.AbsoluteUri

$key = $null
$password = $null
$created = $false
$registered = $false
$wroteKey = $false
try {
    $key = Read-Host 'New Panoptes NPS server key' -AsSecureString
    $password = Read-Host "Windows password for $account" -AsSecureString
    if (-not $key.Length -or -not $password.Length) { throw 'Both values are required.' }
    $null = New-Item -ItemType Directory -Path $state
    $created = $true
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in $identity.User, [Security.Principal.SecurityIdentifier]::new('S-1-5-18'), [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    [IO.Directory]::SetAccessControl($state, $acl)
    # Without -Key, Windows PowerShell uses user-scoped DPAPI.
    $encrypted = ConvertFrom-SecureString -SecureString $key
    $output = [IO.File]::Open($blob, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    $wroteKey = $true
    try {
        $bytes = [Text.Encoding]::ASCII.GetBytes($encrypted)
        $output.Write($bytes, 0, $bytes.Length)
    } finally { $output.Dispose() }
    $trigger.StartBoundary = (Get-Date).AddMinutes(1).ToString('s')
    # TASK_CREATE also rejects a task registered between the check and this call.
    $null = $root.RegisterTaskDefinition($taskName, $task, $TASK_CREATE, $account, [Net.NetworkCredential]::new('', $password).Password, $TASK_LOGON_PASSWORD)
    $registered = $true
} finally {
    if ($null -ne $key) { $key.Dispose() }
    if ($null -ne $password) { $password.Dispose() }
    if ($created -and -not $registered) {
        if ($wroteKey) { [IO.File]::Delete($blob) }
        [IO.Directory]::Delete($state, $false)
    }
}
Write-Output "Registered '$taskName' as $account. Confirm the account has 'Log on as a batch job', wait two minutes, and check Network sign-ins and Get-ScheduledTaskInfo (LastTaskResult 267011 means the task has never run)."
