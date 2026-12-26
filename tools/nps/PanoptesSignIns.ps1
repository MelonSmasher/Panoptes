#requires -Version 5.1
# Shared by the three administrator commands. The scheduled task only loads the sender.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$taskName = 'Panoptes Network Sign-ins'
$serviceSid = 'S-1-5-18'
$files = @('key.bin', 'Send-NetworkSignIns.ps1', 'Invoke-PanoptesSignIns.ps1', 'endpoint.txt', 'checking')
$trialSeconds = 55
$stateFiles = @('Security.xml', 'Security.next.xml', 'sender.lock', 'last-send', 'last-error', 'confirmation')

function ConvertTo-SignInAddress([string]$Text) {
    $uri = $null
    if (-not [uri]::TryCreate($Text, [UriKind]::Absolute, [ref]$uri) -or
        $uri.Scheme -ne 'https' -or $uri.UserInfo -or $uri.Query -or $uri.Fragment -or
        $uri.AbsolutePath -cne '/api/v1/network-signins' -or -not $uri.IsWellFormedOriginalString()) {
        throw 'Paste the full HTTPS address from Where to send sign-ins.'
    }
    $uri.AbsoluteUri
}

function Get-AuditWarning($Flags) {
    if ($null -eq $Flags) { return 'Could not check Network Policy Server auditing. Check it in Windows.' }
    if (-not ($Flags -band 3)) { return 'NPS auditing is off. Windows is not recording events 6272 or 6273. Panoptes will receive only heartbeats.' }
    if (-not ($Flags -band 1)) { return 'Windows is not auditing successful NPS sign-ins (6272). Panoptes cannot see them.' }
    if (-not ($Flags -band 2)) { return 'Windows is not auditing refused NPS sign-ins (6273). Panoptes cannot see those computer names.' }
}

function Import-SignInAudit {
    if (-not ('Panoptes.NpsAudit' -as [type])) {
        Add-Type -Path "$PSScriptRoot/NpsAudit.cs" -ErrorAction Stop
    }
}

function Show-SignInAudit {
    try {
        Import-SignInAudit
        $flags = [Panoptes.NpsAudit]::Read()
    } catch { $flags = $null }
    $warning = Get-AuditWarning $flags
    if ($warning) { Write-Warning $warning }
}

function Get-SignInResult($Code) {
    switch ($Code) {
        0 { 'Panoptes accepted the report.' }
        10 { 'SYSTEM needs Read permission on the Windows Security log. A domain policy can set this permission. No rights were changed.' }
        11 { 'Could not reach Panoptes. Check the address and Windows certificate trust.' }
        12 { 'Could not open the saved key. Run the installer again with a valid key.' }
        13 { 'The sender is already running.' }
        14 { 'Panoptes did not confirm the whole report.' }
        15 { 'The installation stopped during its test, so the sender sends nothing. Run Install-PanoptesSignIns.ps1 again.' }
        401 { 'Panoptes refused the key. Check that it belongs to this server and has not been revoked.' }
        267009 { 'The task is running.' }
        267011 { 'The task has never run.' }
        default {
            if ($Code -ge 300 -and $Code -le 599) { "Panoptes answered HTTP $Code." }
            else { "The task failed (result $Code). Check the Windows task history, script policy and bookmark folder." }
        }
    }
}

function Get-SignInFolder {
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or -not [Environment]::Is64BitProcess) {
        throw 'Use 64-bit Windows PowerShell 5.1.'
    }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not [Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Open Windows PowerShell as an administrator.'
    }
    [IO.Path]::Combine([Environment]::GetFolderPath('ProgramFiles'), 'Panoptes-NPS')
}

function Get-SignInScheduler {
    $scheduler = New-Object -ComObject Schedule.Service -ErrorAction Stop
    $scheduler.Connect()
    $scheduler
}

function Get-SignInArguments($Base) {
    '-NoProfile -NonInteractive -File "{0}\current\Invoke-PanoptesSignIns.ps1"' -f $Base
}

function Get-SignInTask($Scheduler, $Base) {
    foreach ($task in $Scheduler.GetFolder('\').GetTasks(1)) {
        if ($task.Name -ne $taskName) { continue }
        $definition = $task.Definition
        $actions = $definition.Actions
        if ($actions.Count -ne 1 -or $actions.Item(1).Type -ne 0 -or
            $actions.Item(1).Path -ne "$PSHOME\powershell.exe" -or
            $actions.Item(1).Arguments -ne (Get-SignInArguments $Base) -or
            $definition.Principal.LogonType -ne 5 -or (ConvertTo-SignInSid $definition.Principal.UserId) -ne $serviceSid) {
            throw "The existing task '$taskName' belongs to another installation. Check it in Task Scheduler."
        }
        return $task
    }
    return $null
}

function ConvertTo-SignInSid([string]$Account) {
    if ($Account -match '^S-1-') { return $Account }
    [Security.Principal.NTAccount]::new($Account).Translate([Security.Principal.SecurityIdentifier]).Value
}

function Get-SignInAccount {
    [Security.Principal.SecurityIdentifier]::new($serviceSid).Translate([Security.Principal.NTAccount]).Value
}

# Windows may write the same duration in another way, such as PT60S.
function ConvertTo-SignInDuration([string]$Text) {
    if (-not $Text) { return [timespan]::Zero }
    try { [Xml.XmlConvert]::ToTimeSpan($Text) } catch { [timespan]::MinValue }
}

function Assert-SignInSchedule($Task) {
    $definition = $Task.Definition
    $xml = [xml]$definition.XmlText
    $required = $xml.SelectNodes("//*[local-name()='RequiredPrivileges']/*")
    if ($required.Count -ne 1 -or $required[0].InnerText -ne 'SeChangeNotifyPrivilege') {
        throw 'The task privileges have changed. Remove and reinstall the sender.'
    }
    $triggers = $definition.Triggers
    $minute = [timespan]::FromMinutes(1)
    if ($triggers.Count -ne 1 -or $triggers.Item(1).Type -ne 1 -or -not $triggers.Item(1).Enabled -or
        -not $triggers.Item(1).StartBoundary -or [datetime]$triggers.Item(1).StartBoundary -gt [datetime]::Now -or
        (ConvertTo-SignInDuration $triggers.Item(1).Repetition.Interval) -ne $minute -or
        (ConvertTo-SignInDuration $triggers.Item(1).Repetition.Duration) -ne [timespan]::Zero -or
        $triggers.Item(1).EndBoundary -or $definition.Settings.MultipleInstances -ne 2 -or
        (ConvertTo-SignInDuration $definition.Settings.ExecutionTimeLimit) -ne $minute -or -not $definition.Settings.AllowDemandStart) {
        throw 'Check the task in Task Scheduler. It must run every minute, on demand and without overlapping runs.'
    }
}

function Register-SignInTask($Scheduler, $Base) {
    $account = Get-SignInAccount
    $task = $Scheduler.NewTask(0)
    $task.RegistrationInfo.Description = 'Send new network sign-ins to Panoptes every minute.'
    $task.Principal.UserId = $account
    $task.Principal.RunLevel = 0
    $task.Settings.Compatibility = 3 # Task Scheduler 2.1, with RequiredPrivileges
    $task.Settings.MultipleInstances = 2 # IgnoreNew
    $task.Settings.ExecutionTimeLimit = 'PT1M'
    $task.Settings.DisallowStartIfOnBatteries = $false
    $task.Settings.StopIfGoingOnBatteries = $false
    $trigger = $task.Triggers.Create(1)
    $trigger.StartBoundary = '2020-01-01T00:00:00'
    $trigger.Repetition.Interval = 'PT1M'
    $action = $task.Actions.Create(0)
    $action.Path = "$PSHOME\powershell.exe"
    $action.Arguments = Get-SignInArguments $Base
    # Keep only directory traversal. SYSTEM can read Security through the log ACL.
    $xml = [xml]$task.XmlText
    $principal = $xml.SelectSingleNode("//*[local-name()='Principal']")
    $required = $xml.CreateElement('RequiredPrivileges', $principal.NamespaceURI)
    $privilege = $xml.CreateElement('Privilege', $principal.NamespaceURI)
    $privilege.InnerText = 'SeChangeNotifyPrivilege'
    $null = $required.AppendChild($privilege)
    $null = $principal.AppendChild($required)
    $task.XmlText = $xml.OuterXml
    # TASK_LOGON_SERVICE_ACCOUNT. Set it after the XML, whose schema has no value for it.
    $task.Principal.LogonType = 5
    # TASK_CREATE refuses a collision, including a task added since our check.
    $Scheduler.GetFolder('\').RegisterTaskDefinition($taskName, $task, 2, $account, $null, 5)
}

function Suspend-SignInTask($Task) {
    $Task.Enabled = $false
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($Task.State -in 2,4 -or $Task.GetInstances(0).Count) {
        if ($timer.Elapsed.TotalSeconds -gt 65) { throw 'The previous task is still running.' }
        Start-Sleep -Milliseconds 500 -ErrorAction Stop
    }
}

function Test-SignInDelivery($Task, $State) {
    $receipt = [IO.Path]::Combine($State, 'confirmation')
    $attempt = ([IO.File]::ReadAllText("$State/../current/checking") -split ' ')[0]
    Write-Host 'Waiting up to a minute for Panoptes to confirm the report.'
    $Task.Enabled = $true
    $before = $Task.LastRunTime
    $null = $Task.Run($null)
    $timer = [Diagnostics.Stopwatch]::StartNew()
    # Only the action's own answer to this test decides. An idle task may not have started yet,
    # and its last result can be an older one, so that only words a failure at the end.
    while ($timer.Elapsed.TotalSeconds -le $trialSeconds) {
        Start-Sleep -Milliseconds 500 -ErrorAction Stop
        if ($Task.State -in 2,4 -or $Task.GetInstances(0).Count -or -not [IO.File]::Exists($receipt)) { continue }
        $answer = @([IO.File]::ReadAllText($receipt) -split ' ')
        if ($answer[0] -cne $attempt) { continue }
        if ($answer.Count -eq 1) { return }
        throw (Get-SignInResult ([int]$answer[1]))
    }
    if ($Task.LastRunTime -eq $before) { throw 'Task Scheduler did not start the test. Check the Windows task history.' }
    $code = $Task.LastTaskResult
    if ($code -notin 0,267009,267011,267045) { throw (Get-SignInResult $code) }
    throw 'No new confirmation from Panoptes. Check the Windows task history.'
}

function New-SignInAcl {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    foreach ($id in 'S-1-5-18', 'S-1-5-32-544') {
        $sid = [Security.Principal.SecurityIdentifier]::new($id)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    $acl
}

# Windows returns rules in a collection that Compare-Object would take for one object, so list them.
function Compare-SignInRule($Wanted, $Actual) {
    Compare-Object -ReferenceObject @($Wanted) -DifferenceObject @($Actual) -Property IdentityReference,FileSystemRights,AccessControlType,InheritanceFlags,PropagationFlags,IsInherited -ErrorAction Stop
}

function Assert-SignInAcl($Path) {
    $actual = [IO.Directory]::GetAccessControl($Path)
    $sid = [Security.Principal.SecurityIdentifier]
    $expected = New-SignInAcl
    $rules = $actual.GetAccessRules($true, $true, $sid)
    $wanted = $expected.GetAccessRules($true, $true, $sid)
    if (-not $actual.AreAccessRulesProtected -or $actual.GetOwner($sid).Value -notin 'S-1-5-18','S-1-5-32-544' -or
        (Compare-SignInRule $wanted $rules)) {
        throw "Unexpected owner or permissions on $Path. Check the installation before continuing."
    }
}

function New-SignInDirectory($Path) {
    if (Test-Path -LiteralPath $Path -ErrorAction Stop) { throw "Already exists at $Path." }
    $null = [IO.Directory]::CreateDirectory($Path, (New-SignInAcl))
    Assert-SignInAcl $Path
}

function Protect-SignInKey([Security.SecureString]$Key, $Path) {
    Add-Type -AssemblyName System.Security -ErrorAction Stop
    $bytes = [byte[]]::new($Key.Length * 2)
    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Key)
    try {
        [Runtime.InteropServices.Marshal]::Copy($pointer, $bytes, 0, $bytes.Length)
        $blob = [Security.Cryptography.ProtectedData]::Protect($bytes, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
        [IO.File]::WriteAllBytes($Path, $blob)
    } finally {
        [Array]::Clear($bytes, 0, $bytes.Length)
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
    }
}

# Replacing the bookmark leaves this behind if the power goes out at that moment.
function Test-SignInTemporaryFile($Leaf, $Names) {
    'Security.xml' -in $Names -and $Leaf -match '^Security\.xml~RF[0-9a-f]+\.TMP$'
}

function Assert-SignInDirectory($Path, $Directories, $Names) {
    $link = [IO.FileAttributes]::ReparsePoint
    if ([IO.File]::GetAttributes($Path) -band $link) { throw "Unexpected link at $Path." }
    foreach ($entry in [IO.Directory]::GetFileSystemEntries($Path)) {
        $leaf = [IO.Path]::GetFileName($entry)
        try { $attributes = [IO.File]::GetAttributes($entry) }
        catch [IO.FileNotFoundException] {
            # The running sender can commit its temporary bookmark during the first check.
            if (($leaf -eq 'Security.next.xml' -and $leaf -in $Names) -or (Test-SignInTemporaryFile $leaf $Names)) { continue }
            throw
        }
        if (($attributes -band $link) -or
            (($attributes -band [IO.FileAttributes]::Directory) -and $leaf -notin $Directories) -or
            (-not ($attributes -band [IO.FileAttributes]::Directory) -and $leaf -notin $Names -and -not (Test-SignInTemporaryFile $leaf $Names))) {
            throw "Unexpected file, folder or link at $entry. Check it before continuing."
        }
    }
}

function Test-SignInInstallation($Task, $Base, [switch]$Removing) {
    if (-not (Test-Path -LiteralPath $Base -ErrorAction Stop)) {
        if ($Task -and -not $Removing) { throw "The task exists but its folder is missing. Check $Base." }
        return [bool]$Task
    }
    if (-not $Task -and -not $Removing) { throw "The folder $Base already exists without this task. Run Remove-PanoptesSignIns.ps1 first." }
    $folders = 'current','state','previous','new','old-state'
    Assert-SignInDirectory $Base $folders @()
    Assert-SignInAcl $Base
    foreach ($folder in $folders) {
        $path = "$Base/$folder"
        if (-not [IO.Directory]::Exists($path)) {
            if ($folder -in 'current','state' -and -not $Removing) {
                throw "$path is missing. Run Remove-PanoptesSignIns.ps1, then Install-PanoptesSignIns.ps1. That starts at the newest sign-in, with the task enabled."
            }
            continue
        }
        Assert-SignInAcl $path
        if ($folder -in 'state','old-state') { Assert-SignInDirectory $path @() $stateFiles }
        else { Assert-SignInDirectory $path @() $files }
    }
    return $true
}

function Remove-SignInFiles($Path, $Names) {
    # Delete the key first. Never recurse or follow links.
    if ([IO.Directory]::Exists($Path)) {
        Assert-SignInDirectory $Path @() $Names
        $targets = @($Names | ForEach-Object -Process { [IO.Path]::Combine($Path, $_) }) + @([IO.Directory]::GetFiles($Path, 'Security.xml~RF*.TMP'))
        foreach ($target in $targets) {
            try { [IO.File]::Delete($target) } catch { throw "Could not remove $target. $_" }
        }
        [IO.Directory]::Delete($Path)
    }
}

function Remove-SignInLeftover($Base) {
    foreach ($folder in 'previous','new') { Remove-SignInFiles "$Base/$folder" $files }
    Remove-SignInFiles "$Base/old-state" $stateFiles
}

function Install-SignInSender($Scheduler, $Base, $Source, $Address, [Security.SecureString]$Key) {
    $task = Get-SignInTask $Scheduler $Base
    $update = Test-SignInInstallation $task $Base
    $state = "$Base/state"
    $current = "$Base/current"
    $stage = "$Base/new"
    $backup = "$Base/previous"
    $made = $moved = $swapped = $registered = $paused = $false
    $staged = $savedState = $restored = $done = $false
    $enabled = $true
    $live = $null
    if ($update) {
        Assert-SignInSchedule $task
        $enabled = $task.Enabled
        # An interrupted installation paused or started the task itself. Only its marker knows what was before.
        foreach ($marker in "$stage/checking", "$current/checking") {
            if ([IO.File]::Exists($marker) -and [IO.File]::ReadAllText($marker) -cmatch '^[0-9a-f]{32} (enabled|disabled)$') {
                $enabled = $Matches[1] -ceq 'enabled'
                break
            }
        }
        $task.Enabled = $enabled
        # Folders only ever move as a whole, so current and state belong together. Anything else is left over.
        Remove-SignInLeftover $Base
        $newAddress = [IO.File]::ReadAllText("$current/endpoint.txt") -cne $Address
    }
    try {
        if (-not $update) {
            New-SignInDirectory $Base
            $made = $true
            New-SignInDirectory $state
        }
        New-SignInDirectory $stage
        $staged = $true
        foreach ($name in 'Send-NetworkSignIns.ps1', 'Invoke-PanoptesSignIns.ps1') {
            [IO.File]::WriteAllBytes("$stage/$name", [IO.File]::ReadAllBytes("$Source/$name"))
        }
        [IO.File]::WriteAllText("$stage/endpoint.txt", $Address)
        Protect-SignInKey $Key "$stage/key.bin"
        # Invoke-PanoptesSignIns.ps1 reads this if the test never finishes. It is there before the task is enabled.
        $attempt = [guid]::NewGuid().ToString('N')
        [IO.File]::WriteAllText("$stage/checking", ('{0} {1}' -f $attempt, $(if ($enabled) { 'enabled' } else { 'disabled' })))
        # This name exists for as long as this installer lives, so the action knows that this very test still runs.
        $live = [Threading.Mutex]::new($false, "Global\Panoptes-NPS-$attempt")
        if ($update) {
            $paused = $true
            Suspend-SignInTask $task
            Assert-SignInDirectory $state @() $stateFiles
            [IO.Directory]::Move($current, $backup)
            $moved = $true
            # Never replay a backlog to a different destination.
            if ($newAddress) {
                [IO.Directory]::Move($state, "$Base/old-state")
                $savedState = $true
                New-SignInDirectory $state
            }
        }
        [IO.Directory]::Move($stage, $current)
        $swapped = $true
        if (-not $update) {
            $task = Register-SignInTask $Scheduler $Base
            $registered = $true
            Assert-SignInSchedule $task
        }
        Test-SignInDelivery $task $state
        if ($update -and -not $enabled) { Suspend-SignInTask $task }
        [IO.File]::Delete("$current/checking")
        $done = $true
    } finally {
        if (-not $done) {
            try {
                if ($registered -or ($update -and $swapped)) { Suspend-SignInTask $task }
                if ($registered) {
                    $Scheduler.GetFolder('\').DeleteTask($taskName, 0)
                    $registered = $false
                }
                if ($swapped) { [IO.Directory]::Move($current, $stage) }
                if ($savedState) {
                    Remove-SignInFiles $state $stateFiles
                    [IO.Directory]::Move("$Base/old-state", $state)
                }
                if ($moved) { [IO.Directory]::Move($backup, $current) }
                # Only now are the scripts and their bookmark both back.
                if ($paused) { $task.Enabled = $enabled }
                $restored = $update
                if ($staged) { Remove-SignInFiles $stage $files }
                if ($made) {
                    Remove-SignInFiles $state $stateFiles
                    [IO.Directory]::Delete($Base)
                }
            } catch {
                # Warn instead of throwing, so that the first error stays the one that is reported.
                $reason = $_.Exception.Message
                $left = @('current','previous','new','state','old-state' | Where-Object -FilterScript { [IO.Directory]::Exists("$Base/$_") }) -join ', '
                if ($restored) {
                    Write-Warning "The previous sender is back. Only a leftover could not be removed. $reason The next installation tries again."
                } else {
                    $off = 'There is no task.'
                    if ($registered -or $paused) {
                        try { $task.Enabled = $false; $off = 'The task is disabled.' }
                        catch { $off = "Disable the task '$taskName' in Task Scheduler." }
                    }
                    Write-Warning "Could not undo the installation. $reason $off Left in ${Base}: $left. Run Install-PanoptesSignIns.ps1 again."
                }
            }
        }
        if ($live) { $live.Dispose() }
    }
    if ($task.Enabled) { Write-Output 'Panoptes accepted the test report. The task sends new sign-ins every minute as SYSTEM.' }
    else { Write-Output 'Panoptes accepted the test report. The task is still disabled. Enable it in Task Scheduler if it should send.' }
    try { Remove-SignInLeftover $Base }
    catch { Write-Warning "The new sender is installed. Only a leftover of the old one could not be removed. $($_.Exception.Message) The next installation tries again." }
}

function Remove-SignInSender($Scheduler, $Base) {
    $task = Get-SignInTask $Scheduler $Base
    if (-not (Test-SignInInstallation $task $Base -Removing)) { return }
    if ($task) {
        $enabled = $task.Enabled
        try {
            Suspend-SignInTask $task
            $null = Test-SignInInstallation $task $Base -Removing
            $Scheduler.GetFolder('\').DeleteTask($taskName, 0)
        } catch {
            $task.Enabled = $enabled
            throw
        }
    }
    if (-not [IO.Directory]::Exists($Base)) { return }
    foreach ($dir in 'current','previous','new') { Remove-SignInFiles "$Base/$dir" $files }
    foreach ($dir in 'state','old-state') { Remove-SignInFiles "$Base/$dir" $stateFiles }
    [IO.Directory]::Delete($Base)
}

function Open-SignInLock($Base) {
    # Both administrator commands use the same exclusive lock outside the folder they replace.
    [IO.FileStream]::new("$Base.lock", [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
}

function Get-SignInStatus($Task, $State) {
    $receipt = "$State/last-send"
    $failure = "$State/last-error"
    $last = if ([IO.File]::Exists($receipt)) { [IO.File]::GetLastWriteTimeUtc($receipt) }
    $incomplete = [IO.File]::Exists("$State/../current/checking")
    $code = $Task.LastTaskResult
    $reason = if ($code -notin 0,267009) {
        Get-SignInResult $code
    } elseif ([IO.File]::Exists($failure)) {
        # Never display arbitrary text from a file writable by the task.
        $stream = [IO.File]::OpenRead($failure)
        try {
            $bytes = [byte[]]::new(4)
            if ($stream.Read($bytes, 0, 4) -eq 4) { Get-SignInResult ([BitConverter]::ToInt32($bytes, 0)) }
        } finally { $stream.Dispose() }
    }
    $result = if ($incomplete) { 'An installation is not finished. If no installer is open, run Install-PanoptesSignIns.ps1 again.' }
              else { Get-SignInResult $code }
    $now = [datetime]::UtcNow
    [pscustomobject]@{
        Working = -not $incomplete -and $Task.Enabled -and $code -in 0,267009 -and $last -le $now -and $last -gt $now.AddMinutes(-3)
        Enabled = $Task.Enabled
        LastSentUtc = $last
        LastRun = $Task.LastRunTime
        Result = $result
        LastError = $reason
        LastErrorUtc = if ($code -notin 0,267009,267011) { $Task.LastRunTime.ToUniversalTime() }
                       elseif ([IO.File]::Exists($failure)) { [IO.File]::GetLastWriteTimeUtc($failure) }
    }
}
