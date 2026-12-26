#requires -Version 5.1
# Installs, checks and removes a script that sends something to Panoptes from a Windows server, as a task of SYSTEM.
# The script that loads this sets $senderSettings first:
#   Task, Description   the name of the task, and what Task Scheduler says about it
#   Folder              where it goes under Program Files
#   Path                where it sends to: the path of the address
#   Send                the script that sends. It takes -Scheduled, -CheckOnly, -Endpoint, -StateDirectory and -Key, and
#                       returns 0 or a result. Once Panoptes has accepted something, it writes last-send in the state folder.
#                       With -CheckOnly it only reports itself. If root.cer is beside it, it trusts that with OwnRoot.cs.
#   Action              what Invoke-PanoptesSender.ps1 is called once it's installed
#   State               the files that Send keeps in the state folder
#   Every, Limit        how often it runs and how long it may take, such as PT1M
#   Priority            optional Task Scheduler priority. Omit to leave the scheduler's choice alone.
#   Commands            the end of the names of its three commands: Install-, Get- and Remove-
#   Results             words for its own results: 10, and 20 to 99
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$senderShared = $PSScriptRoot
$taskName = $senderSettings.Task
$serviceSid = 'S-1-5-18'
$files = @('key.bin', $senderSettings.Send, $senderSettings.Action, 'endpoint.txt', 'checking', 'root.cer', 'OwnRoot.cs')
$stateFiles = @($senderSettings.State) + @('last-send', 'last-error', 'confirmation')
$installer = "Install-$($senderSettings.Commands).ps1"
$remover = "Remove-$($senderSettings.Commands).ps1"
$every = [Xml.XmlConvert]::ToTimeSpan($senderSettings.Every)
$limit = [Xml.XmlConvert]::ToTimeSpan($senderSettings.Limit)
$trialSeconds = $limit.TotalSeconds - 5

function Get-SenderMinutes([timespan]$Time) {
    if ($Time.TotalMinutes -eq 1) { 'minute' } else { "$($Time.TotalMinutes) minutes" }
}

function ConvertTo-SenderAddress([string]$Text) {
    $uri = $null
    if (-not [uri]::TryCreate($Text, [UriKind]::Absolute, [ref]$uri) -or
        $uri.Scheme -ne 'https' -or $uri.UserInfo -or $uri.Query -or $uri.Fragment -or
        $uri.AbsolutePath -cne $senderSettings.Path -or -not $uri.IsWellFormedOriginalString()) {
        throw "Give the full HTTPS address. It ends in $($senderSettings.Path)"
    }
    $uri.AbsoluteUri
}

# The download from Panoptes has its address next to the scripts. Show it, because the key goes there.
function Get-SenderAddress($Source) {
    $file = "$Source/address.txt"
    if (-not [IO.File]::Exists($file)) { return ConvertTo-SenderAddress (Read-Host "The address, such as https://panoptes.example.com$($senderSettings.Path)" -ErrorAction Stop) }
    $address = ConvertTo-SenderAddress ([IO.File]::ReadAllText($file).Trim())
    Write-Host "It sends to $address"
    $address
}

# Whether there's a key already for this address.
function Test-SenderKey($Base, $Address) {
    [IO.File]::Exists("$Base/current/key.bin") -and [IO.File]::Exists("$Base/current/endpoint.txt") -and
        [IO.File]::ReadAllText("$Base/current/endpoint.txt") -ceq $Address
}

function Get-SenderResult($Code) {
    if ($senderSettings.Results[$Code]) { return $senderSettings.Results[$Code] }
    switch ($Code) {
        0 { 'Panoptes accepted the report.' }
        11 { 'Could not reach Panoptes. Check the address.' }
        12 { 'Could not open the saved key. Run the installer again with a valid key.' }
        13 { 'The sender is already running.' }
        14 { 'Panoptes did not confirm the whole report.' }
        15 { "The installation stopped during its test, so the sender sends nothing. Run $installer again." }
        401 { 'Panoptes refused the key. Check that it belongs to this server and has not been revoked.' }
        16 { 'Windows does not trust the certificate of this address. If Panoptes has an authority of its own, add its public root certificate to the trusted roots of the local computer.' }
        267009 { 'The task is running.' }
        267011 { 'The task has never run.' }
        default {
            if ($Code -ge 300 -and $Code -le 599) { "Panoptes answered HTTP $Code." }
            else { "The task failed (result $Code). Check the Windows task history, script policy and bookmark folder." }
        }
    }
}

function Get-SenderFolder {
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or -not [Environment]::Is64BitProcess) {
        throw 'Use 64-bit Windows PowerShell 5.1.'
    }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not [Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Open Windows PowerShell as an administrator.'
    }
    [IO.Path]::Combine([Environment]::GetFolderPath('ProgramFiles'), $senderSettings.Folder)
}

function Get-SenderScheduler {
    $scheduler = New-Object -ComObject Schedule.Service -ErrorAction Stop
    $scheduler.Connect()
    $scheduler
}

function Get-SenderArguments($Base) {
    '-NoProfile -NonInteractive -File "{0}\current\{1}"' -f $Base, $senderSettings.Action
}

function Get-SenderTask($Scheduler, $Base) {
    foreach ($task in $Scheduler.GetFolder('\').GetTasks(1)) {
        if ($task.Name -ne $taskName) { continue }
        $definition = $task.Definition
        $actions = $definition.Actions
        if ($actions.Count -ne 1 -or $actions.Item(1).Type -ne 0 -or
            $actions.Item(1).Path -ne "$PSHOME\powershell.exe" -or
            $actions.Item(1).Arguments -ne (Get-SenderArguments $Base) -or
            $definition.Principal.LogonType -ne 5 -or (ConvertTo-SenderSid $definition.Principal.UserId) -ne $serviceSid) {
            throw "The existing task '$taskName' belongs to another installation. Check it in Task Scheduler."
        }
        return $task
    }
    return $null
}

function ConvertTo-SenderSid([string]$Account) {
    if ($Account -match '^S-1-') { return $Account }
    [Security.Principal.NTAccount]::new($Account).Translate([Security.Principal.SecurityIdentifier]).Value
}

function Get-SenderAccount {
    [Security.Principal.SecurityIdentifier]::new($serviceSid).Translate([Security.Principal.NTAccount]).Value
}

# Windows may write the same duration in another way, such as PT60S.
function ConvertTo-SenderDuration([string]$Text) {
    if (-not $Text) { return [timespan]::Zero }
    try { [Xml.XmlConvert]::ToTimeSpan($Text) } catch { [timespan]::MinValue }
}

function Assert-SenderSchedule($Task) {
    $definition = $Task.Definition
    if ($senderSettings.ContainsKey('Priority') -and $definition.Settings.Priority -ne $senderSettings.Priority) {
        throw "Check the task in Task Scheduler. Its priority must be $($senderSettings.Priority)."
    }
    $triggers = $definition.Triggers
    if ($triggers.Count -ne 1 -or $triggers.Item(1).Type -ne 1 -or -not $triggers.Item(1).Enabled -or
        -not $triggers.Item(1).StartBoundary -or [datetime]$triggers.Item(1).StartBoundary -gt [datetime]::Now -or
        (ConvertTo-SenderDuration $triggers.Item(1).Repetition.Interval) -ne $every -or
        (ConvertTo-SenderDuration $triggers.Item(1).Repetition.Duration) -ne [timespan]::Zero -or
        $triggers.Item(1).EndBoundary -or $definition.Settings.MultipleInstances -ne 2 -or
        (ConvertTo-SenderDuration $definition.Settings.ExecutionTimeLimit) -ne $limit -or -not $definition.Settings.AllowDemandStart) {
        throw "Check the task in Task Scheduler. It must run every $(Get-SenderMinutes $every), on demand and without overlapping runs."
    }
}

function Register-SenderTask($Scheduler, $Base) {
    $account = Get-SenderAccount
    $task = $Scheduler.NewTask(0)
    $task.RegistrationInfo.Description = $senderSettings.Description
    $task.Principal.UserId = $account
    $task.Principal.LogonType = 5 # TASK_LOGON_SERVICE_ACCOUNT
    $task.Principal.RunLevel = 0
    if ($senderSettings.ContainsKey('Priority')) { $task.Settings.Priority = $senderSettings.Priority }
    $task.Settings.MultipleInstances = 2 # IgnoreNew
    $task.Settings.ExecutionTimeLimit = $senderSettings.Limit
    $task.Settings.DisallowStartIfOnBatteries = $false
    $task.Settings.StopIfGoingOnBatteries = $false
    $trigger = $task.Triggers.Create(1)
    $trigger.StartBoundary = '2020-01-01T00:00:00'
    $trigger.Repetition.Interval = $senderSettings.Every
    $action = $task.Actions.Create(0)
    $action.Path = "$PSHOME\powershell.exe"
    $action.Arguments = Get-SenderArguments $Base
    # TASK_CREATE refuses a collision, including a task added since our check.
    $Scheduler.GetFolder('\').RegisterTaskDefinition($taskName, $task, 2, $account, $null, 5)
}

function Suspend-SenderTask($Task) {
    $Task.Enabled = $false
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($Task.State -in 2,4 -or $Task.GetInstances(0).Count) {
        if ($timer.Elapsed.TotalSeconds -gt $limit.TotalSeconds + 5) { throw 'The previous task is still running.' }
        Start-Sleep -Milliseconds 500 -ErrorAction Stop
    }
}

function Test-SenderDelivery($Task, $State) {
    $receipt = [IO.Path]::Combine($State, 'confirmation')
    $attempt = ([IO.File]::ReadAllText("$State/../current/checking") -split ' ')[0]
    Write-Host "Waiting up to $trialSeconds seconds for Panoptes to confirm the report."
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
        throw (Get-SenderResult ([int]$answer[1]))
    }
    if ($Task.LastRunTime -eq $before) { throw 'Task Scheduler did not start the test. Check the Windows task history.' }
    $code = $Task.LastTaskResult
    if ($code -notin 0,267009,267011,267045) { throw (Get-SenderResult $code) }
    throw 'No new confirmation from Panoptes. Check the Windows task history.'
}

function New-SenderAcl {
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
function Compare-SenderRule($Wanted, $Actual) {
    Compare-Object -ReferenceObject @($Wanted) -DifferenceObject @($Actual) -Property IdentityReference,FileSystemRights,AccessControlType,InheritanceFlags,PropagationFlags,IsInherited -ErrorAction Stop
}

# SYSTEM will run what is copied from here, so only administrators may be able to change it. The folders above count as well:
# whoever can rename or replace one of them can put another in its place.
function Assert-SenderSource($Source) {
    $advice = "SYSTEM will run these scripts, so only administrators may be able to change them. Unpack the download in $([Environment]::GetFolderPath('ProgramFiles')) and start it from there."
    if ($Source.StartsWith('\\')) { throw "The scripts are on a network drive. $advice" }
    $sid = [Security.Principal.SecurityIdentifier]
    $replace = 0x10000000 -bor 0x40000 -bor 0x80000 -bor 0x10000 -bor 0x40 # all, permissions, owner, delete, delete within
    $write = $replace -bor 0x40000000 -bor 0x2 -bor 0x4 # write, write or create files, append or create folders
    $places = [Collections.Generic.List[object]]::new()
    foreach ($folder in @($Source, $senderShared | Select-Object -Unique)) {
        foreach ($path in @($folder) + @([IO.Directory]::GetFiles($folder))) { $places.Add(@{ Path = $path; Rights = $write }) }
        for ($above = [IO.Path]::GetDirectoryName($folder); $above; $above = [IO.Path]::GetDirectoryName($above)) {
            $places.Add(@{ Path = $above; Rights = $replace })
        }
    }
    foreach ($place in $places) {
        $acl = Get-SenderPermission $place.Path
        $others = @($acl.GetOwner($sid).Value) + @(foreach ($rule in $acl.GetAccessRules($true, $true, $sid)) {
            if ($rule.AccessControlType -eq 'Allow' -and -not ($rule.PropagationFlags -band 2) -and ([int]$rule.FileSystemRights -band $place.Rights)) { $rule.IdentityReference.Value }
        }) | Where-Object -FilterScript { -not (Test-SenderAdministrator $_) }
        if ($others) { throw "$(ConvertTo-SenderName @($others)[0]) can change $($place.Path). $advice" }
    }
}

# SYSTEM, administrators of this computer or the domain, Windows' own installer, and whoever runs this.
function Test-SenderAdministrator([string]$Sid) {
    $Sid -in 'S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',(Get-SenderUser) -or
        $Sid -match '^S-1-5-21-[0-9-]+-(500|512|519)$'
}

function Get-SenderUser { [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }

function ConvertTo-SenderName([string]$Sid) {
    try { [Security.Principal.SecurityIdentifier]::new($Sid).Translate([Security.Principal.NTAccount]).Value } catch { $Sid }
}

function Get-SenderPermission($Path) {
    if ([IO.Directory]::Exists($Path)) { [IO.Directory]::GetAccessControl($Path) } else { [IO.File]::GetAccessControl($Path) }
}

function Assert-SenderAcl($Path) {
    $actual = [IO.Directory]::GetAccessControl($Path)
    $sid = [Security.Principal.SecurityIdentifier]
    $expected = New-SenderAcl
    $rules = $actual.GetAccessRules($true, $true, $sid)
    $wanted = $expected.GetAccessRules($true, $true, $sid)
    if (-not $actual.AreAccessRulesProtected -or $actual.GetOwner($sid).Value -notin 'S-1-5-18','S-1-5-32-544' -or
        (Compare-SenderRule $wanted $rules)) {
        throw "Unexpected owner or permissions on $Path. Check the installation before continuing."
    }
}

function New-SenderDirectory($Path) {
    if (Test-Path -LiteralPath $Path -ErrorAction Stop) { throw "Already exists at $Path." }
    $null = [IO.Directory]::CreateDirectory($Path, (New-SenderAcl))
    Assert-SenderAcl $Path
}

function Protect-SenderKey([Security.SecureString]$Key, $Path) {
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

# Replacing a file leaves this behind if the power goes out at that moment.
function Test-SenderTemporaryFile($Leaf, $Names) {
    $Leaf -match '^(.+)~RF[0-9a-f]+\.TMP$' -and $Matches[1] -in $Names
}

function Assert-SenderDirectory($Path, $Directories, $Names) {
    $link = [IO.FileAttributes]::ReparsePoint
    if ([IO.File]::GetAttributes($Path) -band $link) { throw "Unexpected link at $Path." }
    foreach ($entry in [IO.Directory]::GetFileSystemEntries($Path)) {
        $leaf = [IO.Path]::GetFileName($entry)
        try { $attributes = [IO.File]::GetAttributes($entry) }
        catch [IO.FileNotFoundException] {
            # The running sender can commit its temporary bookmark during the first check.
            if (($leaf -like '*.next.*' -and $leaf -in $Names) -or (Test-SenderTemporaryFile $leaf $Names)) { continue }
            throw
        }
        if (($attributes -band $link) -or
            (($attributes -band [IO.FileAttributes]::Directory) -and $leaf -notin $Directories) -or
            (-not ($attributes -band [IO.FileAttributes]::Directory) -and $leaf -notin $Names -and -not (Test-SenderTemporaryFile $leaf $Names))) {
            throw "Unexpected file, folder or link at $entry. Check it before continuing."
        }
    }
}

function Test-SenderInstallation($Task, $Base, [switch]$Removing) {
    if (-not (Test-Path -LiteralPath $Base -ErrorAction Stop)) {
        if ($Task -and -not $Removing) { throw "The task exists but its folder is missing. Check $Base." }
        return [bool]$Task
    }
    if (-not $Task -and -not $Removing) { throw "The folder $Base already exists without this task. Run $remover first." }
    $folders = 'current','state','previous','new','old-state'
    Assert-SenderDirectory $Base $folders @()
    Assert-SenderAcl $Base
    foreach ($folder in $folders) {
        $path = "$Base/$folder"
        if (-not [IO.Directory]::Exists($path)) {
            if ($folder -in 'current','state' -and -not $Removing) {
                throw "$path is missing. Run $remover, then $installer. That starts anew, with the task enabled."
            }
            continue
        }
        Assert-SenderAcl $path
        if ($folder -in 'state','old-state') { Assert-SenderDirectory $path @() $stateFiles }
        else { Assert-SenderDirectory $path @() $files }
    }
    return $true
}

function Remove-SenderFiles($Path, $Names) {
    # Delete the key first. Never recurse or follow links.
    if ([IO.Directory]::Exists($Path)) {
        Assert-SenderDirectory $Path @() $Names
        $targets = @($Names | ForEach-Object -Process { [IO.Path]::Combine($Path, $_) }) + @([IO.Directory]::GetFiles($Path, '*~RF*.TMP'))
        foreach ($target in $targets) {
            try { [IO.File]::Delete($target) } catch { throw "Could not remove $target. $_" }
        }
        [IO.Directory]::Delete($Path)
    }
}

function Remove-SenderLeftover($Base) {
    foreach ($folder in 'previous','new') { Remove-SenderFiles "$Base/$folder" $files }
    Remove-SenderFiles "$Base/old-state" $stateFiles
}

function Install-Sender($Scheduler, $Base, $Source, $Address, [Security.SecureString]$Key) {
    $task = Get-SenderTask $Scheduler $Base
    $update = Test-SenderInstallation $task $Base
    $state = "$Base/state"
    $current = "$Base/current"
    $stage = "$Base/new"
    $backup = "$Base/previous"
    $made = $moved = $swapped = $registered = $paused = $false
    $staged = $savedState = $restored = $done = $false
    $enabled = $true
    $live = $null
    if ($update) {
        Assert-SenderSchedule $task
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
        Remove-SenderLeftover $Base
        $newAddress = [IO.File]::ReadAllText("$current/endpoint.txt") -cne $Address
    }
    # A key only ever goes to the address that it was entered for.
    if (-not $Key -and (-not $update -or $newAddress)) { throw 'This address needs its key.' }
    try {
        if (-not $update) {
            New-SenderDirectory $Base
            $made = $true
            New-SenderDirectory $state
        }
        New-SenderDirectory $stage
        $staged = $true
        [IO.File]::WriteAllBytes("$stage/$($senderSettings.Send)", [IO.File]::ReadAllBytes("$Source/$($senderSettings.Send)"))
        [IO.File]::WriteAllBytes("$stage/$($senderSettings.Action)", [IO.File]::ReadAllBytes("$senderShared/Invoke-PanoptesSender.ps1"))
        if ([IO.File]::Exists("$Source/root.cer")) {
            [IO.File]::WriteAllBytes("$stage/root.cer", [IO.File]::ReadAllBytes("$Source/root.cer"))
            [IO.File]::WriteAllBytes("$stage/OwnRoot.cs", [IO.File]::ReadAllBytes("$senderShared/OwnRoot.cs"))
        }
        [IO.File]::WriteAllText("$stage/endpoint.txt", $Address)
        if ($Key) { Protect-SenderKey $Key "$stage/key.bin" }
        else { [IO.File]::WriteAllBytes("$stage/key.bin", [IO.File]::ReadAllBytes("$current/key.bin")) }
        # Invoke-PanoptesSender.ps1 reads this if the test never finishes. It is there before the task is enabled.
        $attempt = [guid]::NewGuid().ToString('N')
        [IO.File]::WriteAllText("$stage/checking", ('{0} {1}' -f $attempt, $(if ($enabled) { 'enabled' } else { 'disabled' })))
        # This name exists for as long as this installer lives, so the action knows that this very test still runs.
        $live = [Threading.Mutex]::new($false, "Global\Panoptes-sender-$attempt")
        if ($update) {
            $paused = $true
            Suspend-SenderTask $task
            Assert-SenderDirectory $state @() $stateFiles
            [IO.Directory]::Move($current, $backup)
            $moved = $true
            # Never replay a backlog to a different destination.
            if ($newAddress) {
                [IO.Directory]::Move($state, "$Base/old-state")
                $savedState = $true
                New-SenderDirectory $state
            }
        }
        [IO.Directory]::Move($stage, $current)
        $swapped = $true
        if (-not $update) {
            $task = Register-SenderTask $Scheduler $Base
            $registered = $true
            Assert-SenderSchedule $task
        }
        Test-SenderDelivery $task $state
        if ($update -and -not $enabled) { Suspend-SenderTask $task }
        [IO.File]::Delete("$current/checking")
        $done = $true
    } finally {
        if (-not $done) {
            try {
                if ($registered -or ($update -and $swapped)) { Suspend-SenderTask $task }
                if ($registered) {
                    $Scheduler.GetFolder('\').DeleteTask($taskName, 0)
                    $registered = $false
                }
                if ($swapped) { [IO.Directory]::Move($current, $stage) }
                if ($savedState) {
                    Remove-SenderFiles $state $stateFiles
                    [IO.Directory]::Move("$Base/old-state", $state)
                }
                if ($moved) { [IO.Directory]::Move($backup, $current) }
                # Only now are the scripts and their bookmark both back.
                if ($paused) { $task.Enabled = $enabled }
                $restored = $update
                if ($staged) { Remove-SenderFiles $stage $files }
                if ($made) {
                    Remove-SenderFiles $state $stateFiles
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
                    Write-Warning "Could not undo the installation. $reason $off Left in ${Base}: $left. Run $installer again."
                }
            }
        }
        if ($live) { $live.Dispose() }
    }
    if ($task.Enabled) { Write-Output "Panoptes accepted the test report. The task runs every $(Get-SenderMinutes $every) as SYSTEM." }
    else { Write-Output 'Panoptes accepted the test report. The task is still disabled. Enable it in Task Scheduler if it should send.' }
    try { Remove-SenderLeftover $Base }
    catch { Write-Warning "The new sender is installed. Only a leftover of the old one could not be removed. $($_.Exception.Message) The next installation tries again." }
}

function Remove-Sender($Scheduler, $Base) {
    $task = Get-SenderTask $Scheduler $Base
    if (-not (Test-SenderInstallation $task $Base -Removing)) { return }
    if ($task) {
        $enabled = $task.Enabled
        try {
            Suspend-SenderTask $task
            $null = Test-SenderInstallation $task $Base -Removing
            $Scheduler.GetFolder('\').DeleteTask($taskName, 0)
        } catch {
            $task.Enabled = $enabled
            throw
        }
    }
    if (-not [IO.Directory]::Exists($Base)) { return }
    foreach ($dir in 'current','previous','new') { Remove-SenderFiles "$Base/$dir" $files }
    foreach ($dir in 'state','old-state') { Remove-SenderFiles "$Base/$dir" $stateFiles }
    [IO.Directory]::Delete($Base)
}

function Open-SenderLock($Base) {
    # Both administrator commands use the same exclusive lock outside the folder they replace.
    [IO.FileStream]::new("$Base.lock", [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
}

function Get-SenderStatus($Task, $State) {
    $receipt = "$State/last-send"
    $failure = "$State/last-error"
    $last = if ([IO.File]::Exists($receipt)) { [IO.File]::GetLastWriteTimeUtc($receipt) }
    $incomplete = [IO.File]::Exists("$State/../current/checking")
    $code = $Task.LastTaskResult
    $reason = if ($code -notin 0,267009) {
        Get-SenderResult $code
    } elseif ([IO.File]::Exists($failure)) {
        # Never display arbitrary text from a file writable by the task.
        $stream = [IO.File]::OpenRead($failure)
        try {
            $bytes = [byte[]]::new(4)
            if ($stream.Read($bytes, 0, 4) -eq 4) { Get-SenderResult ([BitConverter]::ToInt32($bytes, 0)) }
        } finally { $stream.Dispose() }
    }
    $result = if ($incomplete) { "An installation is not finished. If no installer is open, run $installer again." }
              else { Get-SenderResult $code }
    $now = [datetime]::UtcNow
    [pscustomobject]@{
        Working = -not $incomplete -and $Task.Enabled -and $code -in 0,267009 -and $last -le $now -and $last -gt $now.AddSeconds(-3 * $every.TotalSeconds)
        Enabled = $Task.Enabled
        LastSentUtc = $last
        LastRun = $Task.LastRunTime
        Result = $result
        LastError = $reason
        LastErrorUtc = if ($code -notin 0,267009,267011) { $Task.LastRunTime.ToUniversalTime() }
                       elseif ([IO.File]::Exists($failure)) { [IO.File]::GetLastWriteTimeUtc($failure) }
    }
}
