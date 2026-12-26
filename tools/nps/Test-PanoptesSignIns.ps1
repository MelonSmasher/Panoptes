# No tasks, NPS, policy changes or real keys. Exercise the file transaction with a fake scheduler.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/PanoptesSignIns.ps1"

function Assert-Failure([scriptblock]$Action, $Reason) {
    try { & $Action } catch {
        if ($_.Exception.Message -notlike "*$Reason*") { throw }
        return
    }
    throw "Expected $Reason"
}

$address = 'https://inventory.example.net/api/v1/network-signins'
foreach ($bad in 'http://inventory.example.net', 'https://user@inventory.example.net', ($address + "?x"), "$address#x", "$address/other") {
    Assert-Failure { ConvertTo-SenderAddress $bad } 'HTTPS'
}
if ((ConvertTo-SenderAddress $address) -cne $address) { throw 'Changed endpoint' }
if ([string](Get-AuditWarning 0) -notmatch '6272' -or [string](Get-AuditWarning 1) -notmatch '6273' -or
    [string](Get-AuditWarning 2) -notmatch '6272' -or (Get-AuditWarning 3)) { throw 'Audit settings' }

foreach ($path in "$PSScriptRoot/Install-PanoptesSignIns.ps1", "$PSScriptRoot/Get-PanoptesSignIns.ps1", "$PSScriptRoot/Remove-PanoptesSignIns.ps1", "$PSScriptRoot/PanoptesSignIns.ps1",
    "$senderShared/PanoptesSender.ps1", "$senderShared/Invoke-PanoptesSender.ps1") {
    $name = [IO.Path]::GetFileNameWithoutExtension($path)
    $errors = $tokens = $null
    $tree = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw ($errors -join [Environment]::NewLine) }
    if ($tree.EndBlock.Statements[0].Extent.Text -ne '$ErrorActionPreference = ''Stop''') { throw "Error preference in $name" }
    foreach ($node in $tree.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true)) {
        $cmd = $node.GetCommandName()
        if ($cmd -and $cmd -notmatch '^[a-z]+-[a-z]+$' -and $cmd -notmatch '\.ps1$') { throw "Unexpected $cmd in $name" }
    }
    $text = [IO.File]::ReadAllText($path)
    if ($text -match 'ExecutionPolicy|auditpol|AuditSet|Set-Service|New-Service|LocalGroupMember|Get-WinEvent(?! -ListLog Security)|Invoke-Expression|AsPlainText') {
        throw "Unexpected installation action in $name"
    }
    if ($name -like 'Install-*') {
        if ($text -notmatch 'Read-Host .* -AsSecureString') { throw 'Visible key prompt' }
        if ($text -notmatch 'Length -lt 47' -or $text -notmatch 'paste with a right-click') { throw 'Missing short key check' }
    }
}
if ((Get-SenderArguments 'C:\Program Files\Example') -cne '-NoProfile -NonInteractive -File "C:\Program Files\Example\current\Invoke-PanoptesSignIns.ps1"') {
    throw 'Unexpected task arguments'
}

$base = [IO.Path]::Combine([IO.Path]::GetTempPath(), [guid]::NewGuid().ToString())

# The download brings the address, and then nobody is asked for it.
$asked = 0
function Read-Host($Prompt) { $script:asked++; "$address/" -replace '/$', '' }
$near = "$base-download"
$null = [IO.Directory]::CreateDirectory($near)
try {
    if ((Get-SenderAddress $near) -cne $address -or $asked -ne 1) { throw 'Did not ask for the address' }
    [IO.File]::WriteAllText("$near/address.txt", "https://other.example.net/api/v1/network-signins`r`n")
    if ((Get-SenderAddress $near) -cne 'https://other.example.net/api/v1/network-signins' -or $asked -ne 1) { throw 'Did not take the address of the download' }
    [IO.File]::WriteAllText("$near/address.txt", 'http://other.example.net/api/v1/network-signins')
    Assert-Failure { Get-SenderAddress $near } 'HTTPS'
    Remove-Item -LiteralPath function:Read-Host

    # Whoever can change the scripts, or a folder on the way to them, decides what SYSTEM runs.
    $realShared = $senderShared
    $senderShared = $near
    $realPermission = ${function:Get-SenderPermission}
    $realUser = ${function:Get-SenderUser}
    $me = 'S-1-5-21-1-2-3-1001'
    $someone = 'S-1-5-21-1-2-3-1002'
    $given = @{}
    function Get-SenderUser { $me }
    function ConvertTo-SenderName($Sid) { "<$Sid>" }
    function Get-SenderPermission($Path) {
        $place = if ($Path -eq $senderShared -and $senderShared -ne $near) { 'shared' } elseif ($Path -eq $near) { 'folder' } elseif ($Path -eq "$near/address.txt" -or $Path -eq "$near\address.txt") { 'file' } else { 'above' }
        $acl = [pscustomobject]@{ Owner = 'S-1-5-32-544'; Rules = @() }
        if ($given.Place -eq $place) { if ($given.Owner) { $acl.Owner = $given.Owner } else { $acl.Rules = @([pscustomobject]$given) } }
        $acl | Add-Member ScriptMethod GetOwner { param($type) [pscustomobject]@{ Value = $this.Owner } }
        $acl | Add-Member ScriptMethod GetAccessRules { param($explicit, $inherited, $type) $this.Rules }
        $acl
    }
    function Set-TestRight($Place, $Sid, $Rights, $Type = 'Allow', $Propagation = 0) {
        $given.Clear()
        $given.Place = $Place; $given.IdentityReference = [pscustomobject]@{ Value = $Sid }; $given.Owner = $null
        $given.FileSystemRights = $Rights; $given.AccessControlType = $Type; $given.PropagationFlags = $Propagation
    }
    $modify = 0x301bf
    foreach ($fine in @(
        @('folder', $me, $modify), @('folder', 'S-1-5-18', $modify), @('folder', 'S-1-5-21-9-9-9-512', $modify), # me, SYSTEM, domain administrators
        @('folder', $someone, 0x200a9), @('above', 'S-1-5-11', 0x4), # reading, and making folders in C:\
        @('above', 'S-1-5-11', $modify, 'Allow', 2), @('folder', $someone, $modify, 'Deny') # only for what is below it, and a refusal
    )) {
        Set-TestRight @fine
        Assert-SenderSource $near
    }
    foreach ($bad in @(
        @('folder', 'S-1-5-32-545', $modify), @('folder', $someone, 0x2), @('folder', $someone, 0x4), @('file', $someone, 0x2),
        @('above', $someone, 0x40), @('above', $someone, 0x10000), @('above', 'S-1-1-0', 0x40000), @('folder', $someone, 0x10000000), @('folder', $someone, 0x40000000)
    )) {
        Set-TestRight @bad
        Assert-Failure { Assert-SenderSource $near } "<$($bad[1])> can change"
    }
    # In the source, what every sender shares is in a folder of its own. It counts as well.
    $senderShared = "$near-shared"
    $null = [IO.Directory]::CreateDirectory($senderShared)
    try {
        Set-TestRight 'shared' $someone 0x2
        Assert-Failure { Assert-SenderSource $near } "<$someone> can change $senderShared"
    } finally { [IO.Directory]::Delete($senderShared); $senderShared = $near }
    foreach ($place in 'folder','file','above') {
        $given.Clear(); $given.Place = $place; $given.Owner = $someone
        Assert-Failure { Assert-SenderSource $near } "<$someone> can change"
    }
    Assert-Failure { Assert-SenderSource '\\server\share\panoptes-signins' } 'network drive'
    ${function:Get-SenderPermission} = $realPermission
    ${function:Get-SenderUser} = $realUser
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        # The same against real folders: one of our own, and one that everybody may write to.
        Assert-SenderSource $near
        $open = [IO.Directory]::GetAccessControl($near)
        $open.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'), 'Modify', 'Allow'))
        [IO.Directory]::SetAccessControl($near, $open)
        Assert-Failure { Assert-SenderSource $near } 'can change'
    }
    $senderShared = $realShared
} finally { [IO.Directory]::Delete($near, $true) }
$reboot = "$base-reboot"
$secret = [Security.SecureString]::new()
$secret.AppendChar('x')
$secret.MakeReadOnly()
try {
    Import-SignInAudit
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        # Exercise the actual DPAPI and ACL calls on Windows, without registering a task.
        Show-SignInAudit
        if (-not ('Panoptes.NpsAudit' -as [type])) { throw 'Cannot compile audit check' }
        New-SenderDirectory $base
        Protect-SenderKey $secret "$base/key.bin"
        $plain = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes("$base/key.bin"), $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
        if ($plain.Length -ne 2 -or [BitConverter]::ToChar($plain, 0) -ne 'x') { throw 'Key round trip' }
        $acl = [IO.Directory]::GetAccessControl($base)
        $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
        if (-not $acl.AreAccessRulesProtected -or $rules.Count -ne 2) { throw 'Folder is not private' }
        foreach ($rule in $rules) {
            $id = $rule.IdentityReference.Value
            if ($id -notin 'S-1-5-18','S-1-5-32-544') {
                throw 'Unexpected folder permissions'
            }
        }
        $other = [Security.Principal.SecurityIdentifier]::new('S-1-5-20')
        $extra = [Security.AccessControl.FileSystemAccessRule]::new($other, 'Read', 'Allow')
        $acl.AddAccessRule($extra)
        [IO.Directory]::SetAccessControl($base, $acl)
        Assert-Failure { Assert-SenderAcl $base } 'Unexpected owner or permissions'
        [IO.Directory]::SetAccessControl($base, (New-SenderAcl))
        [IO.Directory]::Delete($base, $true)
    } else {
        function ConvertTo-SenderSid($Account) { if ($Account -eq 'SYSTEM') { return 'S-1-5-18' }; return $Account }
        function Assert-SenderAcl($Path) {}
        function New-SenderDirectory($Path) { $null = [IO.Directory]::CreateDirectory($Path) }
        function Protect-SenderKey($Key, $Path) { [IO.File]::WriteAllBytes($Path, [Text.Encoding]::Unicode.GetBytes('x')) }
    }

    # Windows returns the rules of a folder in a collection of this kind, which is no list.
    Add-Type -TypeDefinition 'public sealed class TestRules : System.Collections.ReadOnlyCollectionBase { public TestRules(object[] rules) { InnerList.AddRange(rules); } public int Size { get { return Count; } } }' -ErrorAction Stop
    function New-TestRule($Account, $Rights) {
        [pscustomobject]@{ IdentityReference = $Account; FileSystemRights = $Rights; AccessControlType = 'Allow'; InheritanceFlags = 3; PropagationFlags = 0; IsInherited = $false }
    }
    $right = [TestRules]::new(@((New-TestRule 'S-1-5-18' 'FullControl'), (New-TestRule 'S-1-5-32-544' 'FullControl')))
    $more = [TestRules]::new(@((New-TestRule 'S-1-5-18' 'FullControl'), (New-TestRule 'S-1-5-32-544' 'FullControl'), (New-TestRule 'S-1-5-32-545' 'Read')))
    $other = [TestRules]::new(@((New-TestRule 'S-1-5-18' 'FullControl'), (New-TestRule 'S-1-5-32-544' 'Read')))
    if (Compare-SenderRule $right $right) { throw 'The same permissions differ' }
    if (-not (Compare-SenderRule $right $more) -or -not (Compare-SenderRule $right $other) -or
        -not (Compare-SenderRule $right ([TestRules]::new(@())))) { throw 'Other permissions pass' }

    $scheduler = [pscustomobject]@{ Task = $null; Fail = ''; Late = 0; Mode = 0; Account = ''; Login = 0 }
    $scheduler | Add-Member ScriptMethod GetFolder { param($path) if ($path -ne '\') { throw 'Task path' }; $this }
    $scheduler | Add-Member ScriptMethod GetTasks { param($flags) if ($this.Task) { $this.Task } }
    $scheduler | Add-Member ScriptMethod DeleteTask { param($name,$flags) $this.Task = $null }
    $scheduler | Add-Member ScriptMethod NewTask {
        param($flags)
        $action = [pscustomobject]@{ Type = 0; Path = ''; Arguments = ''; Count = 1 }
        $action | Add-Member ScriptMethod Create { param($type) $this }
        $action | Add-Member ScriptMethod Item { param($index) $this }
        $trigger = [pscustomobject]@{ Count = 1; Enabled = $true; Type = 1; StartBoundary = ''; EndBoundary = ''; Repetition = @{ Interval = ''; Duration = '' } }
        $trigger | Add-Member ScriptMethod Item { param($index) $this }
        $trigger | Add-Member ScriptMethod Create { param($type) $this }
        [pscustomobject]@{ RegistrationInfo = @{}; Principal = @{}; Settings = @{ AllowDemandStart = $true }; Actions = $action; Triggers = $trigger }
    }
    $scheduler | Add-Member ScriptMethod RegisterTaskDefinition {
        param($name, $definition, $mode, $account, $password, $login)
        if ($this.Fail -eq 'register') { throw 'registration refused' }
        if ($password -or $this.Task) { throw 'Password or collision' }
        $definition.Principal.UserId = 'SYSTEM'
        $this.Mode = $mode
        $this.Account = $account
        $this.Login = $login
        $this.Task = [pscustomobject]@{ Name = $name; Definition = $definition; Enabled = $true; LastTaskResult = 0; State = 3; LastRunTime = [datetime]'1999-11-30' }
        $this.Task | Add-Member ScriptMethod GetInstances {
            param($flags)
            if ($scheduler.Late -and -not --$scheduler.Late) { $this.Confirm() }
            [pscustomobject]@{Count=0}
        }
        $this.Task | Add-Member ScriptMethod Confirm {
            $this.LastRunTime = $this.LastRunTime.AddSeconds(1) # the clock of Windows PowerShell 5.1 is too coarse for this
            [IO.File]::WriteAllText("$base/state/confirmation", ([IO.File]::ReadAllText("$base/current/checking") -split ' ')[0])
            [IO.File]::WriteAllText("$base/state/last-send", '')
            if (-not [IO.File]::Exists("$base/state/Security.xml")) { [IO.File]::WriteAllText("$base/state/Security.xml", 'newest') }
        }
        $this.Task | Add-Member ScriptMethod Run {
            param($arguments)
            if (-not $this.Enabled -or -not [IO.File]::Exists("$base/current/checking")) { throw 'No trial' }
            if ($scheduler.Fail -eq 'never') { return }
            if ($scheduler.Fail -eq 'late') { $scheduler.Late = 3; return }
            $this.LastRunTime = $this.LastRunTime.AddSeconds(1) # the clock of Windows PowerShell 5.1 is too coarse for this
            if ($scheduler.Fail -eq 'reject') {
                [IO.File]::WriteAllText("$base/state/confirmation", ([IO.File]::ReadAllText("$base/current/checking") -split ' ')[0] + ' 401')
                return
            }
            if ($scheduler.Fail -eq 'policy') { $this.LastTaskResult = 1; return }
            if ($scheduler.Fail -eq 'stale') { return }
            $name = ([IO.File]::ReadAllText("$base/current/checking") -split ' ')[0]
            $live = $null
            if (-not [Threading.Mutex]::TryOpenExisting("Global\Panoptes-sender-$name", [ref]$live)) { throw 'The test has no name' }
            $live.Dispose()
            if ($scheduler.Fail -eq 'reboot') { Copy-Item -LiteralPath $base -Destination $reboot -Recurse; throw 'power cut' }
            $this.LastTaskResult = 0
            $this.Confirm()
        }
        $this.Task
    }
    function Get-SenderAccount { 'NT AUTHORITY\SYSTEM' }
    $source = "$base-source"
    $null = [IO.Directory]::CreateDirectory($source)
    # Run the real scheduled action with a sender that only notes how it was called.
    $action = [IO.File]::ReadAllText("$senderShared/Invoke-PanoptesSender.ps1")
    if ($PSVersionTable.PSEdition -ne 'Desktop') {
        $unprotect = '[Security.Cryptography.ProtectedData]::Unprotect($blob, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)'
        if (-not $action.Contains($unprotect)) { throw 'The action opens its key in another way' }
        $action = $action.Replace($unprotect, '$blob')
    }
    $senderShared = $source
    [IO.File]::WriteAllText("$source/Invoke-PanoptesSender.ps1", $action)
    [IO.File]::WriteAllText("$source/Send-NetworkSignIns.ps1", @'
param($Key,$StateDirectory,$Endpoint,[switch]$Scheduled,[switch]$CheckOnly)
$ErrorActionPreference = 'Stop'
if (-not $Scheduled -or -not $Key.IsReadOnly() -or $Endpoint -notlike 'https://*') { throw 'Missing task parameters' }
if ([Net.NetworkCredential]::new('', $Key).Password -cne 'x') { throw 'Wrong key' }
if ($Endpoint -like '*refused*') { return 401 }
if ($Endpoint -like '*busy*') { return 13 }
$mode = if ($CheckOnly) { 'test' } else { 'normal' }
[IO.File]::WriteAllText("$StateDirectory/last-send", $mode)
return 0
'@)
    foreach ($scriptName in 'Send-NetworkSignIns.ps1','Invoke-PanoptesSender.ps1') {
        [IO.File]::SetAttributes("$source/$scriptName", [IO.FileAttributes]::ReadOnly)
    }
    $shell = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    function Get-TestRun($Folder) {
        [IO.File]::Delete("$Folder/state/last-send")
        [IO.File]::Delete("$Folder/state/last-error")
        & $shell -NoProfile -NonInteractive -File "$Folder/current/Invoke-PanoptesSignIns.ps1"
        if ([IO.File]::Exists("$Folder/state/last-send")) { return [IO.File]::ReadAllText("$Folder/state/last-send") }
        if ([IO.File]::Exists("$Folder/state/last-error")) { return [BitConverter]::ToInt32([IO.File]::ReadAllBytes("$Folder/state/last-error"), 0) }
    }
    $warned = [Collections.Generic.List[string]]::new()
    function Write-Warning($Message) { $warned.Add($Message) }
    $blocked = ''
    $realRemoval = ${function:Remove-SenderFiles}
    function Remove-SenderFiles($Path, $Names) {
        if ([IO.Path]::GetFileName($Path) -eq $blocked -and [IO.Directory]::Exists($Path)) { throw "Could not remove $Path." }
        & $realRemoval $Path $Names
    }
    $trialSeconds = 2
    function Start-TestInstallation { Install-Sender $scheduler $base $source $address $secret }
    Assert-Failure { Install-Sender $scheduler $base $source $address $null } 'needs its key'
    foreach ($failure in 'register','reject','stale','policy','never') {
        $scheduler.Fail = $failure
        $reason = @{register='registration refused'; reject='refused the key'; stale='No new confirmation'; policy='result 1'; never='did not start'}[$failure]
        Assert-Failure { Start-TestInstallation } $reason
        if ($scheduler.Task -or [IO.Directory]::Exists($base)) { throw "Partial installation after $failure" }
    }
    $scheduler.Fail = ''
    Start-TestInstallation
    $def = $scheduler.Task.Definition
    if ($scheduler.Mode -ne 2 -or $scheduler.Login -ne 5 -or $scheduler.Account -ne 'NT AUTHORITY\SYSTEM' -or
        $def.Triggers.StartBoundary -ne '2020-01-01T00:00:00' -or $def.Principal.LogonType -ne 5 -or
        $def.Triggers.Repetition.Interval -ne 'PT1M' -or $def.Settings.MultipleInstances -ne 2 -or
        $def.Settings.ExecutionTimeLimit -ne 'PT1M' -or $def.Principal.RunLevel -ne 0 -or
        [IO.File]::Exists("$base/current/checking")) { throw 'Wrong task' }

    if ([IO.File]::GetAttributes("$base/current/Invoke-PanoptesSignIns.ps1") -band [IO.FileAttributes]::ReadOnly) {
        throw 'Read-only source blocked cleanup'
    }
    # An ordinary run, then the installer's test, then every way in which that can be left behind.
    if ((Get-TestRun $base) -ne 'normal' -or $LASTEXITCODE) { throw 'An installed sender must send sign-ins' }
    $id = 'a' * 32
    $marker = "$base/current/checking"
    foreach ($case in @(
        @('enabled', $id, '', 'test'), @('disabled', $id, '', 'test'),
        @('enabled', '', '', 15), @('enabled', '', ('b' * 32), 15), @('enabled', '', $id, 'normal'),
        @('disabled', '', '', 15), @('disabled', '', $id, 15), @('', '', $id, 15),
        # Another installer runs, and holds the lock. That is not this test.
        @('enabled', ('b' * 32), '', 15), @('disabled', ('b' * 32), $id, 15)
    )) {
        [IO.File]::WriteAllText($marker, "$id $($case[0])".Trim())
        [IO.File]::WriteAllText("$base/state/confirmation", $case[2])
        $lock = Open-SenderLock $base
        $live = if ($case[1]) { [Threading.Mutex]::new($false, "Global\Panoptes-sender-$($case[1])") }
        try { $run = Get-TestRun $base } finally { $lock.Dispose(); if ($live) { $live.Dispose() } }
        if ($run -ne $case[3] -or ($run -eq 15) -ne ($LASTEXITCODE -eq 15)) { throw "Sent '$run' instead of '$($case[3])' for $case" }
        if ($run -eq 'test' -and [IO.File]::ReadAllText("$base/state/confirmation") -cne $id) { throw 'Missing confirmation' }
    }
    # The installer reads a refusal from the same answer. A run that found another one running gives none.
    $endpointFile = "$base/current/endpoint.txt"
    foreach ($case in @(@('refused', "$id 401", ''), @('busy', '', ''), @('refused', $id, $id))) {
        [IO.File]::WriteAllText($marker, "$id enabled")
        [IO.File]::WriteAllText($endpointFile, "https://$($case[0]).example.net")
        [IO.File]::WriteAllText("$base/state/confirmation", $case[2])
        $live = [Threading.Mutex]::new($false, "Global\Panoptes-sender-$id")
        try { $null = Get-TestRun $base } finally { $live.Dispose() }
        if ([IO.File]::ReadAllText("$base/state/confirmation") -cne $case[1]) { throw "Answer to a test that was $($case[0])" }
    }
    [IO.File]::WriteAllText($endpointFile, $address)
    # A marker without its state, or an empty one, says nothing about permission to send.
    [IO.File]::WriteAllText($marker, '')
    [IO.File]::WriteAllText("$base/state/confirmation", '')
    if ((Get-TestRun $base) -ne 15) { throw 'An empty marker let the sender run' }
    [IO.File]::Delete($marker)
    if ((Get-TestRun $base) -ne 'normal') { throw 'The sender stopped without a test' }
    # With two of them, nobody knows which one was meant.
    [IO.File]::WriteAllText("$base/current/Send-Another.ps1", 'return 0')
    if ((Get-TestRun $base) -ne 1) { throw 'Ran one of two senders' }
    [IO.File]::Delete("$base/current/Send-Another.ps1")
    if ((Get-TestRun $base) -ne 'normal') { throw 'The sender did not go on with one' }

    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        # Windows writes an unchanged permission object only once, so this needs a new one.
        $wide = New-SenderAcl
        $wide.AddAccessRule($extra)
        [IO.Directory]::SetAccessControl("$base/current", $wide)
        Assert-Failure { Start-TestInstallation } 'Unexpected owner or permissions'
        Assert-Failure { Remove-Sender $scheduler $base } 'Unexpected owner or permissions'
        [IO.Directory]::SetAccessControl("$base/current", (New-SenderAcl))
    }
    $scheduler.Task.LastTaskResult = 267009
    $running = Get-SenderStatus $scheduler.Task "$base/state"
    if (-not $running.Working -or $running.LastError -or $running.Result -notmatch 'running') { throw 'Running task reported as failed' }
    $scheduler.Task.LastTaskResult = 0
    $old = "$base/current/key.bin"
    $mark = "$base/state/Security.xml"
    [IO.File]::WriteAllText($old, 'old')
    [IO.File]::WriteAllText($mark, 'position')
    $scheduler.Fail = 'reject'
    Assert-Failure { Start-TestInstallation } 'refused the key'
    if (-not $scheduler.Task.Enabled -or [IO.File]::ReadAllText($old) -ne 'old' -or [IO.File]::ReadAllText($mark) -ne 'position') {
        throw 'Failed update lost the previous installation'
    }
    $scheduler.Fail = ''
    Start-TestInstallation
    if ([IO.File]::ReadAllText($old) -eq 'old' -or [IO.File]::ReadAllText($mark) -ne 'position') { throw 'Update or bookmark' }
    [IO.File]::WriteAllBytes("$base/state/last-error", [BitConverter]::GetBytes(401))
    $status = Get-SenderStatus $scheduler.Task "$base/state"
    if (-not $status.Working -or [string]$status.LastError -notmatch 'refused the key') { throw 'Last failure after recovery' }
    [IO.File]::SetLastWriteTimeUtc("$base/state/last-send", [datetime]::UtcNow.AddHours(-1))
    if ((Get-SenderStatus $scheduler.Task "$base/state").Working) { throw 'Old receipt counted as working' }
    [IO.File]::SetLastWriteTimeUtc("$base/state/last-send", [datetime]::UtcNow.AddHours(1))
    if ((Get-SenderStatus $scheduler.Task "$base/state").Working) { throw 'Future receipt counted as working' }
    # Task Scheduler can start late. Until then it shows the last result, here of a key that was revoked.
    $scheduler.Task.LastTaskResult = 401
    $scheduler.Fail = 'late'
    Start-TestInstallation
    $scheduler.Task.LastTaskResult = 0
    $scheduler.Fail = ''
    $scheduler.Task.Enabled = $false
    Start-TestInstallation
    if ($scheduler.Task.Enabled) { throw 'Resumed a paused task' }

    # The power goes out during the test of a task that somebody had disabled.
    $scheduler.Fail = 'reboot'
    Assert-Failure { Start-TestInstallation } 'power cut'
    $scheduler.Fail = ''
    if ($scheduler.Task.Enabled -or [IO.File]::Exists("$base/current/checking")) { throw 'Undoing an update resumed a paused task' }
    if ((Get-TestRun $reboot) -ne 15) { throw 'A reboot resumed a sender that was disabled' }
    [IO.File]::WriteAllText("$reboot/state/confirmation", ([IO.File]::ReadAllText("$reboot/current/checking") -split ' ')[0])
    if ((Get-TestRun $reboot) -ne 15) { throw 'A confirmed test resumed a sender that was disabled' }
    $stopped = [pscustomobject]@{ Enabled = $true; LastTaskResult = 15; LastRunTime = [datetime]::Now }
    $status = Get-SenderStatus $stopped "$reboot/state"
    if ($status.Working -or $status.LastError -notmatch 'sends nothing' -or $status.Result -notmatch 'Install-PanoptesSignIns') { throw 'Status after a reboot' }

    # Installing again goes on from exactly what the reboot left, and keeps the bookmark and the administrator's wish.
    function Restore-TestReboot($Enabled) {
        [IO.Directory]::Delete($base, $true)
        [IO.Directory]::Move($reboot, $base)
        if ($PSVersionTable.PSEdition -eq 'Desktop') {
            # A copy has the permissions of the folder around it.
            foreach ($folder in @($base) + @([IO.Directory]::GetDirectories($base))) { [IO.Directory]::SetAccessControl($folder, (New-SenderAcl)) }
        }
        if (-not [IO.File]::Exists("$base/previous/key.bin") -or -not [IO.File]::Exists("$base/current/checking")) { throw 'This is not what a reboot leaves' }
        $scheduler.Task.Enabled = $Enabled
    }
    Restore-TestReboot $true
    if (-not (Test-SenderInstallation $scheduler.Task $base)) { throw 'Status refuses what a reboot left' }
    Start-TestInstallation
    if ($scheduler.Task.Enabled -or [IO.File]::ReadAllText($mark) -ne 'position' -or [IO.Directory]::Exists("$base/previous") -or
        [IO.File]::Exists("$base/current/checking")) { throw 'Installing again after a reboot lost the bookmark or resumed the sender' }
    # The same for a task that was enabled, and that the undoing had paused when the power went out.
    $scheduler.Task.Enabled = $true
    $scheduler.Fail = 'reboot'
    Assert-Failure { Start-TestInstallation } 'power cut'
    $scheduler.Fail = ''
    Restore-TestReboot $false
    Start-TestInstallation
    if (-not $scheduler.Task.Enabled -or [IO.File]::ReadAllText($mark) -ne 'position') { throw 'The pause of an interrupted installation counted as a wish' }
    # Interrupted before the folders were swapped, with the task paused.
    New-SenderDirectory "$base/new"
    [IO.File]::WriteAllText("$base/new/checking", "$id enabled")
    $scheduler.Task.Enabled = $false
    Start-TestInstallation
    if (-not $scheduler.Task.Enabled) { throw 'The pause before the swap counted as a wish' }
    # A marker that was cut off says nothing, so the task decides.
    foreach ($wish in $true,$false) {
        [IO.File]::WriteAllText("$base/current/checking", '')
        $scheduler.Task.Enabled = $wish
        Start-TestInstallation
        if ($scheduler.Task.Enabled -ne $wish) { throw 'A damaged marker decided about the task' }
    }
    foreach ($folder in 'current','state') {
        [IO.Directory]::Move("$base/$folder", "$base/old-state")
        Assert-Failure { Start-TestInstallation } 'is missing. Run Remove'
        [IO.Directory]::Move("$base/old-state", "$base/$folder")
    }
    $scheduler.Task.Enabled = $true
    [IO.File]::WriteAllText("$base/current/checking", "$id enabled")
    $check = Get-SenderStatus $scheduler.Task "$base/state"
    if ($check.Working -or $check.Result -notmatch 'Install-PanoptesSignIns') { throw 'Incomplete installation reported a success' }
    Start-TestInstallation
    $def.Triggers.Count = 0
    Assert-Failure { Start-TestInstallation } 'every minute'
    $def.Triggers.Count = 1
    $def.Triggers.StartBoundary = '2099-01-01T00:00:00'
    Assert-Failure { Start-TestInstallation } 'every minute'
    $def.Triggers.StartBoundary = '2020-01-01T00:00:00'
    foreach ($wrong in 'PT2M','','every minute') {
        $def.Triggers.Repetition.Interval = $wrong
        Assert-Failure { Assert-SenderSchedule $scheduler.Task } 'every minute'
    }
    $def.Triggers.Repetition.Interval = 'PT60S'
    $def.Triggers.Repetition.Duration = 'PT0S'
    $def.Settings.ExecutionTimeLimit = 'P0DT0H1M0S'
    Assert-SenderSchedule $scheduler.Task
    $def.Triggers.Repetition.Duration = 'P1D'
    Assert-Failure { Assert-SenderSchedule $scheduler.Task } 'every minute'
    $def.Triggers.Repetition.Duration = ''
    # Only Enter keeps the key, but it never goes to another address.
    [IO.File]::WriteAllText($old, 'kept')
    if (-not (Test-SenderKey $base $address) -or (Test-SenderKey $base 'https://new.example.net/api/v1/network-signins')) { throw 'Whether there is a key' }
    $null = Install-Sender $scheduler $base $source $address $null
    if ([IO.File]::ReadAllText($old) -ne 'kept') { throw 'Lost the key' }
    # The root comes along with a download that has one, and goes with the next one that has none.
    [IO.File]::WriteAllText("$source/root.cer", 'root')
    [IO.File]::Copy("$PSScriptRoot/../shared/OwnRoot.cs", "$source/OwnRoot.cs")
    $null = Install-Sender $scheduler $base $source $address $null
    if ([IO.File]::ReadAllText("$base/current/root.cer") -ne 'root' -or -not [IO.File]::Exists("$base/current/OwnRoot.cs")) { throw 'Lost the root' }
    if (-not (Test-SenderInstallation $scheduler.Task $base)) { throw 'The root stops the sender' }
    [IO.File]::Delete("$source/root.cer")
    $null = Install-Sender $scheduler $base $source $address $null
    if ([IO.File]::Exists("$base/current/root.cer") -or [IO.File]::Exists("$base/current/OwnRoot.cs")) { throw 'Kept a root that the download no longer has' }
    Assert-Failure { Install-Sender $scheduler $base $source 'https://new.example.net/api/v1/network-signins' $null } 'needs its key'
    if ([IO.File]::ReadAllText($old) -ne 'kept' -or -not $scheduler.Task.Enabled) { throw 'A missing key changed the installation' }
    $scheduler.Fail = 'stale'
    Assert-Failure { Start-TestInstallation } 'No new confirmation'
    $address = 'https://new.example.net/api/v1/network-signins'
    $scheduler.Fail = 'reject'
    Assert-Failure { Start-TestInstallation } 'refused the key'
    if ([IO.File]::ReadAllText($mark) -ne 'position') { throw 'Changing address lost the old bookmark on failure' }
    if ($warned.Count) { throw "Unexpected warning: $warned" }
    # Undoing the update fails too. The first error stays, and nothing runs with half an installation.
    $blocked = 'state'
    Assert-Failure { Start-TestInstallation } 'refused the key'
    $blocked = ''
    if ($scheduler.Task.Enabled) { throw 'A half undone installation runs' }
    if ($warned.Count -ne 1 -or $warned[0] -notmatch 'Could not remove' -or $warned[0] -notmatch 'task is disabled' -or
        $warned[0] -notmatch 'previous, new, state, old-state') { throw "Warning about what is left: $warned" }
    Assert-Failure { Start-TestInstallation } 'current is missing. Run Remove'
    Remove-Sender $scheduler $base
    if ($scheduler.Task -or [IO.Directory]::Exists($base)) { throw 'Could not remove a half undone installation' }
    $address = 'https://inventory.example.net/api/v1/network-signins'
    $scheduler.Fail = ''
    Start-TestInstallation
    $def = $scheduler.Task.Definition
    [IO.File]::WriteAllText($mark, 'position')
    # The previous sender is back, but its leftover stays.
    $warned.Clear()
    $scheduler.Fail = 'reject'
    $blocked = 'new'
    Assert-Failure { Start-TestInstallation } 'refused the key'
    if (-not $scheduler.Task.Enabled -or $warned.Count -ne 1 -or $warned[0] -notmatch 'previous sender is back') { throw "Leftover after undoing: $warned" }
    $blocked = ''
    # An installation that worked stays one if only the old folder cannot be removed.
    $warned.Clear()
    $scheduler.Fail = ''
    $blocked = 'previous'
    [IO.File]::WriteAllText($old, 'old')
    if ([string](Start-TestInstallation) -notmatch 'accepted the test report') { throw 'A finished installation was reported as failed' }
    $blocked = ''
    if (-not $scheduler.Task.Enabled -or [IO.File]::ReadAllText($old) -eq 'old' -or $warned.Count -ne 1 -or
        $warned[0] -notmatch 'new sender is installed' -or -not [IO.Directory]::Exists("$base/previous")) { throw "Leftover of the old sender: $warned" }
    Start-TestInstallation
    if ([IO.Directory]::Exists("$base/previous") -or [IO.File]::ReadAllText($mark) -ne 'position') { throw 'The next installation did not clear a leftover' }
    $address = 'https://new.example.net/api/v1/network-signins'
    $scheduler.Fail = ''
    Start-TestInstallation
    if ([IO.File]::ReadAllText($mark) -ne 'newest') { throw 'Old events would go to the new address' }
    $def.Actions.Arguments = 'another program'
    Assert-Failure { Remove-Sender $scheduler $base } 'another installation'
    Assert-Failure { Start-TestInstallation } 'another installation'
    $def.Actions.Arguments = Get-SenderArguments $base
    [IO.File]::WriteAllText("$base/state/unrelated", '')
    Assert-Failure { Remove-Sender $scheduler $base } 'Unexpected file'
    if (-not $scheduler.Task.Enabled) { throw 'Disabled an unrelated task' }
    [IO.File]::Delete("$base/state/unrelated")
    # Replacing the bookmark while the power goes out leaves a file of Windows' own.
    [IO.File]::WriteAllText("$base/state/Security.xml~RF1a2b3c.TMP", '')
    Start-TestInstallation
    if (-not (Test-SenderInstallation $scheduler.Task $base)) { throw 'A leftover of a bookmark stops the sender' }
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $held = [IO.File]::OpenRead("$base/current/Send-NetworkSignIns.ps1")
        try {
            Assert-Failure { Remove-Sender $scheduler $base } 'Send-NetworkSignIns.ps1'
            if ([IO.File]::Exists($old)) { throw 'A locked script prevented key deletion' }
        } finally { $held.Dispose() }
        Remove-Sender $scheduler $base
        Start-TestInstallation
    }
    foreach ($withTask in $true,$false) {
        if (-not $withTask) { New-SenderDirectory $base }
        foreach ($folder in 'previous','new','old-state') { New-SenderDirectory "$base/$folder" }
        [IO.File]::WriteAllText("$base/previous/key.bin", 'protected')
        [IO.File]::WriteAllText("$base/old-state/Security.xml", 'position')
        Remove-Sender $scheduler $base
        if ($scheduler.Task -or [IO.Directory]::Exists($base)) { throw 'Left interrupted installation behind' }
    }
    [IO.File]::WriteAllText("$base.lock", '')
    $lock = Open-SenderLock $base
    try { Assert-Failure { Open-SenderLock $base } 'lock' } finally { $lock.Dispose() }
    if ([IO.File]::Exists("$base.lock")) { throw 'Stale lock' }
    Remove-Sender $scheduler $base
    if ($scheduler.Task -or [IO.Directory]::Exists($base)) { throw 'Incomplete removal' }
} finally {
    $secret.Dispose()
    if ([IO.Directory]::Exists("$base-source")) {
        foreach ($file in [IO.Directory]::GetFiles("$base-source")) { [IO.File]::SetAttributes($file, [IO.FileAttributes]::Normal) }
        [IO.Directory]::Delete("$base-source", $true)
    }
    foreach ($folder in $base, $reboot) { if ([IO.Directory]::Exists($folder)) { [IO.Directory]::Delete($folder, $true) } }
}
# The runs that had to fail must not count as the result of this test.
$global:LASTEXITCODE = 0
