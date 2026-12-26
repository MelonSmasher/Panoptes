#requires -Version 5.1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$senderSettings = @{
    Task = 'Panoptes DHCP Leases'
    Description = 'Read the IPv4 scopes and send their leases to Panoptes every 15 minutes.'
    Folder = 'Panoptes-DHCP'
    Path = '/api/v1/dhcp-leases'
    Send = 'Send-DhcpLeases.ps1'
    Action = 'Invoke-PanoptesDhcpLeases.ps1'
    State = @('sender.lock')
    Every = 'PT15M'
    Priority = 8
    # The sender ends its process after ten minutes. Allow time for PowerShell to start.
    Limit = 'PT11M'
    Commands = 'PanoptesDhcpLeases'
    Results = @{ 10 = 'SYSTEM could not read all IPv4 scopes and leases on this server. Check the DHCP tools and read access. No permissions were changed.' }
}
# The download puts the shared scripts beside this file.
$shared = if ([IO.File]::Exists("$PSScriptRoot/PanoptesSender.ps1")) { $PSScriptRoot } else { [IO.Path]::GetFullPath("$PSScriptRoot/../shared") }
. "$shared/PanoptesSender.ps1"

# Before there was an installer, Send-DhcpLeases.ps1 was scheduled by hand: the scripts side by side in the same folder,
# the address in the task, and the key under ProgramData. Take over exactly that and nothing else.
$earlierStore = [IO.Path]::Combine([Environment]::GetFolderPath('CommonApplicationData'), $senderSettings.Folder)
$earlierFiles = 'key.bin', 'last-run.txt'

function Get-EarlierSender($Scheduler, $Base) {
    if (-not [IO.File]::Exists("$Base/$($senderSettings.Send)")) { return }
    $pattern = '^-NoProfile -NonInteractive -File "' + [regex]::Escape($Base) + '\\([^"\\/]+\.ps1)" -Endpoint "([^"]+)"$'
    foreach ($task in $Scheduler.GetFolder('\').GetTasks(1)) {
        if ($task.Name -ne $taskName) { continue }
        $definition = $task.Definition
        if ($definition.Actions.Count -ne 1 -or $definition.Actions.Item(1).Type -ne 0 -or
            $definition.Actions.Item(1).Path -ne "$PSHOME\powershell.exe" -or $definition.Actions.Item(1).Arguments -notmatch $pattern -or
            $definition.Principal.LogonType -ne 5 -or (ConvertTo-SenderSid $definition.Principal.UserId) -ne $serviceSid) { return }
        # Whoever has replaced the script by hand may have kept the one before.
        $scripts = $senderSettings.Send, 'Send-DhcpLeases.before.ps1', $Matches[1]
        $address = ConvertTo-SenderAddress $Matches[2]
        # Everything in both folders goes at the end, so both may only have what is known.
        Assert-SenderDirectory $Base @() $scripts
        Assert-SenderDirectory $earlierStore @() $earlierFiles
        return @{ Task = $task; Definition = $definition; Enabled = $task.Enabled; Scripts = $scripts; Address = $address }
    }
}

function Get-EarlierKey {
    Add-Type -AssemblyName System.Security -ErrorAction Stop
    $bytes = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes("$earlierStore/key.bin"), $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
    try {
        $key = [Security.SecureString]::new()
        foreach ($byte in $bytes) { $key.AppendChar([char]$byte) }
        $key
    } finally { [Array]::Clear($bytes, 0, $bytes.Length) }
}

# Runs the installation in place of the earlier sender, and puts that one back if it fails.
function Switch-EarlierSender($Scheduler, $Base, $Earlier, [scriptblock]$Install) {
    $aside = "$Base.before"
    if (Test-Path -LiteralPath $aside -ErrorAction Stop) { throw "Already exists at $aside." }
    $moved = $deleted = $done = $false
    try {
        Suspend-SenderTask $Earlier.Task
        [IO.Directory]::Move($Base, $aside)
        $moved = $true
        $Scheduler.GetFolder('\').DeleteTask($taskName, 0)
        $deleted = $true
        & $Install
        $done = $true
    } finally {
        if (-not $done) {
            try {
                if ($moved) { [IO.Directory]::Move($aside, $Base) }
                if ($deleted) { $null = $Scheduler.GetFolder('\').RegisterTaskDefinition($taskName, $Earlier.Definition, 2, (Get-SenderAccount), $null, 5) }
                else { $Earlier.Task.Enabled = $Earlier.Enabled }
            } catch { Write-Warning "Could not put the earlier sender back. $($_.Exception.Message) Its scripts are in $aside or $Base, its key is in $earlierStore." }
        }
    }
    try {
        Remove-SenderFiles $aside $Earlier.Scripts
        Remove-SenderFiles $earlierStore $earlierFiles
    } catch { Write-Warning "The new sender is installed. Only a leftover of the earlier one could not be removed. $($_.Exception.Message)" }
}
