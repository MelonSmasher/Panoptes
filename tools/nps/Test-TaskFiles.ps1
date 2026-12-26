# Static checks only. Never invoke the installer or the scheduled action.
#
# All checks of the sender with made-up events, from the top of the repository. They don't try Windows' own filter of events, its trust in
# certificates or Windows PowerShell:
#
#   docker run --rm --network none --memory 750m --cpus 2 \
#     -v "$PWD/tools:/tools:ro" -v "$PWD/docs:/docs:ro" -e POWERSHELL_TELEMETRY_OPTOUT=1 \
#     mcr.microsoft.com/powershell@sha256:62300a213a9293916333df2b014cd3a8f22fb0b0b65f2bb446aaf436bcf8c868 \
#     pwsh -NoProfile -NonInteractive -Command '& /tools/nps/Test-TaskFiles.ps1; & /tools/nps/Test-PanoptesSignIns.ps1; . /tools/nps/Test-NetworkSignIns.ps1; & /tools/nps/Test-Authority.ps1; & /tools/nps/Test-Delivery.ps1'
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
foreach ($name in 'Install-NetworkSignInsTask.ps1', 'Run-NetworkSignInsTask.ps1') {
    $path = Join-Path $PSScriptRoot $name
    $source = [IO.File]::ReadAllText($path)
    $errors = $null
    $tokens = $null
    $tree = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw ($errors -join [Environment]::NewLine) }
    if ($tree.EndBlock.Statements[0].Extent.Text -ne '$ErrorActionPreference = ''Stop''') { throw "$name must stop on error" }
    foreach ($fn in $tree.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
        if ($fn.Name -cnotmatch '^[A-Z][A-Za-z]+-[A-Z][A-Za-z0-9]+$') { throw "Function $($fn.Name) in $name must be Verb-Noun" }
    }
    foreach ($cmd in $tree.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true)) {
        $cmdName = $cmd.GetCommandName()
        if ($cmdName -and $cmdName -cnotmatch '^[A-Z][A-Za-z]+-[A-Z][A-Za-z0-9]+$' -and $cmdName -notmatch '[\\/\.]') {
            throw "Command '$cmdName' in $name must be a Verb-Noun cmdlet or explicit script path"
        }
    }
    if ($source -match '(?i)ExecutionPolicy|auditpol|wevtutil|Set-Service|New-Service|Import-Certificate|Start-ScheduledTask|New-LocalUser|Add-LocalGroupMember|Register-ScheduledTask|Invoke-Expression|-AsPlainText|-Authority') {
        throw "$name goes beyond a user task"
    }
    if ($name.StartsWith('Install')) {
        $gate = $source.IndexOf('$PSCmdlet.ShouldProcess(')
        if ($gate -lt 0 -or $source -notmatch 'SupportsShouldProcess') { throw 'Missing WhatIf gate' }
        foreach ($call in 'Read-Host','New-Item','[IO.Directory]::SetAccessControl','ConvertFrom-SecureString','[IO.FileMode]::CreateNew','RegisterTaskDefinition') {
            if ($source.IndexOf($call) -lt $gate) { throw "Missing or unguarded $call" }
        }
        foreach ($check in 'GetTasks(1)', 'Test-Path -LiteralPath', 'TASK_CREATE = 2', 'TASK_LOGON_PASSWORD = 1', 'PT1M', 'IgnoreNew', 'RunLevel = 0', 'IsInRole', 'Claims.Value', 'DisallowStartIfOnBatteries = $false', 'StopIfGoingOnBatteries = $false', 'SetAccessRuleProtection', '-AsSecureString') {
            if (-not $source.Contains($check)) { throw "Missing $check" }
        }
        $line = ($source -split '\r?\n' | Where-Object { $_ -match '\.Arguments\s*=' })
        if (-not $line -or $line -match '(?i)password|credential|secret|key|encodedcommand') { throw 'Unsafe task arguments' }
    } elseif ($source -notmatch 'ConvertTo-SecureString' -or $source -notmatch 'Send-NetworkSignIns.ps1' -or $source -notmatch 'finally') {
        throw 'The action must unwrap and dispose of the reader account key'
    }
}
$docPath = Join-Path (Join-Path (Join-Path $PSScriptRoot '..') '..') (Join-Path 'docs' 'network-signins.md')
if (-not (Test-Path -LiteralPath $docPath -PathType Leaf)) {
    Write-Warning "SKIPPED: the commands in the guide. There is no $docPath."
} else {
    $doc = [IO.File]::ReadAllText($docPath)
    foreach ($match in [regex]::Matches($doc, '(?s)```powershell\r?\n(.*?)\r?\n```')) {
        $errors = $null
        $tokens = $null
        $snippet = [Management.Automation.Language.Parser]::ParseInput($match.Groups[1].Value, [ref]$tokens, [ref]$errors)
        if ($errors.Count) { throw ($errors -join [Environment]::NewLine) }
        foreach ($cmd in $snippet.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true)) {
            $cmdName = $cmd.GetCommandName()
            if ($cmdName -and $cmdName -cnotmatch '^[A-Z][A-Za-z]+-[A-Z][A-Za-z0-9]+$' -and $cmdName -notmatch '[\\/\.]') {
                throw "Command '$cmdName' in network-signins.md must be a Verb-Noun cmdlet or explicit script path"
            }
        }
    }
}
