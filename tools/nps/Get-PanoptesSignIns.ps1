#requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/PanoptesSignIns.ps1"
$base = Get-SignInFolder
$task = Get-SignInTask (Get-SignInScheduler) $base
if (-not (Test-SignInInstallation $task $base)) { Write-Output 'The sender is not installed.'; return }
Assert-SignInSchedule $task
Show-SignInAudit
Get-SignInStatus $task "$base/state"
