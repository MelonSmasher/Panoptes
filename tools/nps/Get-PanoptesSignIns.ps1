#requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/PanoptesSignIns.ps1"
$base = Get-SenderFolder
$task = Get-SenderTask (Get-SenderScheduler) $base
if (-not (Test-SenderInstallation $task $base)) { Write-Output 'The sender is not installed.'; return }
Assert-SenderSchedule $task
Show-SignInAudit
Get-SenderStatus $task "$base/state"
