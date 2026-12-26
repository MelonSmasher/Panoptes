#requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/PanoptesSignIns.ps1"
$base = Get-SignInFolder
if (-not $PSCmdlet.ShouldProcess($base, "Remove '$taskName', its scripts, key and bookmarks")) { return }
$scheduler = Get-SignInScheduler
$lock = Open-SignInLock $base
try { Remove-SignInSender $scheduler $base }
finally { $lock.Dispose() }
Write-Output 'The sender is removed. Revoke its key in Network sign-ins.'
