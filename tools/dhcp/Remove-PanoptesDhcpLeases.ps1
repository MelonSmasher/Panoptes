#requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/PanoptesDhcpLeases.ps1"
$base = Get-SenderFolder
if (-not $PSCmdlet.ShouldProcess($base, "Remove '$taskName', its scripts, key and status")) { return }
$scheduler = Get-SenderScheduler
$lock = Open-SenderLock $base
try { Remove-Sender $scheduler $base }
finally { $lock.Dispose() }
Write-Output 'The sender is removed. Delete the server in DHCP settings to revoke its key.'
