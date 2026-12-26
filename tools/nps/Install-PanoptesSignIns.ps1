#requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/PanoptesSignIns.ps1"
$base = Get-SignInFolder
if (-not $PSCmdlet.ShouldProcess($base, "Install or update '$taskName' and send a test report")) { return }
$address = ConvertTo-SignInAddress (Read-Host 'Where to send sign-ins' -ErrorAction Stop)
Show-SignInAudit
$key = Read-Host 'The key' -AsSecureString -ErrorAction Stop
try {
    if ($key.Length -lt 47) { throw 'The key is too short. Copy the whole key and paste with a right-click.' }
    $scheduler = Get-SignInScheduler
    $lock = Open-SignInLock $base
    try { Install-SignInSender $scheduler $base $PSScriptRoot $address $key }
    finally { $lock.Dispose() }
} finally { $key.Dispose() }
