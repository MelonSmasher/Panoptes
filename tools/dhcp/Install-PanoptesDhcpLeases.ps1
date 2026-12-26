#requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/PanoptesDhcpLeases.ps1"
$base = Get-SenderFolder
if (-not $PSCmdlet.ShouldProcess($base, "Install or update '$taskName' and check read access and the key")) { return }
Assert-SenderSource $PSScriptRoot
$address = Get-SenderAddress $PSScriptRoot
$scheduler = Get-SenderScheduler
$earlier = Get-EarlierSender $scheduler $base
$installed = if ($earlier) { $earlier.Address -ceq $address } else { Test-SenderKey $base $address }
$prompt = if ($installed) { 'The key, or only Enter to keep the one that is installed' } else { 'The key' }
$key = Read-Host $prompt -AsSecureString -ErrorAction Stop
try {
    $kept = $installed -and -not $key.Length
    if ($kept -and $earlier) { $key.Dispose(); $key = Get-EarlierKey; $kept = $false }
    if (-not $kept -and $key.Length -ne 48) { throw 'The key has the wrong length. Copy the whole key and paste with a right-click.' }
    $install = { Install-Sender $scheduler $base $PSScriptRoot $address $(if (-not $kept) { $key }) }
    $lock = Open-SenderLock $base
    try { if ($earlier) { Switch-EarlierSender $scheduler $base $earlier $install } else { & $install } }
    finally { $lock.Dispose() }
} finally { $key.Dispose() }
