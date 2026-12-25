#requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory)][uri]$Endpoint)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$state = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)) 'Panoptes-NPS'
$blob = Join-Path $state 'key.dpapi'
$key = ConvertTo-SecureString -String ([IO.File]::ReadAllText($blob))
try {
    & (Join-Path $PSScriptRoot 'Send-NetworkSignIns.ps1') -Endpoint $Endpoint -StateDirectory $state -Key $key
} finally { $key.Dispose() }
