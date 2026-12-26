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
