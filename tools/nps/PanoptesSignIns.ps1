#requires -Version 5.1
# What the three administrator commands need for network sign-ins. How a sender is installed is in PanoptesSender.ps1.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$senderSettings = @{
    Task = 'Panoptes Network Sign-ins'
    Description = 'Send new network sign-ins to Panoptes every minute.'
    Folder = 'Panoptes-NPS'
    Path = '/api/v1/network-signins'
    Send = 'Send-NetworkSignIns.ps1'
    Action = 'Invoke-PanoptesSignIns.ps1'
    State = @('Security.xml', 'Security.next.xml', 'sender.lock')
    Every = 'PT1M'
    Limit = 'PT1M'
    Commands = 'PanoptesSignIns'
    Results = @{ 10 = 'SYSTEM needs Read permission on the Windows Security log. A domain policy can set this permission. No rights were changed.' }
}
# The download has it in the same folder, and the source in one beside this.
$shared = if ([IO.File]::Exists("$PSScriptRoot/PanoptesSender.ps1")) { $PSScriptRoot } else { [IO.Path]::GetFullPath("$PSScriptRoot/../shared") }
. "$shared/PanoptesSender.ps1"

function Get-AuditWarning($Flags) {
    if ($null -eq $Flags) { return 'Could not check Network Policy Server auditing. Check it in Windows.' }
    if (-not ($Flags -band 3)) { return 'NPS auditing is off. Windows is not recording events 6272 or 6273. Panoptes will receive only heartbeats.' }
    if (-not ($Flags -band 1)) { return 'Windows is not auditing successful NPS sign-ins (6272). Panoptes cannot see them.' }
    if (-not ($Flags -band 2)) { return 'Windows is not auditing refused NPS sign-ins (6273). Panoptes cannot see those computer names.' }
}

function Import-SignInAudit {
    if (-not ('Panoptes.NpsAudit' -as [type])) {
        Add-Type -Path "$PSScriptRoot/NpsAudit.cs" -ErrorAction Stop
    }
}

function Show-SignInAudit {
    try {
        Import-SignInAudit
        $flags = [Panoptes.NpsAudit]::Read()
    } catch { $flags = $null }
    $warning = Get-AuditWarning $flags
    if ($warning) { Write-Warning $warning }
}
