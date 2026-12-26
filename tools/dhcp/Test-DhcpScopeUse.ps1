#requires -Version 5.1
# Offline checks of how full the networks are, with made-up ones.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$tree = [Management.Automation.Language.Parser]::ParseFile("$PSScriptRoot/Send-DhcpLeases.ps1", [ref]$null, [ref]$null)
foreach ($name in 'Add-ScopeUse', 'New-PostList') {
    . ([scriptblock]::Create($tree.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $true).Extent.Text))
}
. ([scriptblock]::Create($tree.Find({ param($node) $node -is [Management.Automation.Language.AssignmentStatementAst] -and "$($node.Left)" -eq '$readScopeUse' }, $true).Extent.Text))

$networks = @(
    @{ id = '192.0.2.0'; network = '192.0.2.0/24'; from = '192.0.2.10'; to = '192.0.2.250'; active = $true }
    @{ id = '198.51.100.0'; network = '198.51.100.0/26'; from = '198.51.100.1'; to = '198.51.100.62'; active = $true }
    @{ id = '203.0.113.0'; network = '203.0.113.0/25'; from = '203.0.113.1'; to = '203.0.113.126'; active = $false }
)
# These commands are found as on a real server: in a module, by whoever asks for them.
$modules = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
$null = [IO.Directory]::CreateDirectory("$modules/DhcpServer")
[IO.File]::WriteAllText("$modules/DhcpServer/DhcpServer.psm1", @'
function Get-DhcpServerv4ScopeStatistics {
    [CmdletBinding()] param([string[]]$ScopeId, [switch]$Failover)
    if (-not $Failover) {
        if ($ScopeId) { throw 'The first question is about all networks' }
        foreach ($one in @(@('192.0.2.0', 40), @('198.51.100.0', 20), @('203.0.113.0', 0))) { [pscustomobject]@{ ScopeId = [Net.IPAddress]$one[0]; AddressesInUse = [uint32]$one[1]; AddressesFree = [uint32]10; ReservedAddress = [uint32]3 } }
        return
    }
    if ($env:PANOPTES_FAKE -eq 'slow') { Start-Sleep -Seconds 60 }
    if (-not $ScopeId -or $ScopeId -contains '203.0.113.0') { throw 'One of them has no partner' }
    if ($env:PANOPTES_FAKE -eq 'mixed' -and $ScopeId -contains '198.51.100.0') { Write-Error 'Failed to get the failover statistics for scope 198.51.100.0'; return }
    foreach ($one in $ScopeId) { [pscustomobject]@{ ScopeId = [Net.IPAddress]$one; AddressesInUse = [uint32]80; AddressesFree = [uint32]20; ReservedAddress = [uint32]95 } }
}
function Get-DhcpServerv4Failover {
    [CmdletBinding()] param()
    if ($env:PANOPTES_FAKE -eq 'hangs') { [Threading.Thread]::Sleep(12000) } # not even stopping it helps
    if ($env:PANOPTES_FAKE -eq 'denied') { Write-Error 'Access denied'; return }
    if ($env:PANOPTES_FAKE -ne 'alone') { [pscustomobject]@{ Name = 'one'; ScopeId = [Net.IPAddress[]]('192.0.2.0', '198.51.100.0') } }
}
'@)
$path = $env:PSModulePath
$env:PSModulePath = $modules + [IO.Path]::PathSeparator + $path
try {
    foreach ($case in @(
        @('both', '80/20/95/pair/True 80/20/95/pair/True 0/10/3/server/False'),
        @('mixed', '80/20/95/pair/True 20/10/3/server/True 0/10/3/server/False'), # one that fails doesn't cost the others theirs
        @('slow', '40/10/3/server/True 20/10/3/server/True 0/10/3/server/False'),
        @('alone', '40/10/3/server/False 20/10/3/server/False 0/10/3/server/False'),
        @('hangs', ''), @('denied', ''))) { # without knowing which are pairs, nobody can tell what the numbers mean
        $env:PANOPTES_FAKE = $case[0]
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $scopes = @($networks | ForEach-Object { $_.Clone() })
        $scopes = @(Add-ScopeUse $scopes $(if ($case[0] -in 'slow','hangs') { 2 } else { 20 }))
        if ($timer.Elapsed.TotalSeconds -gt 10) { throw "It waited for the networks: $($case[0])" }
        $got = @($scopes | ForEach-Object { '{0}/{1}/{2}/{3}/{4}' -f $_.in_use, $_.free, $_.reserved, $_.counted, $_.failover }) -join ' '
        if ($got -cne $case[1]) { throw "How full the networks are, $($case[0]): $got" }
        if ($case[0] -eq 'mixed') { $mixed = $scopes }
    }
} finally {
    $env:PSModulePath = $path
    $env:PANOPTES_FAKE = $null
    [IO.Directory]::Delete($modules, $true)
}
$leases = @(1..4 | ForEach-Object { @{ ip = "192.0.2.$_" } })
$posts = New-PostList @{ Unread = @(); Leases = $leases; Scopes = $mixed } '2026-12-25T08:00:00Z' 3
if ($posts.Length -ne 2 -or $posts[1].ContainsKey('scopes')) { throw 'The networks must come once' }
$sent = @((ConvertFrom-Json (ConvertTo-Json -InputObject $posts[0] -Depth 6)).scopes)
if ((@($sent[0].PSObject.Properties.Name | Sort-Object) -join ' ') -cne 'active counted failover free from in_use network reserved to' -or $sent.Count -ne 3 -or
    $sent[0].network -ne '192.0.2.0/24' -or $sent[2].active) { throw "The networks: $($sent | Out-String)" }
if ((New-PostList @{ Unread = @(); Leases = $leases; Scopes = @() } '2026-12-25T08:00:00Z' 5)[0].ContainsKey('scopes')) { throw 'Without numbers, it must not say anything about networks' }
Write-Output 'All checks passed.'
