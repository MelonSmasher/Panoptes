#requires -Version 5.1
# Offline checks of how full the networks are, with made-up ones.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$tree = [Management.Automation.Language.Parser]::ParseFile("$PSScriptRoot/Send-DhcpLeases.ps1", [ref]$null, [ref]$null)
foreach ($name in 'Add-ScopeUse', 'New-PostList', 'Read-Receipt', 'Get-OptionTurn', 'Get-NextReceipt', 'ConvertTo-UtcText') {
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
    if ($env:PANOPTES_FAKE -notlike 'alone*') { [pscustomobject]@{ Name = 'one'; ScopeId = [Net.IPAddress[]]('192.0.2.0', '198.51.100.0') } }
}
function Get-DhcpServerv4ExclusionRange {
    [CmdletBinding()] param([string[]]$ScopeId)
    if ($ScopeId) { throw 'One question is enough for all networks' }
    if ($env:PANOPTES_FAKE -like '*no ranges*') { Write-Error -ErrorId 'DHCP 5' 'Access denied'; return }
    [pscustomobject]@{ ScopeId = [Net.IPAddress]'192.0.2.0'; StartRange = [Net.IPAddress]'192.0.2.20'; EndRange = [Net.IPAddress]'192.0.2.29' }
    [pscustomobject]@{ ScopeId = [Net.IPAddress]'192.0.2.0'; StartRange = [Net.IPAddress]'192.0.2.99'; EndRange = [Net.IPAddress]'192.0.2.99' }
    [pscustomobject]@{ ScopeId = [Net.IPAddress]'198.51.100.0'; StartRange = [Net.IPAddress]'198.51.100.7'; EndRange = [Net.IPAddress]'198.51.100.8' }
}
# As a real one answers. The first network has both of its own, the second one only a gateway, and the third one nothing.
function Get-DhcpServerv4OptionValue {
    [CmdletBinding()] param([Net.IPAddress]$ScopeId, [string]$PolicyName, [uint32[]]$OptionId, [switch]$Brief)
    if ($OptionId) { throw 'Asking by number fails if one is not set' }
    $env:PANOPTES_FAKE_ASKED = 'yes'
    $level = "$ScopeId/$PolicyName"
    if ($PolicyName -eq 'Broken') { Write-Error -ErrorId 'DHCP 1722' 'The RPC server is unavailable'; return }
    if ($level -eq '198.51.100.0/' -and $env:PANOPTES_FAKE -like '*gone*') { Write-Error -ErrorId 'DHCP 20005' 'Failed to get option values'; return }
    if ($level -eq '198.51.100.0/' -and $env:PANOPTES_FAKE -like '*odd*') { Write-Error -ErrorId 'DHCP 1722' 'The RPC server is unavailable'; return }
    $values = switch ($level) {
        '/' { if ($env:PANOPTES_FAKE -notlike '*bare*') { @{ 6 = '192.0.2.53', '192.0.2.54'; 15 = 'secret' } } }
        '192.0.2.0/' { @{ 51 = '691200'; 3 = '192.0.2.1'; 6 = '192.0.2.55' } }
        '198.51.100.0/' { @{ 3 = '198.51.100.1' } }
        '192.0.2.0/Phones' { @{ 6 = '192.0.2.99' } }
        '192.0.2.0/The same' { @{ 6 = '192.0.2.55' } }
        '/Everywhere' { @{ 3 = '192.0.2.98' } }
    }
    if (-not $values) { Write-Error -ErrorId 'DHCP 20010' 'Failed to get option value'; return }
    foreach ($number in $values.Keys) { [pscustomobject]@{ OptionId = [uint32]$number; Value = [string[]]$values[$number]; PolicyName = $PolicyName; UserClass = ''; VendorClass = '' } }
}
function Get-DhcpServerv4Policy {
    [CmdletBinding()] param([Net.IPAddress]$ScopeId)
    if ($env:PANOPTES_FAKE -like '*everywhere*' -and -not $ScopeId) { [pscustomobject]@{ Name = 'Everywhere'; Enabled = $true } }
    if ("$ScopeId" -ne '192.0.2.0') { return }
    if ($env:PANOPTES_FAKE -like '*phones*') { [pscustomobject]@{ Name = 'Phones'; Enabled = $env:PANOPTES_FAKE -notlike '*off*' } }
    if ($env:PANOPTES_FAKE -like '*broken*') { [pscustomobject]@{ Name = 'The same'; Enabled = $true }; [pscustomobject]@{ Name = 'Broken'; Enabled = $true } }
    if ($env:PANOPTES_FAKE -like '*the same*') { [pscustomobject]@{ Name = 'The same'; Enabled = $true }; [pscustomobject]@{ Name = 'Only a range'; Enabled = $true } }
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
        $scopes = (Add-ScopeUse $scopes $(if ($case[0] -in 'slow','hangs') { 2 } else { 20 }) @()).Scopes
        if ($timer.Elapsed.TotalSeconds -gt 10) { throw "It waited for the networks: $($case[0])" }
        $got = @($scopes | ForEach-Object { '{0}/{1}/{2}/{3}/{4}' -f $_.in_use, $_.free, $_.reserved, $_.counted, $_.failover }) -join ' '
        if ($got -cne $case[1]) { throw "How full the networks are, $($case[0]): $got" }
        if ($case[0] -eq 'mixed') { $mixed = $scopes }
    }

    # What it leaves out, and what devices are given. A dash is something that it doesn't say, and that's not the same as nothing.
    $ranges = '192.0.2.20-192.0.2.29+192.0.2.99-192.0.2.99', '198.51.100.7-198.51.100.8', ''
    $first, $second, $third = '192.0.2.55 192.0.2.1 False', '192.0.2.53+192.0.2.54 198.51.100.1 False', '192.0.2.53+192.0.2.54  False'
    # The last column is what the next run finds in the receipt.
    $all = '192.0.2.0', '198.51.100.0', '203.0.113.0'
    foreach ($case in @(
        @('alone', $all, $ranges, @($first, $second, $third), 'now'),
        @('alone, on the same day', @(), $ranges, @('-', '-', '-'), 'before'),
        @('alone, from the second one', $all[1..2], $ranges, @('-', $second, $third), 'now'),
        @('alone bare', $all, $ranges, @($first, ' 198.51.100.1 False', '  False'), 'now'),
        @('alone gone', $all, $ranges, @($first, '-', $third), 'now'), # that network is gone since, and the others go on
        @('alone odd', $all, $ranges, @($first, '-', '-'), $all[1]), # anything else ends it
        @('alone odd, and first in line', $all[1..2], $ranges, @('-', '-', '-'), $all[2]),
        @('alone odd, and the only one', @($all[1]), $ranges, @('-', '-', '-'), 'now'),
        @('alone no ranges', $all, @('-', '-', '-'), @('-', '-', '-'), $all[0]),
        @('alone broken', $all, $ranges, @('-', '-', '-'), $all[1]), # with one of its policies missing, nobody can say whether some differ
        @('alone phones', $all, $ranges, @('192.0.2.55 192.0.2.1 True', $second, $third), 'now'),
        @('alone phones off', $all, $ranges, @($first, $second, $third), 'now'),
        @('alone the same', $all, $ranges, @($first, $second, $third), 'now'),
        @('alone everywhere', $all, $ranges, @('192.0.2.55 192.0.2.1 True', '192.0.2.53+192.0.2.54 198.51.100.1 True', '192.0.2.53+192.0.2.54  True'), 'now'),
        @('both', $all, $ranges, @($first, $second, $third), 'now'))) {
        $env:PANOPTES_FAKE = $case[0]
        $env:PANOPTES_FAKE_ASKED = $null
        $run = Add-ScopeUse @($networks | ForEach-Object { $_.Clone() }) 20 $case[1]
        $scopes = $run.Scopes
        if ($env:PANOPTES_FAKE_ASKED -and -not $case[1]) { throw 'It asked again on the same day' }
        $next = Get-NextReceipt $case[1] $run 'before' 'now'
        if ($next -cne $case[4]) { throw "Where the next run goes on, $($case[0]): $next" }
        # As the server gets it, because Windows PowerShell can make something else of a list with one address, or none.
        $text = ConvertTo-Json -InputObject (New-PostList @{ Unread = @(); Leases = @(@{ ip = '192.0.2.1' }); Scopes = $scopes } '2026-12-25T08:00:00Z' 5)[0] -Depth 6 -Compress
        if ($text -match 'secret|691200|"value"|"Count"|Phones|Everywhere') { throw "What it sends, $($case[0]): $text" }
        $sent = @((ConvertFrom-Json $text).scopes)
        for ($i = 0; $i -lt 3; $i++) {
            $names = $sent[$i].PSObject.Properties.Name
            $left = '-'
            if ($names -contains 'excluded') {
                if ($sent[$i].excluded -isnot [array]) { throw "What it leaves out is no list, $($case[0]): $text" }
                $left = @($sent[$i].excluded | ForEach-Object { "$($_.from)-$($_.to)" }) -join '+'
            }
            $given = '-'
            if ($names -contains 'given') {
                $it = $sent[$i].given
                if ($it.dns -isnot [array] -or $it.gateways -isnot [array] -or $it.some_differ -isnot [bool]) { throw "What devices are given has another form, $($case[0]): $text" }
                $given = "$($it.dns -join '+') $($it.gateways -join '+') $($it.some_differ)"
            }
            if ($sent[$i].in_use -isnot [ValueType]) { throw "How full they are is lost, $($case[0]): $text" }
            if ($left -cne $case[2][$i]) { throw "What network $i leaves out, $($case[0]): $left" }
            if ($given -cne $case[3][$i]) { throw "What devices in network $i are given, $($case[0]): $given" }
        }
    }
} finally {
    $env:PSModulePath = $path
    $env:PANOPTES_FAKE = $env:PANOPTES_FAKE_ASKED = $null
    [IO.Directory]::Delete($modules, $true)
}
$leases = @(1..4 | ForEach-Object { @{ ip = "192.0.2.$_" } })
$posts = New-PostList @{ Unread = @(); Leases = $leases; Scopes = $mixed } '2026-12-25T08:00:00Z' 3
if ($posts.Length -ne 2 -or $posts[1].ContainsKey('scopes')) { throw 'The networks must come once' }
$sent = @((ConvertFrom-Json (ConvertTo-Json -InputObject $posts[0] -Depth 6)).scopes)
if ((@($sent[0].PSObject.Properties.Name | Sort-Object) -join ' ') -cne 'active counted excluded failover free from in_use network reserved to' -or $sent.Count -ne 3 -or
    $sent[0].network -ne '192.0.2.0/24' -or $sent[2].active) { throw "The networks: $($sent | Out-String)" }
if ((New-PostList @{ Unread = @(); Leases = $leases; Scopes = @() } '2026-12-25T08:00:00Z' 5)[0].ContainsKey('scopes')) { throw 'Without numbers, it must not say anything about networks' }

# Once a day, or from where the last run got to. The receipt is empty after an update, and one from the future is from a clock that was wrong.
$all = '192.0.2.0', '198.51.100.0', '203.0.113.0'
foreach ($case in @(@('', 3), @('nonsense', 3), @(0.1, 0), @(23, 0), @(25, 3), @(-1, 3), @('192.0.2.0', 3), @('198.51.100.0', 2), @('203.0.113.0', 1), @('10.0.0.0', 3))) {
    $said = $case[0]
    if ($said -isnot [string]) { $said = [datetime]::UtcNow.AddHours(-$said).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    $turn = @(Get-OptionTurn $all $said)
    if (($turn -join ' ') -cne (@($all | Select-Object -Last $case[1]) -join ' ')) { throw "Which networks it asks about with the receipt '$said': $turn" }
}
if (@(Get-OptionTurn @() '').Count) { throw 'It asks about networks that are not there' }

# A server that never gets through all of them in time still says everything, and then it rests.
$many = @(1..10 | ForEach-Object { "10.0.$_.0" })
$receipt = ''
$said = @()
foreach ($i in 1..4) {
    $turn = @(Get-OptionTurn $many $receipt)
    $run = @{ Asked = @{}; Through = @{} }
    foreach ($id in @($turn | Select-Object -First 4)) { $run.Asked[$id] = $run.Through[$id] = @{ id = $id }; $said += $id }
    $receipt = Get-NextReceipt $turn $run $receipt (ConvertTo-UtcText ([datetime]::UtcNow))
}
if (($said -join ' ') -cne ($many -join ' ') -or $receipt -notlike '20*Z') { throw "A slow server said $said, and then $receipt" }

# One that nobody can read counts as none.
$file = [IO.Path]::GetTempFileName()
try {
    [IO.File]::WriteAllText($file, 'something')
    if ((Read-Receipt $file) -cne 'something') { throw 'The receipt' }
    $held = [IO.File]::Open($file, 'Open', 'ReadWrite', 'None')
    try { if ((Read-Receipt $file) -cne '') { throw 'A receipt that somebody holds' } } finally { $held.Dispose() }
} finally { [IO.File]::Delete($file) }
if ((Read-Receipt $file) -cne '') { throw 'A receipt that is not there' }
Write-Output 'All checks passed.'
