# How long a DHCP server takes to say which DNS servers and gateways it gives to 300 networks, and how it says so. Only on a disposable
# GitHub-hosted runner that has the DHCP role. The networks are made up and switched off. It's no test: whatever happens, the job goes on,
# and its summary has the answers.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:PANOPTES_DHCP_INSTALL_TEST -ne '1') { return }
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $PSVersionTable.PSEdition -ne 'Desktop') { throw 'Requires hosted Windows PowerShell.' }

$lines = New-Object 'Collections.Generic.List[string]'
function Add-Answer([string]$question, [string]$answer) {
    $lines.Add("| $question | $($answer -replace '\r?\n', ' ' -replace '\|', '\|') |")
    Write-Host "${question}: $answer"
}
# An answer of its own for each question, so that one that fails doesn't cost the others theirs.
function Add-Question([string]$question, [scriptblock]$ask) {
    try { $answer = [string](& $ask) } catch { $answer = "Failed: $($_.FullyQualifiedErrorId), $($_.CategoryInfo.Category). $($_.Exception.Message)" }
    if (-not $answer) { $answer = 'Nothing, and no error' }
    Add-Answer $question $answer
}
function Measure-Networks([scriptblock]$ask) {
    $count = 0
    $timer = [Diagnostics.Stopwatch]::StartNew()
    foreach ($id in $ids) { $count += @(& $ask $id).Count }
    '{0:n1} s, {1} values' -f $timer.Elapsed.TotalSeconds, $count
}
function ConvertTo-ValueText($values) {
    $(foreach ($one in $values) {
        $own = @(foreach ($name in 'OptionId','PolicyName','UserClass','VendorClass') { if ($one.PSObject.Properties.Name -contains $name) { "$name=$($one.$name)" } else { "no $name" } })
        "[$($own -join ', '), $($one.Value.GetType().Name): $(@($one.Value) -join ' ')]"
    }) -join ' '
}

$ids = @()
try {
    foreach ($binding in @(Get-DhcpServerv4Binding -ErrorAction Stop | Where-Object -FilterScript { $_.BindingState })) {
        Set-DhcpServerv4Binding -InterfaceAlias $binding.InterfaceAlias -BindingState $false -ErrorAction Stop
    }
    # Every network has a gateway, and every third one a DNS server of its own. The others get those of the server.
    Set-DhcpServerv4OptionValue -OptionId 6 -Value '192.0.2.53', '192.0.2.54' -Force -ErrorAction Stop
    $timer = [Diagnostics.Stopwatch]::StartNew()
    foreach ($n in 0..299) {
        if ($timer.Elapsed.TotalSeconds -gt 240) { break }
        $net = '198.{0}.{1}' -f (18 + [Math]::Floor($n / 256)), ($n % 256)
        Add-DhcpServerv4Scope -Name "Made up $n" -StartRange "$net.10" -EndRange "$net.250" -SubnetMask 255.255.255.0 -State InActive -ErrorAction Stop
        Set-DhcpServerv4OptionValue -ScopeId "$net.0" -OptionId 3 -Value "$net.1" -Force -ErrorAction Stop
        if ($n % 3 -eq 0) { Set-DhcpServerv4OptionValue -ScopeId "$net.0" -OptionId 6 -Value "$net.53" -Force -ErrorAction Stop }
        $ids += "$net.0"
    }
    Add-Answer 'Networks, all switched off' ('{0}, made in {1:n0} s' -f $ids.Count, $timer.Elapsed.TotalSeconds)

    # Twice, because the first round can have to load something.
    foreach ($round in 'first', 'second') {
        Add-Question "All options of each network, $round round" { Measure-Networks { param($id) Get-DhcpServerv4OptionValue -ScopeId $id -Brief -ErrorAction Stop } }
    }
    Add-Question 'The same with -All' { Measure-Networks { param($id) Get-DhcpServerv4OptionValue -ScopeId $id -All -Brief -ErrorAction Stop } }
    Add-Question 'The same without -Brief' { Measure-Networks { param($id) Get-DhcpServerv4OptionValue -ScopeId $id -ErrorAction Stop } }
    Add-Question 'For comparison: the leases of each network, none' { Measure-Networks { param($id) Get-DhcpServerv4Lease -ScopeId $id -ErrorAction Stop } }

    # 198.18.0.0 has its own DNS server, 198.18.1.0 hasn't.
    Add-Question 'Options 3 and 6 of a network that has both' { ConvertTo-ValueText @(Get-DhcpServerv4OptionValue -ScopeId 198.18.0.0 -OptionId 3, 6 -Brief -ErrorAction Stop) }
    Add-Question 'Option 6 of a network without one of its own' { ConvertTo-ValueText @(Get-DhcpServerv4OptionValue -ScopeId 198.18.1.0 -OptionId 6 -Brief -ErrorAction Stop) }
    Add-Question 'Options 3 and 6 of that network' { ConvertTo-ValueText @(Get-DhcpServerv4OptionValue -ScopeId 198.18.1.0 -OptionId 3, 6 -Brief -ErrorAction Stop) }
    Add-Question 'All options of that network' { ConvertTo-ValueText @(Get-DhcpServerv4OptionValue -ScopeId 198.18.1.0 -Brief -ErrorAction Stop) }
    Add-Question 'A network that is not there' { ConvertTo-ValueText @(Get-DhcpServerv4OptionValue -ScopeId 203.0.113.0 -Brief -ErrorAction Stop) }
    Add-Question 'All options of the server' { ConvertTo-ValueText @(Get-DhcpServerv4OptionValue -Brief -ErrorAction Stop) }

    # A policy gives some devices others, once for a network and once for the whole server.
    Add-DhcpServerv4Policy -Name 'Made up' -ScopeId 198.18.0.0 -Condition OR -MacAddress EQ, '00005E*' -ErrorAction Stop
    Set-DhcpServerv4OptionValue -ScopeId 198.18.0.0 -PolicyName 'Made up' -OptionId 6 -Value 192.0.2.99 -Force -ErrorAction Stop
    Add-DhcpServerv4Policy -Name 'Everywhere' -Condition OR -MacAddress EQ, '00005E*' -ErrorAction Stop
    Set-DhcpServerv4OptionValue -PolicyName 'Everywhere' -OptionId 6 -Value 192.0.2.98 -Force -ErrorAction Stop
    foreach ($state in 'on', 'off') {
        Add-Question "With a policy that is $state, without -All" { ConvertTo-ValueText @(Get-DhcpServerv4OptionValue -ScopeId 198.18.0.0 -Brief -ErrorAction Stop) }
        Add-Question "With a policy that is $state, with -All" { ConvertTo-ValueText @(Get-DhcpServerv4OptionValue -ScopeId 198.18.0.0 -All -Brief -ErrorAction Stop) }
        Add-Question "With a policy that is $state, the server with -All" { ConvertTo-ValueText @(Get-DhcpServerv4OptionValue -All -Brief -ErrorAction Stop) }
        if ($state -eq 'on') {
            Set-DhcpServerv4Policy -Name 'Made up' -ScopeId 198.18.0.0 -Enabled $false -ErrorAction Stop
            Set-DhcpServerv4Policy -Name 'Everywhere' -Enabled $false -ErrorAction Stop
        }
    }
    Add-Question 'The policies of each network' { Measure-Networks { param($id) Get-DhcpServerv4Policy -ScopeId $id -ErrorAction Stop } }
} catch {
    Add-Answer 'It ended early' "$($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message)"
}
$text = "## What a DHCP server says about its options`n`n| Question | Answer |`n|---|---|`n$($lines -join "`n")`n"
if ($env:GITHUB_STEP_SUMMARY) { [IO.File]::AppendAllText($env:GITHUB_STEP_SUMMARY, $text) }
