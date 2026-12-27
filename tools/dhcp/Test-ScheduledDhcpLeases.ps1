# The real installer, the real task as SYSTEM and a real DHCP server with made-up leases. Only on a disposable GitHub-hosted runner
# that has the DHCP role.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:PANOPTES_DHCP_INSTALL_TEST -ne '1') { return }
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $PSVersionTable.PSEdition -ne 'Desktop') { throw 'Requires hosted Windows PowerShell.' }
. "$PSScriptRoot/PanoptesDhcpLeases.ps1"
$base = Get-SenderFolder
$scheduler = Get-SenderScheduler

function Assert-TestNothing($When) {
    $left = @("$base", "$base.lock", "$base.before", $earlierStore | Where-Object -FilterScript { Test-Path -LiteralPath $_ })
    if (Get-SenderTask $scheduler $base) { $left += 'the task' }
    if ($left) { throw "${When}: there is still $($left -join ', ')" }
}
Assert-TestNothing 'Before the test'

# Only the prompt is simulated. The task has no access to this session.
function Read-Host {
    [CmdletBinding()]
    param([string]$Prompt, [switch]$AsSecureString)
    if (-not $AsSecureString) { throw "Asked for more than the key: $Prompt" }
    $value = [Security.SecureString]::new()
    foreach ($character in $typed.ToCharArray()) { $value.AppendChar($character) }
    $value
}

# The download as Panoptes makes it, with the mark that Windows puts on what comes from a browser.
$download = [IO.Path]::Combine([Environment]::GetFolderPath('UserProfile'), "panoptes-test-$PID")
function New-TestDownload($Url) {
    $folder = "$download/pack/panoptes-leases"
    $null = [IO.Directory]::CreateDirectory($folder)
    foreach ($from in $PSScriptRoot, "$PSScriptRoot/../shared") {
        $list = [regex]::Match([IO.File]::ReadAllText("$from/files.go"), '(?m)^//go:embed (.+)$').Groups[1].Value.Trim() -split ' '
        if ($list.Count -lt 2) { throw 'Cannot read the list of files' }
        foreach ($file in $list) { [IO.File]::Copy("$from/$file", "$folder/$file") }
    }
    [IO.File]::WriteAllText("$folder/address.txt", "$Url`r`n")
    Compress-Archive -Path $folder -DestinationPath "$download/panoptes-leases-dev.zip" -ErrorAction Stop
    Remove-Item -LiteralPath "$download/pack" -Recurse -Force -ErrorAction Stop
    Set-Content -LiteralPath "$download/panoptes-leases-dev.zip" -Stream Zone.Identifier -Value "[ZoneTransfer]", "ZoneId=3" -ErrorAction Stop
}

# Exactly what the page says, in the folder with the download.
function Start-TestInstallation {
    Push-Location -LiteralPath $download -ErrorAction Stop
    try { Unblock-File .\panoptes-leases-dev.zip -ErrorAction Stop; Expand-Archive .\panoptes-leases-dev.zip . -Force -ErrorAction Stop; .\panoptes-leases\Install-PanoptesDhcpLeases.ps1 }
    finally { Pop-Location }
}

# What a list says of a network: what the server leaves out there, and what devices are given, or a dash if it doesn't say.
function Get-TestSaid($Scope) {
    $names = if ($Scope -is [Collections.IDictionary]) { $Scope.Keys } else { $Scope.PSObject.Properties.Name }
    $left = $given = '-'
    if ($names -contains 'excluded') {
        if ($Scope.excluded -isnot [array]) { throw "What it leaves out is no list: $($Scope | ConvertTo-Json -Depth 5 -Compress)" }
        $left = @($Scope.excluded | ForEach-Object -Process { "$($_.from)-$($_.to)" }) -join '+'
    }
    if ($names -contains 'given') {
        $it = $Scope.given
        if ($it.dns -isnot [array] -or $it.gateways -isnot [array] -or $it.some_differ -isnot [bool]) { throw "What devices are given has another form: $($Scope | ConvertTo-Json -Depth 5 -Compress)" }
        $given = "$($it.dns -join '+') $($it.gateways -join '+') $($it.some_differ)"
    }
    "$left | $given"
}

# Runs a task now and looks at the list that it sends. Once a day, it also says what devices are given.
function Assert-TestList($Task, $What, [bool]$Asked = $true) {
    $have = $receiver.Posts().Length
    $null = $Task.Run($null)
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($receiver.Posts().Length -le $have -or $Task.State -in 2,4 -or $Task.GetInstances(0).Count) {
        if ($timer.Elapsed.TotalSeconds -gt 120) { throw "${What}: no list after two minutes, result $($Task.LastTaskResult), refused $($receiver.Refused)" }
        Start-Sleep -Milliseconds 500
    }
    if ($Task.LastTaskResult -ne 0) { throw "${What}: result $($Task.LastTaskResult)" }
    $post = $receiver.Posts()[-1] | ConvertFrom-Json
    if ($post.PSObject.Properties.Name -notcontains 'leases') { throw "${What}: it only sent a check" }
    $leases = (@($post.leases) | Sort-Object -Property ip | ForEach-Object -Process { "$($_.ip) $($_.mac) $($_.name) $($_.state) $($_.network)" }) -join ', '
    if ($leases -cne '192.0.2.10 00-00-5e-00-53-0a pc1.example.org active 192.0.2.0/24, 192.0.2.20 00-00-5e-00-53-0b  reserved_inactive 192.0.2.0/24') { throw "${What}: the leases are $leases" }
    if (@($post.unread).Count) { throw "${What}: could not read $($post.unread)" }
    if ($post.PSObject.Properties.Name -notcontains 'scopes') { throw "${What}: it says nothing about how full the networks are" }
    $scopes = @($post.scopes | Sort-Object -Property network)
    Write-Host "${What}: $($scopes | ConvertTo-Json -Compress)"
    # Windows decides whether an address that is only set aside counts as taken.
    if ($scopes.Count -ne 2 -or $scopes[0].network -ne '192.0.2.0/24' -or $scopes[0].from -ne '192.0.2.10' -or $scopes[0].to -ne '192.0.2.59' -or -not $scopes[0].active -or
        $scopes[0].in_use -notin 1,2 -or $scopes[0].in_use + $scopes[0].free -ne 50 -or $scopes[0].failover -or $scopes[1].network -ne '198.51.100.0/25' -or $scopes[1].active) {
        throw "${What}: the networks are wrong"
    }
    $want = if ($Asked) { ' | 192.0.2.53+192.0.2.54 192.0.2.1 True', '198.51.100.10-198.51.100.19 | 198.51.100.53  False' } else { ' | -', '198.51.100.10-198.51.100.19 | -' }
    for ($i = 0; $i -lt 2; $i++) {
        $said = Get-TestSaid $scopes[$i]
        if ($said -cne $want[$i]) { throw "${What}: of $($scopes[$i].network) it says '$said' instead of '$($want[$i])'" }
    }
}

# What a task does, without when and by whom it was registered.
function Get-TestDefinition($Task) {
    $definition = ([xml]$Task.Xml).Task
    'Triggers','Principals','Settings','Actions' | ForEach-Object -Process { $definition.$_.OuterXml }
}
function Get-TestFiles {
    foreach ($folder in $base, $earlierStore) {
        Get-ChildItem -LiteralPath $folder -Recurse -File -ErrorAction Stop | Where-Object -FilterScript { $_.Name -ne 'last-run.txt' } |
            ForEach-Object -Process { "$($_.FullName) $((Get-FileHash -LiteralPath $_.FullName).Hash)" }
    }
}

# Nobody on the runner's network may get an address from here. It has no such network, and it listens nowhere.
foreach ($binding in @(Get-DhcpServerv4Binding -ErrorAction Stop | Where-Object -FilterScript { $_.BindingState })) {
    Set-DhcpServerv4Binding -InterfaceAlias $binding.InterfaceAlias -BindingState $false -ErrorAction Stop
}
if (@(Get-DhcpServerv4Scope -ErrorAction Stop).Count) { throw 'The runner already gives out addresses.' }
Add-DhcpServerv4Scope -Name 'Test' -StartRange 192.0.2.10 -EndRange 192.0.2.59 -SubnetMask 255.255.255.0 -State Active -ErrorAction Stop
Add-DhcpServerv4Scope -Name 'Off' -StartRange 198.51.100.1 -EndRange 198.51.100.99 -SubnetMask 255.255.255.128 -State InActive -ErrorAction Stop
Add-DhcpServerv4Lease -ScopeId 192.0.2.0 -IPAddress 192.0.2.10 -ClientId '00-00-5e-00-53-0a' -HostName 'pc1.example.org' -LeaseExpiryTime ([datetime]::Now.AddDays(1)) -ErrorAction Stop
Add-DhcpServerv4Reservation -ScopeId 192.0.2.0 -IPAddress 192.0.2.20 -ClientId '00-00-5e-00-53-0b' -Name 'Typed in by somebody' -ErrorAction Stop

# What the reading makes of a server on which nothing is set, and of a network that isn't there: neither ends it.
$tree = [Management.Automation.Language.Parser]::ParseFile("$PSScriptRoot/Send-DhcpLeases.ps1", [ref]$null, [ref]$null)
. ([scriptblock]::Create($tree.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Add-ScopeUse' }, $true).Extent.Text))
. ([scriptblock]::Create($tree.Find({ param($node) $node -is [Management.Automation.Language.AssignmentStatementAst] -and "$($node.Left)" -eq '$readScopeUse' }, $true).Extent.Text))
function Get-TestReading {
    $run = Add-ScopeUse @(@{ id = '192.0.2.0' }, @{ id = '198.51.100.0' }, @{ id = '203.0.113.0' }) 60 @('203.0.113.0', '192.0.2.0', '198.51.100.0')
    if ($run.Through.Count -ne 3) { throw "It only got through $($run.Through.Keys)" }
    @($run.Scopes | ForEach-Object -Process { Get-TestSaid $_ }) -join ', '
}
$bare = Get-TestReading
if ($bare -cne ' |   False,  |   False, - | -') { throw "A server on which nothing is set: $bare" }

# DNS servers for all networks, one network with its own, a gateway, and a policy that gives some devices others. Another one gives nothing.
Set-DhcpServerv4OptionValue -OptionId 6 -Value '192.0.2.53', '192.0.2.54' -Force -ErrorAction Stop
Set-DhcpServerv4OptionValue -ScopeId 192.0.2.0 -OptionId 3 -Value 192.0.2.1 -Force -ErrorAction Stop
Set-DhcpServerv4OptionValue -ScopeId 198.51.100.0 -OptionId 6 -Value 198.51.100.53 -Force -ErrorAction Stop
Add-DhcpServerv4ExclusionRange -ScopeId 198.51.100.0 -StartRange 198.51.100.10 -EndRange 198.51.100.19 -ErrorAction Stop
foreach ($network in '192.0.2.0', '198.51.100.0') { Add-DhcpServerv4Policy -Name 'Phones' -ScopeId $network -Condition OR -MacAddress EQ, '00005E*' -ErrorAction Stop }
Set-DhcpServerv4OptionValue -ScopeId 192.0.2.0 -PolicyName 'Phones' -OptionId 6 -Value 192.0.2.99 -Force -ErrorAction Stop
$said = Get-TestReading
Write-Host "What it reads: $said"
Set-DhcpServerv4Policy -Name 'Phones' -ScopeId 192.0.2.0 -Enabled $false -ErrorAction Stop
$off = Get-TestReading
if ($off -cne ' | 192.0.2.53+192.0.2.54 192.0.2.1 False, 198.51.100.10-198.51.100.19 | 198.51.100.53  False, - | -') { throw "With a policy that is off: $off" }
Set-DhcpServerv4Policy -Name 'Phones' -ScopeId 192.0.2.0 -Enabled $true -ErrorAction Stop

Add-Type -Path "$PSScriptRoot/TestLeaseReceiver.cs" -ErrorAction Stop
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope Process -Force -ErrorAction Stop
$testKey = 'dhcp_' + ('a' * 43)
$store = [Security.Cryptography.X509Certificates.X509Store]::new('Root', 'LocalMachine')
$authority = New-SelfSignedCertificate -Subject 'CN=Panoptes test authority' -KeyUsage CertSign, CRLSign -TextExtension '2.5.29.19={critical}{hex}30030101FF' -CertStoreLocation 'Cert:\LocalMachine\My' -NotAfter ([datetime]::Now.AddHours(1)) -ErrorAction Stop
$certificate = $receiver = $null
try {
    $certificate = New-SelfSignedCertificate -Signer $authority -Subject 'CN=Panoptes test' -TextExtension '2.5.29.17={text}DNS=127.0.0.1&IPAddress=127.0.0.1' -CertStoreLocation 'Cert:\LocalMachine\My' -NotAfter ([datetime]::Now.AddHours(1)) -ErrorAction Stop
    $public = [Security.Cryptography.X509Certificates.X509Certificate2]::new($authority.RawData)
    $receiver = [Panoptes.TestLeaseReceiver]::new($certificate, $testKey)
    $null = [IO.Directory]::CreateDirectory($download)
    $url = "https://127.0.0.1:$($receiver.Port)/api/v1/dhcp-leases"

    # Windows knows the authority. The test of the sign-in sender is about what happens if it doesn't.
    $store.Open('ReadWrite')
    $store.Add($public)

    # Install, update and remove.
    New-TestDownload $url
    $receiver.Refuse = $true
    $typed = $testKey
    $refused = $false
    try { Start-TestInstallation } catch { if ($_.Exception.Message -notlike '*refused the key*') { throw }; $refused = $true }
    if (-not $refused) { throw 'It was installed with a key that nobody knows' }
    Assert-TestNothing 'After a refused key'
    $receiver.Refuse = $false
    Start-TestInstallation
    $check = $receiver.Posts()[0] | ConvertFrom-Json
    if ((@($check.PSObject.Properties.Name | Sort-Object) -join ' ') -cne 'check form' -or -not $check.check) { throw "The first report is $($receiver.Posts()[0])" }
    $task = Get-SenderTask $scheduler $base
    if ($task.Definition.Settings.Priority -ne 8 -or $task.NextRunTime -gt [datetime]::Now.AddMinutes(16)) { throw "Priority $($task.Definition.Settings.Priority), next run $($task.NextRunTime)" }
    Assert-TestList $task 'Installed'
    Assert-TestList $task 'The next list of the day' $false
    $status = & "$download/panoptes-leases/Get-PanoptesDhcpLeases.ps1"
    if (-not $status.Working -or $status.LastError) { throw "The status after a run is $($status | Out-String)" }
    $typed = ''
    Start-TestInstallation
    Assert-TestList (Get-SenderTask $scheduler $base) 'Updated, with the key from before'
    & "$download/panoptes-leases/Remove-PanoptesDhcpLeases.ps1"
    Assert-TestNothing 'After removing it'
    Write-Host 'Installed, updated and removed.'

    # A sender that somebody has scheduled by hand.
    foreach ($folder in $base, $earlierStore) { $null = [IO.Directory]::CreateDirectory($folder) }
    foreach ($name in 'Send-DhcpLeases.ps1','Send-DhcpLeases.before.ps1') { [IO.File]::Copy("$PSScriptRoot/Send-DhcpLeases.ps1", "$base/$name") }
    [IO.File]::WriteAllText("$base/Invoke-DhcpLeases.ps1", @'
param([Parameter(Mandatory)][uri]$Endpoint)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$store = [IO.Path]::Combine([Environment]::GetFolderPath('CommonApplicationData'), 'Panoptes-DHCP')
$key = [Security.SecureString]::new()
foreach ($byte in [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes("$store/key.bin"), $null, 'LocalMachine')) { $key.AppendChar([char]$byte) }
$said = & "$PSScriptRoot/Send-DhcpLeases.ps1" -Endpoint $Endpoint -Key $key
[IO.File]::WriteAllText("$store/last-run.txt", ($said -join ' '))
'@)
    Add-Type -AssemblyName System.Security
    [IO.File]::WriteAllBytes("$earlierStore/key.bin", [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::ASCII.GetBytes($testKey), $null, 'LocalMachine'))
    $null = Register-ScheduledTask -TaskName 'Panoptes DHCP leases' -TaskPath '\' -ErrorAction Stop `
        -Action (New-ScheduledTaskAction -Execute "$PSHOME\powershell.exe" -Argument ('-NoProfile -NonInteractive -File "{0}\Invoke-DhcpLeases.ps1" -Endpoint "{1}"' -f $base, $url)) `
        -Trigger (New-ScheduledTaskTrigger -Once -At ([datetime]::Now.AddHours(1)) -RepetitionInterval ([timespan]::FromMinutes(15))) `
        -Principal (New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest) `
        -Settings (New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit ([timespan]::FromMinutes(12)) -StartWhenAvailable -Priority 8)
    $byHand = $scheduler.GetFolder('\').GetTask('Panoptes DHCP leases')
    Assert-TestList $byHand 'By hand'
    $before = @(Get-TestFiles) + @(Get-TestDefinition $byHand)

    # If the new sender is refused, the one made by hand is back as it was, and it still works.
    $receiver.Refuse = $true
    $refused = $false
    try { Start-TestInstallation } catch { if ($_.Exception.Message -notlike '*refused the key*') { throw }; $refused = $true }
    $receiver.Refuse = $false
    if (-not $refused) { throw 'It took over although it was refused' }
    $byHand = $scheduler.GetFolder('\').GetTask('Panoptes DHCP leases')
    $after = @(Get-TestFiles) + @(Get-TestDefinition $byHand)
    if (Compare-Object -ReferenceObject $before -DifferenceObject $after) { throw "It is not back as it was. Before: $($before -join ' | '). After: $($after -join ' | ')" }
    if (-not $byHand.Enabled) { throw 'The task made by hand is off' }
    Assert-TestList $byHand 'Put back'
    Write-Host 'Put back after a failure.'

    # Taken over, with the key that it had.
    Start-TestInstallation
    if ((Test-Path -LiteralPath $earlierStore) -or (Test-Path -LiteralPath "$base.before") -or (Test-Path -LiteralPath "$base/Invoke-DhcpLeases.ps1")) { throw 'Something of the one made by hand is left' }
    Assert-TestList (Get-SenderTask $scheduler $base) 'Taken over'
    & "$download/panoptes-leases/Remove-PanoptesDhcpLeases.ps1"
    Assert-TestNothing 'After removing the one that was taken over'
    Write-Host 'Taken over, with its key.'
} finally {
    if ($receiver) { $receiver.Dispose() }
    try { $store.Remove($public) } catch { Write-Warning "The root may still be there. $_" } finally { $store.Close() }
    if ([IO.Directory]::Exists($download)) { Remove-Item -LiteralPath $download -Recurse -Force -ErrorAction Stop }
    foreach ($made in $certificate, $authority) {
        if ($made) { Remove-Item -LiteralPath "Cert:\LocalMachine\My\$($made.Thumbprint)" -DeleteKey -Force -ErrorAction Stop }
    }
}
# The job fails unless it sees this.
$env:PANOPTES_DHCP_INSTALL_TEST = 'done'
Write-Output 'Installed, updated, put back, taken over and removed.'
