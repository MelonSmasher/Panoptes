#requires -Version 5.1
# Offline checks, with made-up leases. Only the loopback receiver below gets any posts.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$errors = $null
$tokens = $null
$file = Join-Path $PSScriptRoot 'Send-DhcpLeases.ps1'
$tree = [Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors -join [Environment]::NewLine) }

# It calls nothing but these. Whoever adds a command has to think about it here.
$allowed = 'Get-DhcpServerv4Scope', 'Get-DhcpServerv4Lease', 'New-Object', 'Add-Type', 'ConvertTo-Json', 'ConvertFrom-Json',
    'Read-Host', 'Write-Output', 'Set-StrictMode', 'Start-Sleep', 'ForEach-Object', 'Get-DhcpServerv4ScopeStatistics', 'Get-DhcpServerv4Failover',
    'Get-DhcpServerv4ExclusionRange', 'Get-DhcpServerv4OptionValue', 'Get-DhcpServerv4Policy'
$own = @($tree.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] }, $true))
foreach ($function in $own) {
    if ($function.Name -notmatch '^[A-Z][a-z]+-[A-Z][A-Za-z0-9]{4,}$') { throw "A short name: $($function.Name)" }
    if (Get-Alias -Name $function.Name -ErrorAction SilentlyContinue) { throw "An alias has the name $($function.Name)" }
}
foreach ($command in $tree.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] }, $true)) {
    $name = $command.GetCommandName()
    if ($null -eq $name) { throw "A command without a fixed name: $($command.Extent.Text)" }
    if ($name -cnotin $allowed -and $name -cnotin $own.Name) { throw "It calls $name" }
    # Windows can write into its log what a command is called with. Only the question for the key may know its variable.
    foreach ($variable in $command.FindAll({ param($node) $node -is [Management.Automation.Language.VariableExpressionAst] }, $true)) {
        if ($variable.VariablePath.UserPath -in 'Key', 'secret') { throw "$name gets the key" }
    }
}
foreach ($function in $own) { . ([scriptblock]::Create($function.Extent.Text)) }

$script:asked = @()
function Get-DhcpServerv4Scope {
    [CmdletBinding()] param()
    $script:asked += 'scopes'
    [pscustomobject]@{ ScopeId = [Net.IPAddress]'192.0.2.0'; SubnetMask = [Net.IPAddress]'255.255.255.0'; StartRange = [Net.IPAddress]'192.0.2.10'; EndRange = [Net.IPAddress]'192.0.2.250'; State = 'Active'; Name = 'secret'; Description = 'secret' }
    [pscustomobject]@{ ScopeId = [Net.IPAddress]'198.51.100.0'; SubnetMask = [Net.IPAddress]'255.255.255.192'; StartRange = [Net.IPAddress]'198.51.100.1'; EndRange = [Net.IPAddress]'198.51.100.62'; State = 'Active'; Name = 'secret'; Description = 'secret' }
    [pscustomobject]@{ ScopeId = [Net.IPAddress]'203.0.113.0'; SubnetMask = [Net.IPAddress]'255.255.255.128'; StartRange = [Net.IPAddress]'203.0.113.1'; EndRange = [Net.IPAddress]'203.0.113.126'; State = 'InActive'; Name = 'secret'; Description = 'secret' }
}
function New-MadeUpLease($address, $client, $name, $state, $until) {
    return [pscustomobject]@{ IPAddress = [Net.IPAddress]$address; ClientId = $client; HostName = $name; AddressState = $state; LeaseExpiryTime = $until; Description = 'secret'; PolicyName = 'secret' }
}
$until = [datetime]::new(2026, 12, 25, 12, 0, 0, [DateTimeKind]::Utc).ToLocalTime()
function Get-DhcpServerv4Lease {
    [CmdletBinding()] param([Parameter(Mandatory)]$ScopeId)
    $script:asked += "leases of $ScopeId"
    if ("$ScopeId" -eq '203.0.113.0') {
        New-MadeUpLease '203.0.113.5' '00-00-5e-00-53-0d' 'partial' 'Active' $until
        Write-Error 'Access denied'
        return
    }
    if ("$ScopeId" -ne '192.0.2.0') { return }
    New-MadeUpLease '192.0.2.5' '00-00-5e-00-53-0a' 'pc1.example.org' 'Active' $until
    New-MadeUpLease '192.0.2.6' '00-00-5e-00-53-0b' 'printer' 'ActiveReservation' $null
    New-MadeUpLease '192.0.2.7' '00-00-5e-00-53-0c' 'Typed in by somebody' 'InactiveReservation' $null
    New-MadeUpLease '192.0.2.8' '' 'BAD_ADDRESS' 'Declined' $until
    New-MadeUpLease '192.0.2.9' '00-00-5e-00-53-0e' 'gone' 'Expired' $until
    New-MadeUpLease '192.0.2.10' '00-00-5e-00-53-0f' $null 'Active' $until
}

# A module can write an error and continue unless the caller explicitly stops it.
$ErrorActionPreference = 'Continue'
try { $list = Read-DhcpLeaseList } finally { $ErrorActionPreference = 'Stop' }
if ((@($list.Scopes | ForEach-Object { "$($_.id) $($_.network) $($_.from) $($_.to) $($_.active)" }) -join ', ') -cne
    '192.0.2.0 192.0.2.0/24 192.0.2.10 192.0.2.250 True, 198.51.100.0 198.51.100.0/26 198.51.100.1 198.51.100.62 True, 203.0.113.0 203.0.113.0/25 203.0.113.1 203.0.113.126 False') { throw 'The networks' }
if (($script:asked -join ', ') -ne 'scopes, leases of 192.0.2.0, leases of 198.51.100.0, leases of 203.0.113.0') { throw "It asked for $($script:asked -join ', ')" }
if ($list.Networks -ne 3 -or ($list.Unread -join ' ') -ne '203.0.113.0/25') { throw "It couldn't read $($list.Unread -join ' ')" }

function Read-Packed($packed) {
    $reader = New-Object IO.StreamReader((New-Object IO.Compression.GZipStream((New-Object IO.MemoryStream(, $packed)), [IO.Compression.CompressionMode]::Decompress)))
    return $reader.ReadToEnd()
}
$posts = New-PostList $list '2026-12-25T08:00:00Z' 5000
if ($posts.Length -ne 1) { throw "$($posts.Length) posts" }
$text = Read-Packed (ConvertTo-PackedJson $posts[0])
if ($text -match '203\.0\.113\.5|partial') { throw 'A lease from an unread network reached the post' }
if ($text -match 'secret|Typed in|BAD_ADDRESS|gone') { throw "Something is sent that shouldn't be: $text" }
if ($text -notmatch '"unread":\["203.0.113.0/25"\]') { throw "The network that couldn't be read isn't named: $text" }
if ($text -notmatch '"until":"2026-12-25T12:00:00Z"') { throw "The time: $text" }
$post = ConvertFrom-Json $text
$leases = @($post.leases)
if ($post.form -ne 1 -or $post.part -ne 1 -or $post.parts -ne 1 -or -not $post.snapshot -or $leases.Count -ne 4) { throw "The post: $text" }
if (($leases.state -join ' ') -ne 'active reserved_active reserved_inactive active') { throw "States: $($leases.state -join ' ')" }
if ($leases[0].name -ne 'pc1.example.org' -or $leases[0].network -ne '192.0.2.0/24' -or $leases[2].name -ne '' -or $leases[3].name -ne '') { throw "Names: $text" }
if ($null -ne $leases[1].until) { throw 'A reservation without an end' }
foreach ($lease in $leases) {
    $fields = (@($lease.PSObject.Properties.Name) | Sort-Object) -join ' '
    if ($fields -ne 'ip mac name network state until') { throw "Fields: $fields" }
}

# In parts, nothing is lost and nothing comes twice. A part with one lease, or none that couldn't be read, still has lists.
$posts = New-PostList $list '2026-12-25T08:00:00Z' 3
if (($posts[0].unread -join ' ') -ne '203.0.113.0/25' -or $posts[1].unread.Length -ne 0) { throw 'Unread networks must come once' }
if ($posts.Length -ne 2 -or $posts[0].snapshot -ne $posts[1].snapshot -or $posts[1].part -ne 2 -or $posts[1].parts -ne 2) { throw 'Parts' }
$addresses = @($posts | ForEach-Object { $_.leases } | ForEach-Object { $_.ip }) -join ' '
if ($addresses -ne '192.0.2.5 192.0.2.6 192.0.2.7 192.0.2.10') { throw "Addresses: $addresses" }
$text = Read-Packed (ConvertTo-PackedJson $posts[1])
if ($text -notmatch '"leases":\[\{' -or $text -notmatch '"unread":\[\]') { throw "Lists: $text" }

# If nothing can be read, nothing is sent.
function Get-DhcpServerv4Lease { [CmdletBinding()] param($ScopeId) Write-Error 'Access denied' }
$stopped = $false
$ErrorActionPreference = 'Continue'
try { $null = Read-DhcpLeaseList } catch { $stopped = $true } finally { $ErrorActionPreference = 'Stop' }
if (-not $stopped) { throw 'It went on without a single network' }

function Get-DhcpServerv4Scope {
    [CmdletBinding()] param()
    [pscustomobject]@{ ScopeId = '192.0.2.0'; SubnetMask = '255.255.255.0'; StartRange = '192.0.2.10'; EndRange = '192.0.2.250'; State = 'Active' }
    Write-Error 'Scope list incomplete'
}
$stopped = $false
$ErrorActionPreference = 'Continue'
try { $null = Read-DhcpLeaseList } catch { $stopped = $_.Exception.Message -match 'Scope list incomplete' } finally { $ErrorActionPreference = 'Stop' }
if (-not $stopped) { throw 'It used an incomplete list of scopes' }

# Whoever starts it over SSH can lose the connection, and the process stays. So it ends itself: while a command hangs, and while
# it waits for a key. The input stays open here, as if somebody were still there.
function Start-Reader($before, $arguments, $after) {
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    $code = "$before; & '$file' -Endpoint 'https://inventory.example.net/api/v1/dhcp-leases' $arguments; $after"
    $start.Arguments = '-NoProfile -EncodedCommand ' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
    $start.UseShellExecute = $false
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $process = [Diagnostics.Process]::Start($start)
    $output = $process.StandardOutput.ReadToEndAsync()
    $itself = $process.WaitForExit(20000)
    $timer.Stop()
    if (-not $itself) { $process.Kill(); $process.WaitForExit() }
    return @{ Itself = $itself; Code = $process.ExitCode; Output = $output.Result; ElapsedMs = $timer.ElapsedMilliseconds }
}
function Assert-WatchdogExit($reader, $during) {
    if (-not $reader.Itself) {
        throw "Parent timeout while $during. The parent killed the reader after $($reader.ElapsedMs) ms (exit code after kill $($reader.Code))."
    }
    if ($reader.Code -eq 0) {
        throw "Unexpected success while $during. The reader exited with code 0 after $($reader.ElapsedMs) ms."
    }
}
$scope = "function Get-DhcpServerv4Scope { [pscustomobject]@{ ScopeId = '192.0.2.0'; SubnetMask = '255.255.255.0'; StartRange = '192.0.2.10'; EndRange = '192.0.2.250'; State = 'Active' } }"
$hangs = Start-Reader "$scope; function Get-DhcpServerv4Lease { param(`$ScopeId) [Threading.Thread]::Sleep(60000) }" '-CountOnly -MostSeconds 3' ''
Assert-WatchdogExit $hangs 'a DHCP command was blocked'
$asks = Start-Reader "$scope; function Get-DhcpServerv4Lease { param(`$ScopeId) }" '-MostSeconds 3' ''
Assert-WatchdogExit $asks 'waiting for a key'
if ($asks.Output -notmatch '0 leases in 1 networks') {
    throw "The reader did not report the empty lease count before the key prompt (exit code $($asks.Code) after $($asks.ElapsedMs) ms)."
}
# Once it's done, the limit is over, too. Otherwise it would end the window of whoever has run it.
$done = Start-Reader "$scope; function Get-DhcpServerv4Lease { param(`$ScopeId) }" '-CountOnly -MostSeconds 3' "[Threading.Thread]::Sleep(5000); 'still here'"
if ($done.Code -ne 0 -or $done.Output -notmatch 'still here') { throw "It ended the session that ran it: $($done.Code)" }

# The whole way, to a server on this computer. Only for this, the script may send without HTTPS, and waits a second.
if ((Get-RetryDelay 503 1) -ne 5 -or (Get-RetryDelay 429 2) -ne 30 -or (Get-RetryDelay 503 3) -ne 0 -or (Get-RetryDelay 401 1) -ne 0) { throw 'How long it waits' }
$source = [IO.File]::ReadAllText($file)
foreach ($change in @(("-ne 'https'", "-ne 'http'"), ('{ return 5 }', '{ return 1 }'), ('{ return 30 }', '{ return 1 }'), ('$list.Scopes 20 $ask', '$list.Scopes 3 $ask'))) {
    if (-not $source.Contains($change[0])) { throw "The script has no $($change[0])" }
    $source = $source.Replace($change[0], $change[1])
}
$folder = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
$null = [IO.Directory]::CreateDirectory($folder)
$copy = Join-Path $folder 'Send-DhcpLeases.ps1'
[IO.File]::WriteAllText($copy, $source)
$address = 'http://127.0.0.1:18924/'
$listener = [Net.HttpListener]::new()
$listener.Prefixes.Add($address)
$listener.Start()
# Runs the script against a list of answers, and returns how it ended and what came.
function Test-Upload([int]$count, [int[]]$answers, [string]$Mode = '', [string]$Reply = '{"accepted":true}', [string]$Module = '') {
    $scheduled = $Mode -ne ''
    $options = $prefix = ''
    # Somebody's own window goes on after the script. With a blocked command, it wouldn't end by itself.
    $after = if ($Module) { "; Write-Output 'The window is still there.'; [Environment]::Exit(0)" } else { '' }
    $denied = ''
    if ($scheduled) {
        $options = "-Scheduled -StateDirectory '$folder'"
        if ($Mode -in 'check','denied') { $options += ' -CheckOnly' }
        if ($Mode -eq 'denied') { $denied = "if (`$ScopeId -eq '192.0.2.0') { throw 'Denied' }; " }
        $prefix = '$status = '
        $after = '; if ($status -isnot [int]) { throw "Invalid result: $status" }; Write-Output "Result=$status"'
        [IO.File]::Delete("$folder/last-send")
    }
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    $code = "function Get-DhcpServerv4Scope {
            if ('$Mode' -and [Diagnostics.Process]::GetCurrentProcess().PriorityClass -ne 'BelowNormal') { throw 'Wrong process priority' }
            [pscustomobject]@{ ScopeId = '10.0.0.0'; SubnetMask = '255.255.0.0'; StartRange = '10.0.0.1'; EndRange = '10.0.255.254'; State = 'Active' }
            if ('$Mode' -eq 'denied') { [pscustomobject]@{ ScopeId = '192.0.2.0'; SubnetMask = '255.255.255.0'; StartRange = '192.0.2.10'; EndRange = '192.0.2.250'; State = 'Active' } }
        }
        function Get-DhcpServerv4Lease { param(`$ScopeId) $denied foreach (`$n in 1..$count) { [pscustomobject]@{ IPAddress = '10.0.' + [int][Math]::Floor(`$n / 256) + '.' + (`$n % 256); ClientId = '00-00-5e-00-53-0a'; HostName = 'pc'; AddressState = 'Active'; LeaseExpiryTime = `$null } } }
        $prefix& '$copy' $options -Endpoint '$address' -Key (ConvertTo-SecureString 'dhcp_example' -AsPlainText -Force) -MostSeconds 60$after"
    $start.Arguments = '-NoProfile -NonInteractive -EncodedCommand ' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    # Commands that run beside the script are only found in a module.
    if ($Module) { $start.EnvironmentVariables['PSModulePath'] = $Module + [IO.Path]::PathSeparator + $env:PSModulePath }
    $process = [Diagnostics.Process]::Start($start)
    $output = $process.StandardOutput.ReadToEndAsync()
    $errors = $process.StandardError.ReadToEndAsync()
    $came = @()
    foreach ($answer in $answers) {
        $waiting = $listener.GetContextAsync()
        while (-not $waiting.Wait(200)) { if ($process.HasExited) { throw "It ended after $($came.Count) posts: $($errors.Result)" } }
        $context = $waiting.Result
        $body = New-Object IO.MemoryStream
        $context.Request.InputStream.CopyTo($body)
        $came += @{ Key = $context.Request.Headers['Authorization']; Kind = $context.Request.ContentType; Packed = $context.Request.Headers['Content-Encoding']
            Way = $context.Request.HttpMethod; Post = ConvertFrom-Json (Read-Packed $body.ToArray()) }
        $context.Response.StatusCode = $answer
        if ($answer -eq 302) { $context.Response.RedirectLocation = $address + 'elsewhere' }
        $bytes = [Text.Encoding]::UTF8.GetBytes($Reply)
        $context.Response.Close($bytes, $false)
    }
    $extra = $listener.GetContextAsync()
    if (-not $process.WaitForExit(30000)) { $process.Kill(); throw 'It goes on' }
    if ($extra.IsCompleted) { throw "It sends more than $($answers.Count) times" }
    $listener.Stop(); $listener.Start() # nobody waits for the extra one any more
    $code = $process.ExitCode
    if ($scheduled -and -not $Module) {
        if ($code -ne 0 -or $output.Result.Trim() -notmatch '^Result=([0-9]+)$') { throw "No task result: $($errors.Result)" }
        $code = [int]$Matches[1]
    }
    return @{ Code = $code; Output = $output.Result; Errors = $errors.Result; Came = $came }
}
try {
    $run = Test-Upload 2 @() 'denied'
    if ($run.Code -ne 10 -or [IO.File]::Exists("$folder/last-send")) { throw "Failed scope read: $($run.Code), $($run.Errors)" }
    $lock = [IO.File]::Open("$folder/sender.lock", 'OpenOrCreate', 'ReadWrite', 'None')
    try {
        if ((Test-Upload 1 @() 'scheduled').Code -ne 13) { throw 'An overlapping task was allowed to run.' }
    } finally { $lock.Dispose() }
    $run = Test-Upload 5001 @(200) 'check'
    if ($run.Code -ne 0 -or -not [IO.File]::Exists("$folder/last-send")) { throw "Read check: $($run.Code), $($run.Errors)" }
    $check = $run.Came[0].Post
    if ((@($check.PSObject.Properties.Name | Sort-Object) -join ' ') -cne 'check form' -or $check.check -ne $true -or $check.form -ne 1) {
        throw 'The check sent data from the DHCP server.'
    }
    foreach ($answer in '', '{"accepted":false}', '{"accepted":"true"}') {
        $run = Test-Upload 2 @(200) 'scheduled' $answer
        if ($run.Code -ne 14 -or [IO.File]::Exists("$folder/last-send")) { throw "Unconfirmed: $($run.Code)" }
    }
    $run = Test-Upload 5001 @(200, 401) 'scheduled'
    if ($run.Code -ne 401 -or [IO.File]::Exists("$folder/last-send")) { throw "Last part refused: $($run.Code)" }
    $run = Test-Upload 5001 @(200, 200) 'scheduled'
    if ($run.Code -ne 0 -or -not [IO.File]::Exists("$folder/last-send") -or $run.Came[1].Post.leases.Count -ne 1) {
        throw "Scheduled list: $($run.Code), $($run.Errors)"
    }
    # A command of the server blocks, and nothing can stop it. The list goes out, and then nothing of it is left: neither the process, which
    # says how it went, nor the lock. In somebody's own window, it only says so. This waits for the process, so it would see one that goes on.
    $blocking = Join-Path $folder 'modules'
    $null = [IO.Directory]::CreateDirectory("$blocking/DhcpServer")
    [IO.File]::WriteAllText("$blocking/DhcpServer/DhcpServer.psm1", 'function Get-DhcpServerv4ScopeStatistics { [CmdletBinding()] param($ScopeId, [switch]$Failover) $null = [Threading.ManualResetEvent]::new($false).WaitOne() }')
    foreach ($case in @(@{ Answers = , 200; Code = 0 }, @{ Answers = , 401; Code = 401 })) {
        [IO.File]::Delete("$folder/last-error")
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $run = Test-Upload 2 $case.Answers 'scheduled' '{"accepted":true}' $blocking
        # Outside Windows, a code has only 8 bits.
        if ($run.Code -ne $case.Code -and $run.Code -ne $case.Code % 256) { throw "A blocked command: $($run.Code) instead of $($case.Code), $($run.Errors)" }
        if ($run.Output -match 'Result=') { throw 'It went on although a command was blocked' }
        if ($timer.Elapsed.TotalSeconds -gt 30) { throw "A blocked command held it up for $($timer.Elapsed.TotalSeconds) s" }
        if ([IO.File]::Exists("$folder/last-send") -ne ($case.Code -eq 0)) { throw 'The receipt of a list with a blocked command' }
        if ($case.Code -and [BitConverter]::ToInt32([IO.File]::ReadAllBytes("$folder/last-error"), 0) -ne $case.Code) { throw 'What the task says about its error' }
        [IO.File]::Open("$folder/sender.lock", 'OpenOrCreate', 'ReadWrite', 'None').Dispose()
    }
    $run = Test-Upload 2 @(200) '' '{"accepted":true}' $blocking
    if ($run.Output -notmatch 'Each part was accepted\.\s+A command of the DHCP server is still running\.\s+The window is still there\.') { throw "By hand, with a blocked command: $($run.Output) $($run.Errors)" }

    $run = Test-Upload 5001 @(200, 503, 200)
    if ($run.Code -ne 0 -or $run.Output -notmatch 'Each part was accepted\.') { throw "It didn't get through: $($run.Errors)" }
    foreach ($one in $run.Came) {
        if ($one.Key -cne 'Bearer dhcp_example' -or $one.Kind -ne 'application/json' -or $one.Packed -ne 'gzip' -or $one.Way -ne 'POST') { throw "Headers: $($one.Key), $($one.Kind), $($one.Packed), $($one.Way)" }
    }
    if ((@($run.Came | ForEach-Object { "$($_.Post.part)/$($_.Post.parts):$(@($_.Post.leases).Count)" }) -join ' ') -ne '1/2:5000 2/2:1 2/2:1') { throw 'Which parts came' }
    foreach ($case in @(@{ Answers = 429, 429, 429 }, @{ Answers = , 401 }, @{ Answers = , 302 })) {
        $run = Test-Upload 5001 $case.Answers
        if ($run.Code -eq 0 -or $run.Output -match 'Each part was accepted\.' -or $run.Errors -notmatch "answered $($case.Answers[0]) to part 1 of 2") { throw "After $($case.Answers -join ', '): exit $($run.Code), $($run.Errors)" }
        if ("$($run.Output) $($run.Errors)" -match 'dhcp_example') { throw 'It shows the key' }
    }
} finally {
    $listener.Close()
    [IO.Directory]::Delete($folder, $true)
}
Write-Output 'All checks passed.'
