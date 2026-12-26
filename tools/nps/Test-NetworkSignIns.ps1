#requires -Version 5.1
# Offline checks. Parse the sender and load only its pure XML conversion function.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$errors = $null
$tokens = $null
$tree = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot 'Send-NetworkSignIns.ps1'), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors -join [Environment]::NewLine) }
$function = $tree.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Convert-Event'
}, $true)
. ([scriptblock]::Create($function.Extent.Text))

[xml]$sample = @'
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System><EventID>6272</EventID><EventRecordID>12</EventRecordID><TimeCreated SystemTime="2026-01-01T00:00:00.1234567Z"/></System>
<EventData>
<Data Name="NASPortType">19</Data>
<Data Name="SubjectUserName">anonymous</Data>
<Data Name="SubjectUserSid">S-1-5-21-1-2-3-4</Data>
<Data Name="NASIPv4Address">192.0.2.1</Data>
<Data Name="FullyQualifiedSubjectUserName">EXAMPLE\sam</Data>
<Data Name="CallingStationID">02-00-5E-00-53-01</Data>
</EventData></Event>
'@
$row = Convert-Event $sample.Event
if ($row.Account -ne 'EXAMPLE\sam' -or $row.Port -ne 'Wi-Fi' -or $row.NASAddress -ne '192.0.2.1' -or $row.Number -ne 12) { throw 'Fields' }
if ($row.ContainsKey('CalledStationID')) { throw 'A Wi-Fi without a name' }

# The name of the Wi-Fi goes along as it is. Nothing about it may cost the sign-in.
$station = $sample.CreateElement('Data', $sample.DocumentElement.NamespaceURI)
$station.SetAttribute('Name', 'CalledStationID')
[void]$sample.Event.GetElementsByTagName('EventData')[0].AppendChild($station)
$station.InnerText = '02-00-5E-00-53-10:Example ' + [char]0xe9
if ((Convert-Event $sample.Event).CalledStationID -cne $station.InnerText) { throw 'Name of the Wi-Fi' }
if ((ConvertTo-Json -Compress -InputObject (Convert-Event $sample.Event)) -notmatch '"CalledStationID":"02-00-5E-00-53-10:Example ') { throw 'Name of the Wi-Fi in the post' }
$station.InnerText = '02-00-5E-00-53-10:' + ('a' * 495)
$row = Convert-Event $sample.Event
if ($row.ContainsKey('CalledStationID') -or $row.Account -ne 'EXAMPLE\sam') { throw 'A long name of a Wi-Fi costs the sign-in' }
$station.InnerText = '02-00-5E-00-53-10:Example'
$sample.Event.EventData.Data[0].InnerText = '15'
$row = Convert-Event $sample.Event
if ($row.Port -ne 'Ethernet' -or $row.ContainsKey('CalledStationID')) { throw 'A cable has no Wi-Fi' }
$sample.Event.EventData.Data[0].InnerText = '19'
$sample.Event.System.EventID = '6273'

# A refused person goes along with the reason, and with the name as it was typed.
function Set-Field($name, $value) {
    foreach ($field in $sample.Event.EventData.Data) { if ($field.GetAttribute('Name') -eq $name) { $field.InnerText = $value; return } }
    $field = $sample.CreateElement('Data', $sample.DocumentElement.NamespaceURI)
    $field.SetAttribute('Name', $name)
    $field.InnerText = $value
    [void]$sample.Event.GetElementsByTagName('EventData')[0].AppendChild($field)
}
Set-Field 'SubjectUserName' 'sam'
$row = Convert-Event $sample.Event
if ($row.Event -ne 6273 -or $row.Name -cne 'sam' -or $row.Account -cne 'EXAMPLE\sam' -or $row.SID -ne 'S-1-5-21-1-2-3-4' -or $row.MAC -ne '02-00-5E-00-53-01') { throw 'Refused person' }
if ($row.CalledStationID -ne '02-00-5E-00-53-10:Example' -or $row.Policy -ne '' -or $row.ContainsKey('Host')) { throw 'Where a person was refused' }
if ($row.ContainsKey('Reason')) { throw 'A reason that NPS did not give' }
Set-Field 'ReasonCode' '16'
Set-Field 'NASPort' '12'
$row = Convert-Event $sample.Event
if ($row.Reason -isnot [int] -or $row.Reason -ne 16 -or $row.ContainsKey('NASPort')) { throw 'Reason' }
if ((ConvertTo-Json -Compress -InputObject $row) -notmatch '"Reason":16[,}]') { throw 'Reason in the post' }
Set-Field 'NASPortType' '15'
$row = Convert-Event $sample.Event
if ($row.NASPort -isnot [long] -or $row.NASPort -ne 12 -or $row.ContainsKey('CalledStationID')) { throw 'Port of a switch' }
Set-Field 'NASPortType' '19'
Set-Field 'ReasonCode' '%%16'
Set-Field 'SubjectUserName' ('a' * 513)
$row = Convert-Event $sample.Event
if ($row.Name -ne '' -or $row.MAC -ne '02-00-5E-00-53-01' -or $row.ContainsKey('Reason')) { throw 'An odd name costs the refusal' }
Set-Field 'ReasonCode' '48'
Set-Field 'SubjectUserName' 'host/PC-042.example.net'
$row = Convert-Event $sample.Event
if ($row.Host -ne 'host/PC-042.example.net' -or $row.Reason -ne 48 -or $row.ContainsKey('Name') -or $row.ContainsKey('SID') -or $row.ContainsKey('Account')) { throw 'Refused computer' }

# The policy that NPS went by goes along with a computer's refusal and a person's. A very long name costs only itself.
Set-Field 'NetworkPolicyName' 'Staff on Wi-Fi'
if ((Convert-Event $sample.Event).Policy -cne 'Staff on Wi-Fi') { throw 'Policy of a refused computer' }
Set-Field 'SubjectUserName' 'sam'
if ((Convert-Event $sample.Event).Policy -cne 'Staff on Wi-Fi') { throw 'Policy of a refused person' }
Set-Field 'NetworkPolicyName' ('a' * 513)
$row = Convert-Event $sample.Event
if ($row.Policy -ne '' -or $row.Name -cne 'sam') { throw 'A long name of a policy costs the refusal' }
Set-Field 'NetworkPolicyName' '-'
Set-Field 'SubjectUserName' 'host/PC-042.example.net'

# NPS on Windows Server 2022 writes an account with its domain for one reason and as a path for another. Both go along as they are.
Set-Field 'NASPortType' 'Wireless - IEEE 802.11'
Set-Field 'FullyQualifiedSubjectUserName' 'example.net/Computers/PC-042'
Set-Field 'ReasonCode' '65'
$row = Convert-Event $sample.Event
if ($row.Host -ne 'host/PC-042.example.net' -or $row.Port -ne 'Wi-Fi' -or $row.Reason -ne 65 -or $row.ContainsKey('Account')) { throw 'Refused computer by its path' }
Set-Field 'SubjectUserName' 'sam'
Set-Field 'FullyQualifiedSubjectUserName' 'example.net/People/Sam Example'
$row = Convert-Event $sample.Event
if ($row.Account -cne 'example.net/People/Sam Example' -or $row.Name -cne 'sam' -or $row.ContainsKey('NASPort')) { throw 'Refused person by a path' }
Set-Field 'SubjectUserName' 'host/PC-042.example.net'
Set-Field 'FullyQualifiedSubjectUserName' 'EXAMPLE\PC-042$'
$sample.Event.EventData.Data[0].InnerText = '5'
if (Convert-Event $sample.Event) { throw 'Virtual port' }

# A hostile value in one event must not prevent reading the next event.
foreach ($name in 'Convert-SecurityXml','Get-LogGap') {
    $node = $tree.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
    if (-not $node) { throw "Missing $name" }
    . ([scriptblock]::Create($node.Extent.Text))
}
$xml = $sample.OuterXml.Replace('>5<', '>15<')
$dirty = $xml.Replace('PC-042', ('PC&#x0;-' + [char]1 + '042'))
if ((Convert-SecurityXml $dirty 12 '2026-01-01T00:00:00Z').Host -ne 'host/PC-042.example.net') { throw 'Illegal characters' }
$bad = Convert-SecurityXml '<Event>' 13 '2026-01-01T00:00:00Z'
if ($bad.Count -ne 2 -or $bad.Number -ne 13) { throw 'Malformed event' }
if ((Convert-SecurityXml $xml 14 '2026-01-01T00:00:00Z').Host -ne 'host/PC-042.example.net') { throw 'Next event' }
$now = [datetime]::UtcNow
$gap = Get-LogGap 500 $now.AddHours(1) 1 40 $now.AddMinutes(-5) $now
if ([datetime]$gap.Since -gt [datetime]$gap.Until -or [datetime]$gap.Until -gt $now) { throw 'Clock rollback' }
if (Get-LogGap 30 $now.AddMinutes(-1) 10 40 $now.AddMinutes(-5) $now) { throw 'False gap' }
if (-not (Get-LogGap 20 $now.AddHours(-2) 21 44 $now.AddHours(-1) $now)) { throw 'Overwritten' }
$originalText = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Send-NetworkSignIns.ps1'))
    if ($originalText -match 'wevtutil.exe' -or $originalText.IndexOf('Read-Host') -gt $originalText.IndexOf('Stopwatch]::StartNew')) { throw 'Reader lifetime' }
$sample.Event.EventData.Data[0].InnerText = 'Sans fil - IEEE 802.11'
$sample.Event.System.EventID = '6272'
$row = Convert-Event $sample.Event
if ($row.Computer -or -not $row.HostSyntax) { throw 'Host syntax is not computer proof' }
$sample.Event.EventData.Data[1].InnerText = 'PC-042$'
if (-not (Convert-Event $sample.Event).Computer) { throw 'Missing computer flag' }
foreach ($required in 'FileShare]::None', 'MainModule.FileName', '-bor [Net.SecurityProtocolType]::Tls12', 'NullString]::Value, $true', 'TrimStart([char]0xfeff)', 'ServerCertificateCustomValidationCallback') {
    if (-not $originalText.Contains($required)) { throw "Missing $required" }
}

# An unknown certificate is not the same as an address that does not answer.
$function = $tree.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Test-Untrusted' }, $true)
. ([scriptblock]::Create($function.Extent.Text))
$below = [Security.Authentication.AuthenticationException]::new('certificate')
foreach ($case in @(
    @($true, [Net.WebException]::new('x', $below, [Net.WebExceptionStatus]::TrustFailure, $null)), @($false, [Net.WebException]::new('x', $below, [Net.WebExceptionStatus]::SendFailure, $null)),
    @($false, [Net.WebException]::new('x', [Net.WebExceptionStatus]::ConnectFailure)), @($true, $below), @($false, [IO.IOException]::new('x'))
)) {
    if ((Test-Untrusted ([pscustomobject]@{ Exception = [Exception]::new('request', $case[1]) })) -ne $case[0]) { throw "Trust in $($case[1].GetType().Name)" }
}

# PowerShell hands a bare -1 to a command as text. Windows PowerShell 5.1 sorts that by the digit, so '-1' is not below 1 there.
foreach ($file in Get-ChildItem -Path "$PSScriptRoot/../*/*.ps1" -File) {
    $script = [Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
    foreach ($command in $script.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] }, $true)) {
        foreach ($part in $command.CommandElements) {
            if ($part -is [Management.Automation.Language.StringConstantExpressionAst] -and $part.StringConstantType -eq 'BareWord' -and $part.Value -match '^-[0-9.]') {
                throw "$($file.Name):$($part.Extent.StartLineNumber) hands over $($part.Value) as text. Put it in parentheses"
            }
        }
    }
}

# Bare Windows PowerShell 5.1. Keep the set of explicit dependencies small.
foreach ($assembly in 'System.Net.Http','System.Runtime.Serialization') {
    if (-not $originalText.Contains("Add-Type -AssemblyName $assembly")) { throw "Missing $assembly" }
}
$types = $tree.FindAll({ param($node) $node -is [Management.Automation.Language.TypeExpressionAst] -or $node -is [Management.Automation.Language.TypeConstraintAst] }, $true)
$allowed = @(
    'bool','char','datetime','int','long','object','object[]','string','switch','type','uri','void','xml','regex','Console','Convert','DateTimeKind','Math','TimeSpan',
    'ComponentModel.Win32Exception','Diagnostics.Eventing.Reader.EventLogException','Diagnostics.Eventing.Reader.EventBookmark','Diagnostics.Eventing.Reader.EventLogQuery','Diagnostics.Eventing.Reader.EventLogReader','Diagnostics.Eventing.Reader.PathType',
    'Diagnostics.Process','Diagnostics.Stopwatch','IO.File','IO.FileAccess','IO.FileMode','IO.FileShare','IO.IOException','IO.MemoryStream','IO.Path',
    'Net.Http.Headers.AuthenticationHeaderValue','Net.Http.HttpClientHandler','Net.Http.HttpClient','Net.Http.StringContent','Net.NetworkCredential',
    'Net.WebException','Security.Authentication.AuthenticationException','Net.SecurityProtocolType','Net.ServicePointManager','Runtime.Serialization.DataContractSerializer','Security.SecureString','SignInAuthority','Panoptes.OwnRoot','Security.Cryptography.X509Certificates.X509Certificate2',
    'System.Management.Automation.Language.NullString','Text.Encoding','Collections.Generic.List[object]'
)
foreach ($type in $types) {
    if ($type.TypeName.FullName -notin $allowed) { throw "Check the assembly for $($type.TypeName.FullName) on 5.1" }
}
if (-not $originalText.Contains('*[System[(EventID=6272 or EventID=6273)]]')) { throw 'Unfiltered Security reader' }

# Aliases win over functions in Windows PowerShell. Check both the host's
# aliases and common 5.1 aliases missing from PowerShell on Linux.
$aliases = @('rd','ri','sc','sp','si','rp','rm','rmdir','del','dir','ls','cat','curl','wget','where','sort','sleep','echo','help') + @(Get-Alias | Select-Object -ExpandProperty Name)
$functions = $tree.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)
foreach ($definition in $functions) {
    if ($definition.Name -in $aliases -or $definition.Name -notmatch '^[A-Za-z]+-[A-Za-z]+$') { throw "Unsafe function name $($definition.Name)" }
}
# Windows PowerShell 5.1 serializes AutomationNull (from a bare `return`) as {}
# in ConvertTo-Json instead of null. Reject bare `return` in any function whose
# result is assigned, compared, or flows through another assigned function.
$byName = @{}
foreach ($definition in $functions) { $byName[$definition.Name] = $definition }
$valued = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($assign in $tree.FindAll({ param($node) $node -is [Management.Automation.Language.AssignmentStatementAst] }, $true)) {
    foreach ($cmd in $assign.Right.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] }, $true)) {
        $called = $cmd.GetCommandName()
        if ($called -and $byName.ContainsKey($called)) { [void]$valued.Add($called) }
    }
}
foreach ($bin in $tree.FindAll({ param($node) $node -is [Management.Automation.Language.BinaryExpressionAst] }, $true)) {
    foreach ($cmd in $bin.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] }, $true)) {
        $called = $cmd.GetCommandName()
        if ($called -and $byName.ContainsKey($called)) { [void]$valued.Add($called) }
    }
}
$changed = $true
while ($changed) {
    $changed = $false
    foreach ($fnName in @($valued)) {
        foreach ($cmd in $byName[$fnName].Body.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] }, $true)) {
            $called = $cmd.GetCommandName()
            if ($called -and $byName.ContainsKey($called) -and $valued.Add($called)) { $changed = $true }
        }
    }
}
foreach ($fnName in $valued) {
    foreach ($ret in $byName[$fnName].Body.FindAll({ param($node) $node -is [Management.Automation.Language.ReturnStatementAst] }, $true)) {
        if ($null -eq $ret.Pipeline) { throw "Bare return in $fnName serializes as {} on Windows PowerShell 5.1; use return `$null" }
    }
}
if ($tree.EndBlock.Statements[0].Extent.Text -ne '$ErrorActionPreference = ''Stop''') { throw 'Stop on the first error' }
if (-not $originalText.Contains('[IO.Path]::GetPathRoot($state)')) { throw 'Reject a drive root as the bookmark directory' }
