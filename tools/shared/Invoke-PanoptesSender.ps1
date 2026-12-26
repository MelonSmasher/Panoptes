#requires -Version 5.1
# The scheduled action. Pass the key in memory to the sender, never as an argument to a process.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$state = [IO.Path]::Combine([IO.Path]::GetDirectoryName($PSScriptRoot), 'state')
$address = [IO.File]::ReadAllText("$PSScriptRoot/endpoint.txt")
$checking = $false
# The installer's test: an identifier, and whether the task was enabled before.
try { $marker = [IO.File]::ReadAllText("$PSScriptRoot/checking") } catch [IO.FileNotFoundException] { $marker = $null }
if ($null -ne $marker) {
    $attempt, $before = $marker -split ' '
    # The installer keeps this name for as long as this very test runs. Windows drops it if the installer dies.
    $live = $null
    if ($attempt -and [Threading.Mutex]::TryOpenExisting("Global\Panoptes-sender-$attempt", [ref]$live)) {
        $live.Dispose()
        $checking = $true
    }
    $receipt = "$state/confirmation"
    $confirmed = $attempt -and [IO.File]::Exists($receipt) -and [IO.File]::ReadAllText($receipt) -ceq $attempt
    # Nothing is sent after an abandoned test that Panoptes never confirmed, or of a task that somebody had disabled.
    if (-not $checking -and ($before -cne 'enabled' -or -not $confirmed)) {
        [IO.File]::WriteAllBytes("$state/last-error", [BitConverter]::GetBytes(15))
        exit 15
    }
}
$key = [Security.SecureString]::new()
$result = 12
try {
    Add-Type -AssemblyName System.Security -ErrorAction Stop
    $blob = [IO.File]::ReadAllBytes("$PSScriptRoot/key.bin")
    $bytes = [Security.Cryptography.ProtectedData]::Unprotect($blob, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
    try {
        for ($i = 0; $i -lt $bytes.Length; $i += 2) {
            $key.AppendChar([BitConverter]::ToChar($bytes, $i))
        }
        $key.MakeReadOnly()
    } finally { [Array]::Clear($bytes, 0, $bytes.Length) }
    $result = 1
    $send = @([IO.Directory]::GetFiles($PSScriptRoot, 'Send-*.ps1'))
    if ($send.Count -ne 1) { throw 'There has to be one sender' }
    $result = & $send[0] -Scheduled -CheckOnly:$checking -Endpoint $address -StateDirectory $state -Key $key
} catch {
    if ($result -ne 12) { $result = 1 }
} finally { $key.Dispose() }
if ($result -isnot [int]) { $result = 1 }
# Answer the installer's test by its identifier. 13 is another run that has not finished yet.
# A later run does not take back what Panoptes has confirmed.
if ($checking -and -not $confirmed -and $result -ne 13) {
    [IO.File]::WriteAllText("$state/confirmation", $(if ($result -eq 0) { $attempt } else { "$attempt $result" }))
}
if ($result -ne 0) {
    [IO.File]::WriteAllBytes("$state/last-error", [BitConverter]::GetBytes($result))
}
exit $result
