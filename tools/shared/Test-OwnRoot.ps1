# The check behind root.cer, with made-up authorities. It needs neither a connection nor the store of Windows.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Add-Type -Path "$PSScriptRoot/OwnRoot.cs" -ErrorAction Stop

function New-TestKey {
    if ($PSVersionTable.PSEdition -eq 'Desktop') { return [Security.Cryptography.RSACng]::new(2048) }
    [Security.Cryptography.RSA]::Create(2048)
}
function New-TestRequest($Name) {
    [Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=$Name", (New-TestKey), [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
}
$now = [datetimeoffset]::UtcNow
function New-TestAuthority($Name) {
    $request = New-TestRequest $Name
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
    $request.CreateSelfSigned($now.AddDays((-1)), $now.AddDays(1))
}
function New-TestCertificate($Authority, $From, $Until, $Purpose = '1.3.6.1.5.5.7.3.1') {
    $request = New-TestRequest 'inventory.example.net'
    $purposes = [Security.Cryptography.OidCollection]::new()
    $null = $purposes.Add([Security.Cryptography.Oid]::new($Purpose))
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($purposes, $false))
    $request.Create($Authority, $now.AddHours($From), $now.AddHours($Until), [byte[]](1, 2, 3, 4))
}

$own = New-TestAuthority 'Panoptes'
$other = New-TestAuthority 'Panoptes' # the same name, and another key
$good = New-TestCertificate $own (-1) 1
$check = [Panoptes.OwnRoot]::Beside([Security.Cryptography.X509Certificates.X509Certificate2]::new($own.RawData))
$chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
$theirs = New-TestCertificate $other (-1) 1
# A server sends its authority along, so the chain is complete. It still has to end in ours.
foreach ($authority in $other, (New-TestAuthority 'Somebody else')) {
    $leaf = New-TestCertificate $authority (-1) 1
    $sent = [Security.Cryptography.X509Certificates.X509Chain]::new()
    $sent.ChainPolicy.RevocationMode = 'NoCheck'
    $sent.ChainPolicy.VerificationFlags = 'AllowUnknownCertificateAuthority'
    $null = $sent.ChainPolicy.ExtraStore.Add([Security.Cryptography.X509Certificates.X509Certificate2]::new($authority.RawData))
    if (-not $sent.Build($leaf) -or $sent.ChainElements.Count -ne 2) { throw "No complete chain for $($authority.Subject)" }
    if ($check.Invoke($null, $leaf, $sent, 'RemoteCertificateChainErrors')) { throw "Trusted another authority, $($authority.Subject)" }
}
foreach ($case in @(
    @('its own authority', $good, 'RemoteCertificateChainErrors', $true),
    @('one that Windows trusts', $theirs, 'None', $true),
    @('another authority of the same name', $theirs, 'RemoteCertificateChainErrors', $false),
    @('nobody vouches for it', $other, 'RemoteCertificateChainErrors', $false),
    @('the authority itself', $own, 'RemoteCertificateChainErrors', $false),
    @('another address', $good, 'RemoteCertificateNameMismatch', $false),
    @('another address, and unknown', $good, 'RemoteCertificateNameMismatch, RemoteCertificateChainErrors', $false),
    @('expired', (New-TestCertificate $own (-3) (-2)), 'RemoteCertificateChainErrors', $false),
    @('not for servers', (New-TestCertificate $own (-1) 1 '1.3.6.1.5.5.7.3.2'), 'RemoteCertificateChainErrors', $false),
    @('none', $null, 'RemoteCertificateNotAvailable', $false)
)) {
    if ($check.Invoke($null, $case[1], $chain, [Net.Security.SslPolicyErrors]$case[2]) -ne $case[3]) { throw "Wrong about: $($case[0])" }
}

# Every script that an installer sets up has to look for it.
$senders = @(foreach ($list in Get-ChildItem -Path "$PSScriptRoot/../*/files.go") {
    foreach ($name in [regex]::Matches([IO.File]::ReadAllText($list.FullName), 'Send-[A-Za-z]+\.ps1')) { "$($list.DirectoryName)/$($name.Value)" }
})
if ($senders.Count -lt 2) { throw 'Cannot find the scripts that send' }
foreach ($sender in $senders) {
    $text = [IO.File]::ReadAllText($sender)
    $loads = $text.IndexOf('"$PSScriptRoot/OwnRoot.cs"')
    if ($loads -lt 0 -or $text.IndexOf('::ServerCertificateValidationCallback = [Panoptes.OwnRoot]::Beside(') -lt $loads) {
        throw "$([IO.Path]::GetFileName($sender)) does not know the root of its download"
    }
}
