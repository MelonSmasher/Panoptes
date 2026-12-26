# Offline test for the optional per-handler certificate check.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Net.Http
if (-not [Net.Http.HttpClientHandler].GetProperty('ServerCertificateCustomValidationCallback')) {
    # The sender refuses -Authority on this runtime too.
    Write-Output 'This runtime has no per-handler certificate check.'
    return
}
$options = @{ Path = (Join-Path $PSScriptRoot 'Authority.cs') }
if ($PSVersionTable.PSVersion.Major -eq 5) { $options.ReferencedAssemblies = @('System.dll','System.Security.dll','System.Net.Http.dll') }
if ('System.Security.Cryptography.X509Certificates.X509CertificateLoader' -as [type]) {
    $options.CompilerOptions = '/define:HAS_CERTIFICATE_LOADER'
}
Add-Type @options
function New-TestKey {
    if ($PSVersionTable.PSVersion.Major -eq 5) { return [Security.Cryptography.RSACng]::new(2048) }
    return [Security.Cryptography.RSA]::Create(2048)
}
$path = [IO.Path]::GetTempFileName()
$key = New-TestKey
try {
    $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Example', $key,
        [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true,$false,0,$true))
    $cert = $request.CreateSelfSigned([datetimeoffset]::UtcNow.AddDays(-1), [datetimeoffset]::UtcNow.AddDays(1))
    [IO.File]::WriteAllBytes($path, $cert.RawData)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = [BitConverter]::ToString($sha.ComputeHash($cert.RawData)).Replace('-', '') } finally { $sha.Dispose() }
    $rejected = $false
    try { [void][SignInAuthority]::Create($path, ('0' * 64)) } catch { $rejected = $true }
    if (-not $rejected) { throw 'Accepted the wrong authority.' }
    $handler = [SignInAuthority]::Create($path, $hash)
    $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
    if ($handler.ServerCertificateCustomValidationCallback.Invoke($null,$cert,$chain,[Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch)) {
        throw 'Accepted the wrong hostname.'
    }
    $leafKey = New-TestKey
    $leafRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=inventory.example.net', $leafKey,
        [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $leaf = $leafRequest.Create($cert, [datetimeoffset]::UtcNow.AddHours(-1), [datetimeoffset]::UtcNow.AddHours(1), [byte[]](1,2,3,4))
    try {
        $callback = $handler.ServerCertificateCustomValidationCallback
        if ($callback.Invoke($null,$leaf,$chain,[Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch)) {
            throw 'Accepted a valid chain with a mismatched name.'
        }
        if (-not $callback.Invoke($null,$leaf,$chain,[Net.Security.SslPolicyErrors]::RemoteCertificateChainErrors)) {
            throw 'Rejected a valid private chain with no online revocation service.'
        }
    } finally { $leaf.Dispose(); $leafKey.Dispose() }
    $handler.Dispose()
    $chain.Dispose()
    $cert.Dispose()
} finally {
    $key.Dispose()
    [IO.File]::Delete($path)
}
