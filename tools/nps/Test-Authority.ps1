# Offline test for the optional per-handler certificate check.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -Path (Join-Path $PSScriptRoot 'Authority.cs')
$path = [IO.Path]::GetTempFileName()
$key = [Security.Cryptography.RSA]::Create(2048)
try {
    $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Example', $key,
        [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true,$false,0,$true))
    $cert = $request.CreateSelfSigned([datetimeoffset]::UtcNow.AddDays(-1), [datetimeoffset]::UtcNow.AddDays(1))
    [IO.File]::WriteAllBytes($path, $cert.RawData)
    $hash = $cert.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256)
    $rejected = $false
    try { [void][SignInAuthority]::Create($path, ('0' * 64)) } catch { $rejected = $true }
    if (-not $rejected) { throw 'Accepted the wrong authority.' }
    $handler = [SignInAuthority]::Create($path, $hash)
    $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
    if ($handler.ServerCertificateCustomValidationCallback.Invoke($null,$cert,$chain,[Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch)) {
        throw 'Accepted the wrong hostname.'
    }
    $leafKey = [Security.Cryptography.RSA]::Create(2048)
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
