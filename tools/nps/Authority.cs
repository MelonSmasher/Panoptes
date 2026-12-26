// Optional trust for this client only. The public CA certificate must come
// from the administrator, independently of the connection being checked.
using System;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

public static class SignInAuthority {
    public static HttpClientHandler Create(string path, string fingerprint) {
#if HAS_CERTIFICATE_LOADER
        var authority = X509CertificateLoader.LoadCertificateFromFile(path);
#else
        var authority = new X509Certificate2(path);
#endif
        if (!Matches(authority, fingerprint))
            throw new ArgumentException("The authority fingerprint does not match.");
        var handler = new HttpClientHandler();
        handler.ServerCertificateCustomValidationCallback = (request, leaf, supplied, errors) => {
            if (leaf == null || supplied == null ||
                (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) != 0)
                return false;
            using (var chain = new X509Chain()) {
                // This pinned private authority may have no online revocation service.
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                chain.ChainPolicy.ExtraStore.Add(authority);
                foreach (var item in supplied.ChainElements) chain.ChainPolicy.ExtraStore.Add(item.Certificate);
                chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
                chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
                if (!chain.Build(leaf) || chain.ChainElements.Count < 2) return false;
                foreach (var status in chain.ChainStatus)
                    if ((status.Status & ~X509ChainStatusFlags.UntrustedRoot) != 0) return false;
                return Matches(chain.ChainElements[chain.ChainElements.Count - 1].Certificate, fingerprint);
            }
        };
        return handler;
    }

    private static bool Matches(X509Certificate2 certificate, string expected) {
        using (var sha = SHA256.Create()) {
            var hash = BitConverter.ToString(sha.ComputeHash(certificate.RawData)).Replace("-", "");
            return String.Equals(hash, expected, StringComparison.OrdinalIgnoreCase);
        }
    }
}
