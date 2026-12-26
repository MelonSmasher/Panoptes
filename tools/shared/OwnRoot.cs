// Trusts one more authority, for the connections of this process only. What Windows trusts stays trusted, and its store stays as it is.
using System;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Panoptes {
    public static class OwnRoot {
        public static RemoteCertificateValidationCallback Beside(X509Certificate2 root) {
            string wanted = Convert.ToBase64String(root.RawData);
            return (sender, certificate, supplied, errors) => {
                if (errors == SslPolicyErrors.None) return true;
                // Only the authority may be unknown. Another name or no certificate is never fine.
                if (certificate == null || errors != SslPolicyErrors.RemoteCertificateChainErrors) return false;
                using (var chain = new X509Chain()) {
                    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck; // an authority of one's own has no service for it
                    chain.ChainPolicy.ExtraStore.Add(root);
                    if (supplied != null)
                        foreach (var item in supplied.ChainElements) chain.ChainPolicy.ExtraStore.Add(item.Certificate);
                    chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1")); // for servers
                    chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
                    if (!chain.Build(new X509Certificate2(certificate)) || chain.ChainElements.Count < 2) return false;
                    // Unknown authorities are allowed above, so this is what it depends on.
                    return Convert.ToBase64String(chain.ChainElements[chain.ChainElements.Count - 1].Certificate.RawData) == wanted;
                }
            };
        }
    }
}
