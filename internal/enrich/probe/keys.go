package probe

import (
	"crypto/dsa" //nolint:staticcheck // old devices have such keys
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
)

// keyType returns the type and size of a certificate's key.
func keyType(c *x509.Certificate) (string, uint32) {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return "rsa", uint32(k.N.BitLen()) //nolint:gosec // at most a few thousand
	case *ecdsa.PublicKey:
		return "ecdsa", uint32(k.Curve.Params().BitSize) //nolint:gosec // at most 521
	case ed25519.PublicKey:
		return "ed25519", 256
	case *dsa.PublicKey:
		return "dsa", uint32(k.P.BitLen()) //nolint:gosec // at most a few thousand
	}
	return "", 0
}
