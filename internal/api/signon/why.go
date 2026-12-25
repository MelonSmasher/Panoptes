package signon

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"strings"

	"golang.org/x/oauth2"

	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

// Why is what keeps a provider from being used, as one of a few things that can be said to somebody. The errors themselves can
// have words of the provider in them.
type Why string

// What can go wrong.
const (
	NoName       Why = "no_name"       // nothing has this name
	Blocked      Why = "blocked"       // the guard doesn't let us go there
	NoConnection Why = "no_connection" // nothing answers there, or not in time
	UnknownCA    Why = "unknown_ca"    // the certificate is from an authority that nobody here knows
	WrongName    Why = "wrong_name"    // the certificate is for another name
	Expired      Why = "expired"       // the certificate isn't good any more, or not yet
	NoProvider   Why = "no_provider"   // whatever is there doesn't speak OpenID Connect at this address
	OtherIssuer  Why = "other_issuer"  // it calls itself something else
	Elsewhere    Why = "elsewhere"     // one of its addresses is on another host
	BadSecret    Why = "bad_secret"    // it doesn't know the client ID or the secret
	TooMany      Why = "too_many"      // it has left somebody's groups out
	OtherDomain  Why = "other_domain"  // somebody isn't from the domain in the settings
	Broken       Why = "broken"        // its answer made no sense
)

// ElsewhereError means that a provider has one of its addresses on a host that nobody has listed.
type ElsewhereError struct{ What, Host string }

func (e *ElsewhereError) Error() string {
	return "the provider's " + e.What + ` is on "` + e.Host + `", which isn't the issuer's host; if that's right, add it to PANOPTES_OIDC_HOSTS, or to the other hosts on the page`
}

// WhyOf returns what went wrong, or "" for nil.
func WhyOf(err error) Why {
	var dns *net.DNSError
	var blocked *outbound.BlockedError
	var unknown x509.UnknownAuthorityError
	var name x509.HostnameError
	var bad x509.CertificateInvalidError
	var elsewhere *ElsewhereError
	var answered *oauth2.RetrieveError
	var network net.Error
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrTooMany):
		return TooMany
	case errors.Is(err, ErrDomain):
		return OtherDomain
	case errors.Is(err, errClient):
		return BadSecret
	case errors.As(err, &elsewhere):
		return Elsewhere
	case errors.As(err, &blocked):
		return Blocked
	case errors.As(err, &dns) && dns.IsNotFound:
		return NoName
	case errors.As(err, &name):
		return WrongName
	case errors.As(err, &bad) && bad.Reason == x509.Expired:
		return Expired
	case errors.As(err, &unknown), errors.As(err, &bad):
		return UnknownCA
	case errors.As(err, &answered):
		return Broken
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &network):
		return NoConnection
	case strings.Contains(err.Error(), "did not match the issuer URL returned"): // that's all that go-oidc says about it
		return OtherIssuer
	case errors.Is(err, errAsking):
		return NoProvider
	}
	return Broken
}

var (
	errAsking = errors.New("asking the provider about itself")
	errClient = errors.New("the provider doesn't know this client, or its secret is wrong")
)

// Look asks the provider about itself, as before every trip.
func (p *Provider) Look(ctx context.Context) error {
	_, err := p.discover(ctx)
	return err
}
