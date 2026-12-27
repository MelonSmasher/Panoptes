package probe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

const (
	// siteWait is how long a site gets for its answer, and siteBody how much of its page is read. Only the title counts.
	siteWait = 5 * time.Second
	siteBody = 64 << 10
)

// Site implements scan.Prober. There's only an error if the server can't be reached.
func (p *Prober) Site(ctx context.Context, to netip.AddrPort, name string, secure bool) (*enrichv1.Site, string, error) {
	if dial.ReadOnly(to.Port()) {
		return nil, "", errors.New("nothing is sent to this port")
	}
	conn, err := p.dialer.TCP(ctx, to) // its time only begins once there's one, as in further
	if err != nil {
		return nil, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, siteWait)
	defer cancel()
	conn = guarded(ctx, conn)
	defer func() { _ = conn.Close() }()
	unclear := &enrichv1.Site{Port: uint32(to.Port()), Name: name, Secure: secure, ObservedAt: timestamppb.Now(), Unclear: true}
	out := &enrichv1.Site{Port: uint32(to.Port()), Name: name, Secure: secure, ObservedAt: timestamppb.Now()}
	web := &site{scheme: "http", to: to, as: name}
	like := &enrichv1.Service{Protocol: "http", Http: &enrichv1.Http{}} // what WantsName goes by
	if secure {
		web.scheme = "https"
		c := handshake(ctx, conn, name, tls.VersionTLS10, tls.VersionTLS13, "http/1.1")
		switch {
		case ctx.Err() != nil:
			return unclear, "", nil
		case c.err != nil && c.hello == nil:
			return out, "", nil // it doesn't know the name
		case c.err != nil:
			return unclear, "", nil
		}
		if certs := c.ConnectionState().PeerCertificates; len(certs) > 0 {
			like.Ssl = &enrichv1.Ssl{Cert: certificate(certs[0])}
			out.CertNotAfter, out.CertForAnother = date(certs[0].NotAfter), !isFor(certs[0], name)
		}
		conn = c
	}
	got, err := fetch(conn, web.hostFor(name), "/", siteBody)
	if ctx.Err() != nil {
		return unclear, "", nil
	}
	nothing := &enrichv1.Site{Port: out.GetPort(), Name: name, Secure: secure, ObservedAt: out.GetObservedAt()}
	if err != nil {
		return nothing, "", nil //nolint:nilerr // it has hung up, or speaks something else, and that's its answer
	}
	html := decode(got.body, got.header.Get("Content-Type"))
	like.Http.Status, like.Http.Html = uint32(got.status), contract.Text(html, contract.MaxHTML) //nolint:gosec // three digits
	// An empty page is how Caddy, for one, answers for a name that it has nothing for.
	if contract.WantsName(like) || got.status == http.StatusOK && strings.TrimSpace(html) == "" {
		return nothing, "", nil
	}
	out.Answered, out.Status = true, like.GetHttp().GetStatus()
	title, _ := titleOf(html)
	out.Title = contract.Text(title, contract.MaxText)
	if got.status >= 300 && got.status <= 399 {
		out.LeadsTo = contract.Text(got.header.Get("Location"), contract.MaxText)
	}
	// Without the name, more is left of a page that's been cut off if the name is short.
	same := strings.ReplaceAll(strings.ToLower(html), name, "")
	sum := sha256.Sum256([]byte(same[:min(len(same), siteBody/2)]))
	return out, hex.EncodeToString(sum[:]), nil
}

// isFor reports whether a certificate is for a name. Old ones only have it as their subject.
func isFor(c *x509.Certificate, name string) bool {
	return c.VerifyHostname(name) == nil || len(c.DNSNames) == 0 && strings.EqualFold(c.Subject.CommonName, name) || slices.ContainsFunc(c.DNSNames, func(n string) bool { return strings.EqualFold(n, name) })
}
