package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nkeys"
	"google.golang.org/protobuf/proto"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1/enrollv1connect"
	"github.com/melonsmasher/panoptes/internal/enroll"
)

var (
	// ErrWrongServer means that the server isn't the one that the token is for. Either the
	// address is wrong, or someone is in between.
	ErrWrongServer = errors.New("the server's certificate isn't from the authority that the token names")
	// ErrAlreadyEnrolled means that there's an identity already, and nobody said to replace it.
	ErrAlreadyEnrolled = errors.New("it's enrolled already")
)

const (
	// dialTimeout is how long it takes to find out that nobody is there.
	dialTimeout = 20 * time.Second
	// requestTimeout is how long the endpoint has to answer. That takes a few round trips, and each can
	// take 10 seconds when the eye is catching up over a slow line at the same time.
	requestTimeout = time.Minute
)

// transport is for the endpoint alone.
func transport(config *tls.Config) *http.Transport {
	return &http.Transport{
		DialContext:     (&net.Dialer{Timeout: dialTimeout}).DialContext,
		TLSClientConfig: config, ForceAttemptHTTP2: true, TLSHandshakeTimeout: requestTimeout / 2,
		IdleConnTimeout: 30 * time.Second, Proxy: http.ProxyFromEnvironment,
	}
}

// EnrollRequest is what it takes to join.
type EnrollRequest struct {
	// Dir is where the eye keeps its identity.
	Dir string
	// Server is the URL of the enrollment endpoint, such as https://192.0.2.10:8443.
	Server string
	// Token is what the admin was shown.
	Token string
	// Name is what to call a new eye. It isn't needed for a token that's for this very eye.
	Name string
	// Replace gives up the identity that's there.
	Replace bool
}

// pending is what an eye remembers while it enrolls. If the answer gets lost, it asks again
// with the same keys. The token is used up by then, and would refuse any others.
type pending struct {
	Token string `json:"token_sha256"`
	Keys  keys   `json:"keys"`
}

// Enroll joins an installation and stores the identity it gets. If it fails, it can be tried
// again with the same token.
func Enroll(ctx context.Context, r EnrollRequest) (Identity, error) {
	return join(ctx, r.Dir, r.Server, r.Token, r.Replace, func(
		client enrollv1connect.EnrollmentServiceClient, secret []byte, user nkeys.KeyPair, nkey, curveKey string,
	) (Identity, error) {
		signature, err := user.Sign(enroll.EnrollProof(secret, nkey, curveKey))
		if err != nil {
			return Identity{}, err
		}
		msg := &enrollv1.EnrollRequest{TokenSecret: secret, Nkey: nkey, CurveKey: curveKey, Signature: signature, Name: r.Name}
		if v := cachedVersion(r.Dir); v > 0 {
			msg.ConfigVersion = proto.Uint64(v)
		}
		resp, err := client.Enroll(ctx, connect.NewRequest(msg))
		if err != nil {
			return Identity{}, err
		}
		return Identity{
			OrgID: resp.Msg.GetOrgId(), SiteID: resp.Msg.GetSiteId(), EyeID: resp.Msg.GetEyeId(), APICurveKey: resp.Msg.GetApiCurveKey(),
			NATSURLs: resp.Msg.GetAccess().GetNatsUrls(), JWT: resp.Msg.GetAccess().GetJwt(),
		}, nil
	})
}

// join does what eyes and workers have in common when they enroll. ask makes the request, and
// returns the identity that the server gave.
func join(ctx context.Context, dir, server, tokenText string, replace bool, ask func(
	client enrollv1connect.EnrollmentServiceClient, secret []byte, user nkeys.KeyPair, nkey, curveKey string,
) (Identity, error)) (Identity, error) {
	old, err := loadIdentity(dir)
	if err == nil && !replace {
		return Identity{}, fmt.Errorf("%w, as %s", ErrAlreadyEnrolled, old.EyeID+old.WorkerID)
	}
	if err != nil && !errors.Is(err, ErrNotEnrolled) && !replace {
		return Identity{}, err
	}
	token, err := enroll.ParseToken(tokenText)
	if err != nil {
		return Identity{}, err
	}
	host, err := checkServer(server)
	if err != nil {
		return Identity{}, err
	}
	k, err := pendingKeys(dir, token)
	if err != nil {
		return Identity{}, err
	}
	user, curve, err := k.parse()
	if err != nil {
		return Identity{}, err
	}
	nkey, err := user.PublicKey()
	if err != nil {
		return Identity{}, err
	}
	curveKey, err := curve.PublicKey()
	if err != nil {
		return Identity{}, err
	}

	pin := &pinned{hash: token.CAHash, host: host}
	client, done := newClient(server, pin.config())
	defer done()
	id, err := ask(client, token.Secret[:], user, nkey, curveKey)
	if err != nil {
		var why unfit
		switch { // it's buried deep
		case errors.As(err, &why):
			return Identity{}, why
		case errors.Is(err, ErrWrongServer):
			return Identity{}, ErrWrongServer
		}
		return Identity{}, fmt.Errorf("enrolling: %w", err)
	}
	ca := pin.ca.Load()
	if ca == nil {
		return Identity{}, ErrWrongServer
	}
	id.Server, id.Keys, id.Before = server, k, old.opens(dir, id)
	id.CA = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
	if err := id.check(); err != nil {
		return Identity{}, fmt.Errorf("the server's answer makes no sense: %w", err)
	}
	if err := id.save(dir); err != nil {
		return Identity{}, fmt.Errorf("storing the identity: %w", err)
	}
	leftovers := []string{pendingFile}
	if id.Before == nil {
		leftovers = append(leftovers, configFile) // nothing can open it any more
	}
	for _, file := range leftovers {
		if err := os.Remove(filepath.Join(dir, file)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return Identity{}, err
		}
	}
	return id, nil
}

// opens returns what opens the config that's stored in dir, if the eye is still the same one now
// that it has enrolled again. Otherwise it returns nil, and the config is no use any more.
func (id Identity) opens(dir string, now Identity) *before {
	if id.EyeID == "" || id.OrgID != now.OrgID || id.EyeID != now.EyeID {
		return nil
	}
	candidates := []*before{{Curve: id.Keys.Curve, APICurveKey: id.APICurveKey}}
	if id.Before != nil { // it enrolled twice without getting a config in between
		candidates = append(candidates, id.Before)
	}
	for _, b := range candidates {
		if opener, err := b.opener(id); err == nil {
			if _, _, err := readConfig(dir, opener); err == nil {
				return b
			}
		}
	}
	return nil
}

// checkServer returns the host that the server's certificate has to be for.
func checkServer(server string) (host string, err error) {
	u, err := url.Parse(server)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return "", errors.New("the server has to be a URL such as https://panoptes.example:8443")
	}
	return u.Hostname(), nil
}

func pendingHash(token enroll.Token) string {
	return hex.EncodeToString(enroll.SecretHash(token.Secret[:]))
}

// pendingKeys returns the keys to enroll with: those from an earlier try with this token, or
// new ones.
func pendingKeys(dir string, token enroll.Token) (keys, error) {
	path, hash := filepath.Join(dir, pendingFile), pendingHash(token)
	var p pending
	if err := readJSON(path, &p); err == nil && p.Token == hash {
		if _, _, err := p.Keys.parse(); err == nil {
			return p.Keys, nil
		}
	}
	user, err := nkeys.CreateUser()
	if err != nil {
		return keys{}, err
	}
	curve, err := nkeys.CreateCurveKeys()
	if err != nil {
		return keys{}, err
	}
	userSeed, err := user.Seed()
	if err != nil {
		return keys{}, err
	}
	curveSeed, err := curve.Seed()
	if err != nil {
		return keys{}, err
	}
	p = pending{Token: hash, Keys: keys{User: string(userSeed), Curve: string(curveSeed)}}
	if err := writeJSON(path, p); err != nil {
		return keys{}, fmt.Errorf("storing the new keys: %w", err)
	}
	return p.Keys, nil
}

func (k keys) parse() (user, curve nkeys.KeyPair, err error) {
	user, err = nkeys.FromSeed([]byte(k.User))
	if err != nil {
		return nil, nil, errors.New("the eye's nkey is damaged")
	}
	curve, err = nkeys.FromCurveSeed([]byte(k.Curve))
	if err != nil {
		return nil, nil, errors.New("the eye's curve key is damaged")
	}
	return user, curve, nil
}

// pinned accepts one certificate authority, going by the hash of its key.
type pinned struct {
	hash [32]byte
	host string
	ca   atomic.Pointer[x509.Certificate] // once it has been seen
}

func (p *pinned) config() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// There's no authority to check against until the server has sent one that has the
		// right hash. verify does everything that this turns off.
		InsecureSkipVerify: true, //nolint:gosec // see verify
		VerifyConnection:   p.verify,
	}
}

func (p *pinned) verify(state tls.ConnectionState) error {
	if len(state.PeerCertificates) == 0 {
		return ErrWrongServer
	}
	roots, between := x509.NewCertPool(), x509.NewCertPool()
	var ca *x509.Certificate
	for _, cert := range state.PeerCertificates {
		if cert.IsCA && enroll.CAHash(cert) == p.hash {
			ca = cert
			roots.AddCert(cert)
		} else {
			between.AddCert(cert)
		}
	}
	if ca == nil {
		return ErrWrongServer
	}
	leaf, now := state.PeerCertificates[0], time.Now()
	options := x509.VerifyOptions{Roots: roots, Intermediates: between, DNSName: p.host, CurrentTime: now}
	if _, err := leaf.Verify(options); err != nil {
		// It's no good. But is it from the right authority, apart from that?
		options.DNSName, options.CurrentTime = "", leaf.NotAfter
		if _, other := leaf.Verify(options); other == nil {
			return whyUnfit(leaf, p.host, now)
		}
		return fmt.Errorf("%w: %w", ErrWrongServer, err)
	}
	p.ca.Store(ca)
	return nil
}

// unfit says why a certificate from the right authority is no good all the same. It's an ErrWrongServer.
type unfit string

func (u unfit) Error() string        { return string(u) }
func (u unfit) Is(target error) bool { return target == ErrWrongServer }

func whyUnfit(cert *x509.Certificate, host string, now time.Time) unfit {
	const minute = "2006-01-02 15:04 UTC"
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return unfit(fmt.Sprintf("the server's certificate is good from %s to %s, and this machine's clock says %s. "+
			"If the clock is wrong, correct it. If it's right, run setup.sh on the server, which makes a new certificate",
			cert.NotBefore.UTC().Format(minute), cert.NotAfter.UTC().Format(minute), now.UTC().Format(minute)))
	}
	names := slices.Clone(cert.DNSNames)
	for _, ip := range cert.IPAddresses {
		names = append(names, ip.String())
	}
	return unfit(fmt.Sprintf("the server's certificate isn't for %s, but for %s. Use one of those in the server's URL", host, strings.Join(names, ", ")))
}

// newClient returns a client of the endpoint, and a function that closes its connections.
func newClient(server string, config *tls.Config) (enrollv1connect.EnrollmentServiceClient, func()) {
	return newClientFor(server, config, 256<<10)
}

// newClientFor returns one that takes answers up to a size.
func newClientFor(server string, config *tls.Config, maxAnswer int) (enrollv1connect.EnrollmentServiceClient, func()) {
	conns := transport(config)
	httpClient := &http.Client{
		Transport: conns, Timeout: requestTimeout,
		// The endpoint never sends anyone elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return enrollv1connect.NewEnrollmentServiceClient(httpClient, server, connect.WithReadMaxBytes(maxAnswer)),
		conns.CloseIdleConnections
}
