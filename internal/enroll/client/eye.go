package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/natsauth"
)

// ErrRevoked means that the installation knows this eye's key no longer. Trying again won't
// help. An admin has to make a token for the eye, and it has to enroll again.
var ErrRevoked = errors.New("the key has been revoked")

const (
	// The wait after a renewal that failed. It doubles each time.
	firstRetry = time.Second
	lastRetry  = time.Minute
	// refusedGap is how soon after a renewal NATS can ask for another one, by refusing the JWT.
	refusedGap = 5 * time.Second
	// repeatAfter is how soon the same trouble with NATS is logged again. An attempt to connect
	// fails every few seconds, for as long as the server is away.
	repeatAfter = 10 * time.Minute
)

// Eye is an eye that has enrolled. Its methods are safe to use at the same time.
type Eye struct {
	dir         string
	log         *slog.Logger
	user        nkeys.KeyPair
	nkey        string
	open        enroll.Opener
	singleTests *enroll.SingleTestOpener
	tls         *tls.Config

	// early says that the JWT is no good any more: NATS didn't take it, or it's for another site or other
	// address spaces.
	early chan struct{}

	// asked is closed once the bus has said whether there's a newer config.
	asked     chan struct{}
	askedOnce sync.Once

	// unstored is the version of the config if that isn't on the disk yet, or else 0. It belongs to
	// WatchConfigs.
	unstored uint64

	// logged is when each kind of trouble with NATS was last logged, since there was a connection.
	logged repeats

	mu        sync.Mutex
	id        Identity
	renewedAt time.Time // by this process; zero if it hasn't yet
	conns     []*nats.Conn
	applied   *enrollv1.AppliedEyeConfig
	config    *enrollv1.EyeConfig
}

// Open loads the identity of an eye that has enrolled, and the last config it had. It talks
// to nobody.
func Open(dir string, log *slog.Logger) (*Eye, error) {
	id, err := loadIdentity(dir)
	if err != nil {
		return nil, err
	}
	if id.WorkerID != "" {
		return nil, fmt.Errorf("%s has the identity of a worker, not of an eye", dir)
	}
	e, err := open(dir, id, log)
	if err != nil {
		return nil, err
	}
	e.loadConfig()
	return e, nil
}

// open gets an identity ready for use, whether it's an eye's or a worker's.
func open(dir string, id Identity, log *slog.Logger) (*Eye, error) {
	if err := id.check(); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(dir, identityFile), err)
	}
	user, curve, err := id.Keys.parse()
	if err != nil {
		return nil, err
	}
	nkey, err := user.PublicKey()
	if err != nil {
		return nil, err
	}
	e := &Eye{
		dir: dir, log: log, user: user, nkey: nkey, id: id, early: make(chan struct{}, 1), asked: make(chan struct{}),
		open: enroll.Opener{OrgID: id.OrgID, EyeID: id.EyeID, Key: curve, API: id.APICurveKey},
		singleTests: &enroll.SingleTestOpener{
			OrgID: id.OrgID,
			EyeID: id.EyeID,
			Key:   func() (nkeys.KeyPair, error) { return curve, nil },
			API:   id.APICurveKey,
		},
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(id.CA)) // checked above
	e.tls = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	return e, nil
}

// check looks for what would only show up much later.
func (id Identity) check() error {
	user, _, err := id.Keys.parse()
	if err != nil {
		return err
	}
	nkey, err := user.PublicKey()
	if err != nil {
		return err
	}
	ids := []string{id.OrgID, id.SiteID, id.EyeID}
	if id.WorkerID != "" {
		ids = slices.Concat([]string{id.OrgID, id.WorkerID}, id.AddressSpaceIDs, id.SiteIDs)
	}
	for _, s := range ids {
		if !natsauth.ValidID(s) {
			return fmt.Errorf("%q isn't an ID", s)
		}
	}
	if !x509.NewCertPool().AppendCertsFromPEM([]byte(id.CA)) {
		return errors.New("there's no certificate of an authority")
	}
	if id.WorkerID == "" && !enroll.ValidCurveKey(id.APICurveKey) {
		return errors.New("the api's curve key isn't one")
	}
	if _, err := checkServer(id.Server); err != nil {
		return err
	}
	return checkAccess(nkey, id.JWT, id.NATSURLs)
}

func checkAccess(nkey, token string, natsURLs []string) error {
	claims, err := jwt.DecodeUserClaims(token)
	if err != nil {
		return fmt.Errorf("the JWT: %w", err)
	}
	if claims.Subject != nkey {
		return errors.New("the JWT is for another key")
	}
	if len(natsURLs) == 0 {
		return errors.New("it doesn't say where NATS is")
	}
	return nil
}

// OpenSingleTest verifies and opens a one-shot sealed single-device login test using ONLY the
// eye's current curve key. Each sealed test is accepted at most once.
func (e *Eye) OpenSingleTest(sealed []byte) (*eyev1.SingleDeviceTestPayload, error) {
	return e.singleTests.Open(sealed)
}

// Identity returns who the eye is. The site can change when the JWT is renewed.
func (e *Eye) Identity() Identity {
	e.mu.Lock()
	defer e.mu.Unlock()
	id := e.id
	id.NATSURLs, id.AddressSpaceIDs, id.SiteIDs = slices.Clone(id.NATSURLs), slices.Clone(id.AddressSpaceIDs), slices.Clone(id.SiteIDs)
	return id
}

// Run renews the eye's JWT well before it expires, or right away if it already has, however
// long ago. It keeps trying until ctx is cancelled, and then returns nil. If the eye has been
// revoked, it returns ErrRevoked.
func (e *Eye) Run(ctx context.Context) error {
	var failures int
	next := time.NewTimer(e.untilRenewal())
	defer next.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-next.C:
		case <-e.early:
			if failures > 0 {
				continue // it's being tried already
			}
			// It may be too early to ask again: a server that refused it could be about to hear
			// of a key that the endpoint has just started to sign with.
			if wait := e.sinceRenewal(refusedGap); wait > 0 {
				next.Reset(wait)
				continue
			}
		}
		err := e.renew(ctx)
		switch {
		case ctx.Err() != nil:
			return nil //nolint:nilerr // told to stop
		case err == nil:
			failures = 0
			next.Reset(e.untilRenewal())
		case connect.CodeOf(err) == connect.CodePermissionDenied:
			e.log.ErrorContext(ctx, "the installation has shut us out", "error", err)
			return ErrRevoked
		default:
			wait := min(firstRetry<<min(failures, 10), lastRetry)
			wait = wait/2 + rand.N(wait/2+1) //nolint:gosec // it only spreads eyes out
			failures++
			e.log.WarnContext(ctx, "renewing the JWT failed", "error", err, "retry_in", wait)
			next.Reset(wait)
		}
	}
}

// Readmitted asks the installation whether it still knows nothing of this eye, which it was told before. It
// returns nil if the eye has a new JWT, and ErrRevoked if it's still shut out.
func (e *Eye) Readmitted(ctx context.Context) error {
	err := e.renew(ctx)
	if connect.CodeOf(err) == connect.CodePermissionDenied {
		return ErrRevoked
	}
	return err
}

// untilRenewal returns how long the JWT is good enough for.
func (e *Eye) untilRenewal() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	claims, err := jwt.DecodeUserClaims(e.id.JWT)
	if err != nil {
		return 0
	}
	issued := time.Unix(claims.IssuedAt, 0)
	keep := renewAfter(time.Unix(claims.Expires, 0).Sub(issued))
	if !e.renewedAt.IsZero() {
		// Going by how long ago it was, not by the server's clock, which this host's may be far
		// from.
		return max(time.Until(e.renewedAt.Add(keep)), firstRetry)
	}
	return max(time.Until(issued.Add(keep)), 0)
}

// renewAfter returns the age at which to replace a JWT that lives this long. It divides first:
// the product of two durations doesn't fit into one.
func renewAfter(lifetime time.Duration) time.Duration {
	return lifetime / (natsauth.UserTTL / natsauth.RenewAfter)
}

// sinceRenewal returns how much of a gap after the last renewal is left.
func (e *Eye) sinceRenewal(gap time.Duration) time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.renewedAt.IsZero() {
		return 0
	}
	return time.Until(e.renewedAt.Add(gap))
}

// renew gets a new JWT and stores it.
func (e *Eye) renew(ctx context.Context) error {
	client, done := newClient(e.Identity().Server, e.tls.Clone())
	defer done()
	start, err := client.StartRenewal(ctx, connect.NewRequest(&enrollv1.StartRenewalRequest{Nkey: e.nkey}))
	if err != nil {
		return err
	}
	signature, err := e.user.Sign(enroll.RenewalProof(start.Msg.GetNonce()))
	if err != nil {
		return err
	}
	id := e.Identity()
	var access *enrollv1.Access
	if id.WorkerID != "" {
		resp, err := client.RenewWorker(ctx, connect.NewRequest(&enrollv1.RenewWorkerRequest{
			Nkey: e.nkey, Nonce: start.Msg.GetNonce(), Signature: signature,
		}))
		if err != nil {
			return err
		}
		access, id.AddressSpaceIDs, id.SiteIDs = resp.Msg.GetAccess(), resp.Msg.GetAddressSpaceIds(), resp.Msg.GetSiteIds()
	} else {
		resp, err := client.Renew(ctx, connect.NewRequest(&enrollv1.RenewRequest{
			Nkey: e.nkey, Nonce: start.Msg.GetNonce(), Signature: signature,
		}))
		if err != nil {
			return err
		}
		access, id.SiteID = resp.Msg.GetAccess(), resp.Msg.GetSiteId()
	}
	id.JWT, id.NATSURLs = access.GetJwt(), access.GetNatsUrls()
	if err := id.check(); err != nil {
		return fmt.Errorf("the server's answer makes no sense: %w", err)
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	changed := !samePermissions(e.id.JWT, id.JWT)
	id.Before = e.id.Before // which is the only thing that others change
	e.id = id
	e.renewedAt = time.Now()
	if err := e.id.save(e.dir); err != nil {
		// It's good for as long as the process runs, and the next one can renew it again.
		e.log.ErrorContext(ctx, "storing the new JWT failed", "error", err)
	}
	if id.WorkerID == "" {
		e.log.InfoContext(ctx, "renewed the JWT", "site", id.SiteID)
	} else {
		e.log.DebugContext(ctx, "renewed the JWT", "address_spaces", id.AddressSpaceIDs, "sites", id.SiteIDs)
	}
	if changed {
		// The connection goes on with the old permissions until it's made again.
		for _, nc := range e.conns {
			_ = nc.ForceReconnect()
		}
	}
	return nil
}

// samePermissions is whether two JWTs let their holder do the same. What that is comes from the account
// and the tags, such as site:hq: see natsauth.Grant.
func samePermissions(a, b string) bool {
	x, errA := jwt.DecodeUserClaims(a)
	y, errB := jwt.DecodeUserClaims(b)
	return errA == nil && errB == nil && x.IssuerAccount == y.IssuerAccount &&
		slices.Equal(slices.Sorted(slices.Values(x.Tags)), slices.Sorted(slices.Values(y.Tags))) &&
		reflect.DeepEqual(x.UserPermissionLimits, y.UserPermissionLimits)
}

// Connect connects to the message bus. It doesn't wait for it: like after any interruption,
// the connection keeps trying for as long as the process runs, with whatever JWT is the
// latest. Run has to be running for it to get past one that has expired.
//
// More options can follow, but not the handlers that this sets: for errors, connecting,
// disconnecting and reconnecting. Watch nc.StatusChanged instead.
func (e *Eye) Connect(opts ...nats.Option) (*nats.Conn, error) {
	urls := e.Identity().NATSURLs
	secure := []nats.Option{}
	if slices.ContainsFunc(urls, func(u string) bool { return !strings.HasPrefix(u, "nats://") }) {
		// Unless the enrollment endpoint has said to do without, which only tests do.
		secure = append(secure, nats.Secure(e.tls.Clone()),
			// The dialer needs the name, and not one of its addresses.
			nats.SkipHostLookup(), nats.SetCustomDialer(&tlsFirst{config: e.tls, timeout: nats.DefaultTimeout}))
	}
	nc, err := nats.Connect(strings.Join(urls, ","), slices.Concat([]nats.Option{
		nats.Name(connectionName(e.Identity())),
		nats.CustomInboxPrefix(natsauth.InboxPrefix(e.nkey)),
		nats.UserJWT(func() (string, error) { return e.Identity().JWT, nil }, e.user.Sign),
		// Enrollment says where the servers are. What a server knows of itself is an address behind the ingress.
		nats.IgnoreDiscoveredServers(),
		// An ingress can close a connection on which nothing has been sent for a minute. It still takes six minutes without an
		// answer to give one up, because on a slow line a large message holds everything up.
		nats.PingInterval(20 * time.Second), nats.MaxPingsOutstanding(17),
		nats.RetryOnFailedConnect(true), nats.MaxReconnects(-1),
		// An expired JWT gets refused until Run has renewed it, which may take a while.
		nats.IgnoreAuthErrorAbort(),
		// What's sent while there's no connection fails at once. It belongs in the eye's own
		// outbox, which survives a restart.
		nats.ReconnectBufSize(-1),
		nats.ConnectHandler(func(nc *nats.Conn) {
			e.logged.forget()
			e.log.Info("connected to NATS", "server", nc.ConnectedServerName())
		}),
		nats.ReconnectHandler(func(nc *nats.Conn) {
			e.logged.forget()
			e.log.Info("connected to NATS again", "server", nc.ConnectedServerName())
		}),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) { e.natsFailed("disconnected from NATS", err) }),
		nats.ReconnectErrHandler(func(_ *nats.Conn, err error) { e.natsFailed("can't connect to NATS; still trying", err) }),
		nats.ErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, err error) { e.natsFailed("NATS reported an error", err) }),
	}, secure, opts)...)
	if err != nil {
		return nil, fmt.Errorf("connecting to NATS: %w", err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.conns = append(slices.DeleteFunc(e.conns, (*nats.Conn).IsClosed), nc)
	return nc, nil
}

func connectionName(id Identity) string {
	if id.WorkerID != "" {
		return "panoptes-worker " + id.WorkerID
	}
	return "panoptes-eye " + id.EyeID
}

// natsFailed logs an error, and has the JWT renewed if that's what it's about.
func (e *Eye) natsFailed(what string, err error) {
	if err == nil {
		return // closed by us
	}
	if !e.logged.lately(err.Error(), time.Now()) {
		e.log.Warn(what, "error", err)
	}
	for _, refused := range []error{nats.ErrAuthorization, nats.ErrAuthExpired, nats.ErrAuthRevoked, nats.ErrAccountAuthExpired} {
		if errors.Is(err, refused) {
			e.renewSoon()
			return
		}
	}
}

// renewSoon has Run renew the JWT without waiting until that's due.
func (e *Eye) renewSoon() {
	select {
	case e.early <- struct{}{}:
	default: // Run already knows
	}
}

// repeats remembers what was logged, so that it isn't logged again right away.
type repeats struct {
	mu sync.Mutex
	at map[string]time.Time
}

// lately reports whether this was logged within repeatAfter. If not, it's to be logged now.
func (r *repeats) lately(what string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if last, ok := r.at[what]; ok && now.Sub(last) < repeatAfter {
		return true
	}
	if r.at == nil {
		r.at = map[string]time.Time{}
	}
	r.at[what] = now
	return false
}

func (r *repeats) forget() {
	r.mu.Lock()
	defer r.mu.Unlock()
	clear(r.at)
}
