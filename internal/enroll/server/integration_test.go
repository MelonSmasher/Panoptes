//go:build integration

package server_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1/enrollv1connect"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/keeper"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/outbox"
)

// keys are what an eye makes for itself.
type keys struct {
	user        nkeys.KeyPair
	nkey        string
	curve       nkeys.KeyPair
	curvePublic string
}

func newKeys(t *testing.T) keys {
	t.Helper()
	user, nkey := natstest.NewUser(t)
	curve, err := nkeys.CreateCurveKeys()
	if err != nil {
		t.Fatal(err)
	}
	public, err := curve.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return keys{user, nkey, curve, public}
}

func (k keys) request(t *testing.T, token enroll.Token, name string) *enrollv1.EnrollRequest {
	t.Helper()
	signature, err := k.user.Sign(enroll.EnrollProof(token.Secret[:], k.nkey, k.curvePublic))
	if err != nil {
		t.Fatal(err)
	}
	return &enrollv1.EnrollRequest{
		TokenSecret: token.Secret[:], Nkey: k.nkey, CurveKey: k.curvePublic, Signature: signature, Name: name,
	}
}

func dial(t *testing.T, i *enrolltest.Installation) enrollv1connect.EnrollmentServiceClient {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(i.CA.Cert)
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}
	t.Cleanup(transport.CloseIdleConnections)
	return enrollv1connect.NewEnrollmentServiceClient(&http.Client{Transport: transport, Timeout: 20 * time.Second}, i.URL)
}

func enrollWith(t *testing.T, c enrollv1connect.EnrollmentServiceClient, r *enrollv1.EnrollRequest) (*enrollv1.EnrollResponse, error) {
	t.Helper()
	resp, err := c.Enroll(t.Context(), connect.NewRequest(r))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func renew(t *testing.T, c enrollv1connect.EnrollmentServiceClient, k keys) (*enrollv1.RenewResponse, error) {
	t.Helper()
	start, err := c.StartRenewal(t.Context(), connect.NewRequest(&enrollv1.StartRenewalRequest{Nkey: k.nkey}))
	if err != nil {
		t.Fatal(err)
	}
	signature, err := k.user.Sign(enroll.RenewalProof(start.Msg.GetNonce()))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Renew(t.Context(), connect.NewRequest(&enrollv1.RenewRequest{
		Nkey: k.nkey, Nonce: start.Msg.GetNonce(), Signature: signature,
	}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func wantCode(t *testing.T, what string, err error, code connect.Code) {
	t.Helper()
	if connect.CodeOf(err) != code || err == nil {
		t.Errorf("%s: got the error %v, want the code %v", what, err, code)
	}
}

// config opens the newest config the database has for an eye.
func config(t *testing.T, i *enrolltest.Installation, eyeID string, k keys, api string) (*enrollv1.EyeConfig, error) {
	t.Helper()
	var payload []byte
	if err := i.DB.App.QueryRow(t.Context(), `
		SELECT payload FROM eye_configs WHERE org_id = 'acme' AND eye_id = $1 ORDER BY version DESC LIMIT 1`, eyeID).
		Scan(&payload); err != nil {
		t.Fatal(err)
	}
	sealed := &enrollv1.SealedEyeConfig{}
	if err := proto.Unmarshal(payload, sealed); err != nil {
		t.Fatal(err)
	}
	return enroll.Opener{OrgID: "acme", EyeID: eyeID, Key: k.curve, API: api}.Open(sealed)
}

// mayPublish connects with a JWT, and returns those of the subjects that the NATS server takes a
// message on.
func mayPublish(t *testing.T, i *enrolltest.Installation, k keys, token string, subjects ...string) (may []string) {
	t.Helper()
	nc, err := nats.Connect(i.NATS.URL(), append(natstest.Login(k.user, k.nkey, token),
		nats.ErrorHandler(func(*nats.Conn, *nats.Subscription, error) {}))...) // it's asked below
	if err != nil {
		t.Fatalf("connecting with the JWT: %v", err)
	}
	defer nc.Close()
	for _, subject := range subjects {
		if err := nc.Publish(subject, nil); err != nil {
			t.Fatal(err)
		}
		if err := nc.FlushTimeout(10 * time.Second); err != nil {
			t.Fatal(err)
		}
		// The server answers in order, so a refusal is here by now.
		if err := nc.LastError(); err == nil || !strings.Contains(err.Error(), strconv.Quote(subject)) {
			may = append(may, subject)
		}
	}
	return may
}

func TestIntegrationEnroll(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	c := dial(t, i)
	token, east := i.Token(t, server.TokenRequest{SiteID: "hq"}), newKeys(t)
	resp, err := enrollWith(t, c, east.request(t, token, " East wing "))
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetOrgId() != "acme" || resp.GetSiteId() != "hq" || resp.GetEyeId() == "" {
		t.Errorf("enrolled as %v", resp)
	}
	claims, err := jwt.DecodeUserClaims(resp.GetAccess().GetJwt())
	if err != nil || claims.Subject != east.nkey {
		t.Fatalf("the JWT is for %s, with the error %v", claims.Subject, err)
	}
	heartbeats := []string{natsauth.EyeSubject("hb.acme." + resp.GetEyeId()), natsauth.EyeSubject("hb.acme.another")}
	if got := mayPublish(t, i, east, resp.GetAccess().GetJwt(), heartbeats...); !slices.Equal(got, heartbeats[:1]) {
		t.Errorf("the eye may publish on %v, want %v", got, heartbeats[:1])
	}
	if urls := resp.GetAccess().GetNatsUrls(); len(urls) != 1 || urls[0] != i.NATS.URL() {
		t.Errorf("the eye is sent to %v, want %s", urls, i.NATS.URL())
	}
	var name, space string
	if err := i.DB.App.QueryRow(t.Context(), `SELECT name, routed_address_space_id FROM eyes WHERE eye_id = $1`, resp.GetEyeId()).
		Scan(&name, &space); err != nil || name != "East wing" || space != "home" {
		t.Errorf("the eye is called %q, in %s, with the error %v", name, space, err)
	}
	first, err := config(t, i, resp.GetEyeId(), east, resp.GetApiCurveKey())
	if err != nil || first.GetVersion() != 1 || first.GetSiteId() != "hq" {
		t.Errorf("the first config is %v, with the error %v", first, err)
	}

	// The answer got lost, so the eye asks again.
	again, err := enrollWith(t, c, east.request(t, token, "East wing"))
	if err != nil || again.GetEyeId() != resp.GetEyeId() {
		t.Errorf("asking again: %v, with the error %v", again, err)
	}
	// Someone else with the same token, though, is out of luck.
	_, err = enrollWith(t, c, newKeys(t).request(t, token, "West wing"))
	wantCode(t, "a used token", err, connect.CodeUnauthenticated)
	// So is the first eye, once it's been revoked.
	i.Tx(t, func(tx pgx.Tx) error { return server.RevokeEye(t.Context(), tx, "acme", resp.GetEyeId()) })
	_, err = enrollWith(t, c, east.request(t, token, "East wing"))
	wantCode(t, "a used token, by a revoked eye", err, connect.CodeUnauthenticated)
}

func TestIntegrationEnrollRefuses(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	c := dial(t, i)
	good := func() enroll.Token { return i.Token(t, server.TokenRequest{SiteID: "hq"}) }
	if _, err := enrollWith(t, c, newKeys(t).request(t, good(), "Taken")); err != nil {
		t.Fatal(err)
	}

	expired := i.Token(t, server.TokenRequest{SiteID: "hq", TTL: time.Millisecond})
	time.Sleep(20 * time.Millisecond)
	var revokedToken server.NewToken
	i.Tx(t, func(tx pgx.Tx) (err error) {
		if revokedToken, err = server.CreateToken(t.Context(), tx, i.CA.Cert, server.TokenRequest{OrgID: "acme", SiteID: "hq"}); err != nil {
			return err
		}
		return server.RevokeToken(t.Context(), tx, "acme", revokedToken.ID)
	})
	k, other := newKeys(t), newKeys(t)
	for name, tt := range map[string]struct {
		token  enroll.Token
		name   string
		change func(*enrollv1.EnrollRequest)
		code   connect.Code
	}{
		"an unknown token":  {token: enroll.NewToken(i.CA.Cert), name: "x", code: connect.CodeUnauthenticated},
		"an expired token":  {token: expired, name: "x", code: connect.CodeUnauthenticated},
		"a revoked token":   {token: revokedToken.Token, name: "x", code: connect.CodeUnauthenticated},
		"no name":           {token: good(), name: " ", code: connect.CodeInvalidArgument},
		"a hostile name":    {token: good(), name: "a\nb", code: connect.CodeInvalidArgument},
		"a name in use":     {token: good(), name: "Taken", code: connect.CodeAlreadyExists},
		"someone's nkey":    {token: good(), name: "x", change: func(r *enrollv1.EnrollRequest) { r.Nkey = other.nkey }, code: connect.CodeUnauthenticated},
		"another curve key": {token: good(), name: "x", change: func(r *enrollv1.EnrollRequest) { r.CurveKey = other.curvePublic }, code: connect.CodeUnauthenticated},
		"no signature":      {token: good(), name: "x", change: func(r *enrollv1.EnrollRequest) { r.Signature = nil }, code: connect.CodeUnauthenticated},
		"a bad curve key":   {token: good(), name: "x", change: func(r *enrollv1.EnrollRequest) { r.CurveKey = "X" }, code: connect.CodeInvalidArgument},
		"a silly version":   {token: good(), name: "x", change: func(r *enrollv1.EnrollRequest) { r.ConfigVersion = proto.Uint64(1 << 63) }, code: connect.CodeInvalidArgument},
		"too much of it":    {token: good(), name: strings.Repeat("x", 20<<10), code: connect.CodeResourceExhausted},
	} {
		r := k.request(t, tt.token, tt.name)
		if tt.change != nil {
			tt.change(r)
		}
		_, err := enrollWith(t, c, r)
		wantCode(t, name, err, tt.code)
	}
	// None of those left anything behind, and none used its token up.
	var eyes, used int
	if err := i.DB.App.QueryRow(t.Context(), `
		SELECT (SELECT count(*) FROM eyes), (SELECT count(*) FROM enrollment_tokens WHERE used_at IS NOT NULL)`).Scan(&eyes, &used); err != nil {
		t.Fatal(err)
	}
	if eyes != 1 || used != 1 {
		t.Errorf("there are %d eyes and %d used tokens, want one of each", eyes, used)
	}
}

// TestIntegrationEnrollAgain gives an eye new keys.
func TestIntegrationEnrollAgain(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	c := dial(t, i)
	before := newKeys(t)
	first, err := enrollWith(t, c, before.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	eyeID := first.GetEyeId()
	// It has moved since.
	if _, err := i.DB.App.Exec(t.Context(), `UPDATE eyes SET site_id = 'lab' WHERE eye_id = $1`, eyeID); err != nil {
		t.Fatal(err)
	}

	// Re-enrollment replaces the key under a restricted search path.
	// The old approval must disappear and its eye refresh must still run, also if the device has said its version.
	if _, err := i.DB.App.Exec(t.Context(), `INSERT INTO devices(org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen)
 VALUES('acme','meter',1,'mac','active',now(),false,now(),now(),now())`); err != nil {
		t.Fatal(err)
	}
	if _, err := i.DB.App.Exec(t.Context(), `INSERT INTO single_approvals(org_id,device_id,generation,address_space_id,ip,port,eye_id,login_id,kind,v3,said_version)
 VALUES('acme','meter','gen','home','192.0.2.55',161,$1,'meter',3,true,'DSM 9.8-98765')`, eyeID); err != nil {
		t.Fatal(err)
	}
	after := newKeys(t)
	r := after.request(t, i.Token(t, server.TokenRequest{EyeID: eyeID}), "")
	r.ConfigVersion = proto.Uint64(41)
	second, err := enrollWith(t, c, r)
	if err != nil {
		t.Fatal(err)
	}
	var remains bool
	if err := i.DB.App.QueryRow(t.Context(), "SELECT EXISTS (SELECT FROM single_approvals WHERE org_id='acme' AND device_id='meter')").Scan(&remains); err != nil || remains {
		t.Fatalf("old approval remains = %v, error %v", remains, err)
	}
	if second.GetEyeId() != eyeID || second.GetSiteId() != "lab" {
		t.Errorf("it's now %s at %s, want %s at lab", second.GetEyeId(), second.GetSiteId(), eyeID)
	}
	got, err := config(t, i, eyeID, after, second.GetApiCurveKey())
	if err != nil || got.GetVersion() != 42 {
		t.Errorf("its config is %v, with the error %v; want version 42, above what it had", got, err)
	}
	if _, err := config(t, i, eyeID, before, second.GetApiCurveKey()); !errors.Is(err, enroll.ErrNotOurs) {
		t.Errorf("the old key opens the new config: %v", err)
	}
	_, err = renew(t, c, before)
	wantCode(t, "renewing with the old key", err, connect.CodePermissionDenied)
	if _, err := renew(t, c, after); err != nil {
		t.Errorf("renewing with the new key: %v", err)
	}
	// Old keys can't be brought back with a new token.
	_, err = enrollWith(t, c, before.request(t, i.Token(t, server.TokenRequest{EyeID: eyeID}), ""))
	wantCode(t, "enrolling the old keys", err, connect.CodeAlreadyExists)
	if _, err := renew(t, c, after); err != nil {
		t.Errorf("renewing with the new key, after that: %v", err)
	}
}

// Whoever floods the bus gets no new JWT for a while, and then gets one without anybody's help.
func TestIntegrationSuspendedKeys(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	c := dial(t, i)
	east, west, worker := newKeys(t), newKeys(t), newKeys(t)
	for name, k := range map[string]keys{"East": east, "West": west} {
		if _, err := enrollWith(t, c, k.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), name)); err != nil {
			t.Fatal(err)
		}
	}
	_, token := i.Worker(t, "Scanner", "home")
	if _, err := enrollWorker(t, c, worker, token); err != nil {
		t.Fatal(err)
	}
	guard := i.DB.NATSAuth(t)
	for _, k := range []keys{east, worker} {
		if _, err := guard.Exec(t.Context(), `SELECT suspend_from_bus($1, 60000, 7500000)`, k.nkey); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := guard.Exec(t.Context(), `SELECT suspend_from_bus($1, 60000, 7500000)`, newKeys(t).nkey); err == nil {
		t.Error("nobody is told that a stranger is on the bus")
	}
	_, err := renew(t, c, east)
	wantCode(t, "a suspended eye", err, connect.CodeUnavailable)
	_, err = renewWorker(t, c, worker)
	wantCode(t, "a suspended worker", err, connect.CodeUnavailable)
	if _, err := renew(t, c, west); err != nil {
		t.Errorf("another eye gets no JWT: %v", err)
	}
	var n int
	if err := i.DB.App.QueryRow(t.Context(), `SELECT count(*) FROM bus_suspensions
		WHERE until - since BETWEEN interval '14 minutes 59 seconds' AND interval '15 minutes 1 second' AND messages_per_second = 60000`).Scan(&n); err != nil || n != 2 {
		t.Errorf("there are %d suspensions of 15 minutes, want 2 (%v)", n, err)
	}
	if _, err := i.DB.Owner(t).Exec(t.Context(), `UPDATE bus_suspensions SET since = since - interval '16 minutes', until = until - interval '16 minutes'`); err != nil {
		t.Fatal(err)
	}
	if _, err := renew(t, c, east); err != nil {
		t.Errorf("once the time is up, the eye gets no JWT: %v", err)
	}
	if _, err := renewWorker(t, c, worker); err != nil {
		t.Errorf("once the time is up, the worker gets no JWT: %v", err)
	}
	// The JWTs from before stay bad.
	if all, err := keeper.Suspended(guard)(t.Context()); err != nil || len(all) != 2 || all[east.nkey].IsZero() {
		t.Errorf("the NATS server hears of %v, with the error %v", all, err)
	}
	for _, stmt := range []string{`SELECT nkey FROM bus_suspensions`, `DELETE FROM bus_suspensions`, `UPDATE bus_suspensions SET told_at = now()`} {
		var pe *pgconn.PgError
		if _, err := guard.Exec(t.Context(), stmt); !errors.As(err, &pe) || pe.Code != "42501" {
			t.Errorf("%s as nats-auth: got the error %v, want it denied", stmt, err)
		}
	}
}

func TestIntegrationRenew(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	c := dial(t, i)
	k := newKeys(t)
	eye, err := enrollWith(t, c, k.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := renew(t, c, k)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := jwt.DecodeUserClaims(got.GetAccess().GetJwt())
	if err != nil || claims.Subject != k.nkey || got.GetSiteId() != "hq" {
		t.Errorf("renewed to %v at %s, with the error %v", claims, got.GetSiteId(), err)
	}

	stranger := newKeys(t)
	_, err = renew(t, c, stranger)
	wantCode(t, "a key that never enrolled", err, connect.CodePermissionDenied)

	start, err := c.StartRenewal(t.Context(), connect.NewRequest(&enrollv1.StartRenewalRequest{Nkey: k.nkey}))
	if err != nil {
		t.Fatal(err)
	}
	nonce := start.Msg.GetNonce()
	sign := func(by keys, message []byte) []byte {
		t.Helper()
		signature, err := by.user.Sign(message)
		if err != nil {
			t.Fatal(err)
		}
		return signature
	}
	for name, r := range map[string]*enrollv1.RenewRequest{
		"signed by another key": {Nkey: k.nkey, Nonce: nonce, Signature: sign(stranger, enroll.RenewalProof(nonce))},
		"another key's nonce":   {Nkey: stranger.nkey, Nonce: nonce, Signature: sign(stranger, enroll.RenewalProof(nonce))},
		"a nonce of its own":    {Nkey: k.nkey, Nonce: []byte("mine"), Signature: sign(k, enroll.RenewalProof([]byte("mine")))},
		"a bare signature":      {Nkey: k.nkey, Nonce: nonce, Signature: sign(k, nonce)},
		"nothing":               {},
	} {
		_, err := c.Renew(t.Context(), connect.NewRequest(r))
		wantCode(t, name, err, connect.CodeUnauthenticated)
	}

	i.Tx(t, func(tx pgx.Tx) error { return server.RevokeEye(t.Context(), tx, "acme", eye.GetEyeId()) })
	_, err = renew(t, c, k)
	wantCode(t, "a revoked key", err, connect.CodePermissionDenied)
	if err := pgx.BeginFunc(t.Context(), i.DB.App, func(tx pgx.Tx) error {
		return server.RevokeEye(t.Context(), tx, "acme", eye.GetEyeId())
	}); !errors.Is(err, server.ErrNotEnrolled) {
		t.Errorf("revoking it twice: %v", err)
	}
}

func TestIntegrationTokens(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	for name, tt := range map[string]struct {
		request server.TokenRequest
		want    error
	}{
		"no such site": {server.TokenRequest{OrgID: "acme", SiteID: "nope"}, server.ErrNoSite},
		"no such eye":  {server.TokenRequest{OrgID: "acme", EyeID: "nope"}, outbox.ErrNoEye},
		"another's":    {server.TokenRequest{OrgID: "other", SiteID: "hq"}, server.ErrNoSite},
		"for nothing":  {server.TokenRequest{OrgID: "acme"}, nil},
		"for both":     {server.TokenRequest{OrgID: "acme", SiteID: "hq", EyeID: "x"}, nil},
	} {
		err := pgx.BeginFunc(t.Context(), i.DB.App, func(tx pgx.Tx) error {
			_, err := server.CreateToken(t.Context(), tx, i.CA.Cert, tt.request)
			return err
		})
		if err == nil || (tt.want != nil && !errors.Is(err, tt.want)) {
			t.Errorf("%s: %v, want %v", name, err, tt.want)
		}
	}
	// The database never sees the secret.
	token := i.Token(t, server.TokenRequest{SiteID: "hq"})
	var stored []byte
	if err := i.DB.App.QueryRow(t.Context(), `SELECT secret_hash FROM enrollment_tokens`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if want := sha256.Sum256(token.Secret[:]); string(stored) != string(want[:]) {
		t.Errorf("stored %x, want the hash %x", stored, want)
	}
}

const (
	arpSweep      = envelopev1.Method_METHOD_ARP_SWEEP
	arpRefresh    = envelopev1.Method_METHOD_ARP_REFRESH
	ipSweep       = envelopev1.Method_METHOD_IP_SWEEP
	ipv6Probe     = envelopev1.Method_METHOD_IPV6_PROBE
	neighborTable = envelopev1.Method_METHOD_NEIGHBOR_TABLE
	reverseDNS    = envelopev1.Method_METHOD_REVERSE_DNS
)

func every(m envelopev1.Method, d time.Duration) *enrollv1.Schedule {
	return &enrollv1.Schedule{Method: m, Interval: durationpb.New(d)}
}

func never(m envelopev1.Method) *enrollv1.Schedule { return &enrollv1.Schedule{Method: m, Off: true} }

// byDefault is an interface in the address space home whose ranges have nothing set.
func byDefault(name string) *enrollv1.Interface {
	return &enrollv1.Interface{
		Name: name, AddressSpaceId: "home",
		Schedules: []*enrollv1.Schedule{every(ipv6Probe, 30*time.Minute), every(neighborTable, 5*time.Minute), every(reverseDNS, 24*time.Hour)},
		Listening: &enrollv1.Listening{
			AskInterval: durationpb.New(15 * time.Minute),
			Protocols: []envelopev1.PassiveProtocol{
				envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_ARP, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_CDP,
				envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCP, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCPV6,
				envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_LLDP, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_MDNS,
				envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NDP, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NETBIOS,
				envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_SSDP,
			},
		},
	}
}

// TestIntegrationSchedules checks that an eye is told how each range is to be collected, and
// what the ranges on one interface come to together.
func TestIntegrationSchedules(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	k := newKeys(t)
	eye, err := enrollWith(t, dial(t, i), k.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	i.Tx(t, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), `
			INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface, sweep_every, arp_refresh_every,
				ipv6_probe_every, neighbor_table_every, listen, ask_every, reverse_dns, resolvers, packets_per_second) VALUES
			('acme', 'r1', 'hq', 'home', $1, 'attached', '192.0.2.0/25', 'vlan30', '1 hour', NULL, NULL, '10 minutes', '{arp,mdns}', '1 hour', false, '{192.0.2.53,2001:db8::53}', 20),
			('acme', 'r2', 'hq', 'home', $1, 'attached', '192.0.2.128/25', 'vlan30', NULL, '2 minutes', NULL, '3 minutes', '{arp,ssdp}', '20 minutes', true, '{}', NULL),
			('acme', 'r3', 'hq', 'home', $1, 'attached', '198.51.100.0/24', 'vlan31', NULL, NULL, NULL, NULL, '{}', NULL, false, '{}', NULL)`, eye.GetEyeId()); err != nil {
			return err
		}
		if _, err := tx.Exec(t.Context(), `
			INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, anchor, tcp_ports, sweep_every)
			VALUES ('acme', 'r4', 'hq', 'home', $1, 'routed', '203.0.113.0/24', '203.0.113.1', '{}', '2 days')`, eye.GetEyeId()); err != nil {
			return err
		}
		_, err := i.Configs.Write(t.Context(), tx, "acme", eye.GetEyeId(), 0)
		return err
	})
	got, err := config(t, i, eye.GetEyeId(), k, eye.GetApiCurveKey())
	if err != nil {
		t.Fatal(err)
	}
	v6 := netip.MustParseAddr("2001:db8::53").AsSlice()
	wantRanges := []*enrollv1.Range{
		{Schedules: []*enrollv1.Schedule{every(arpSweep, time.Hour), never(arpRefresh), never(reverseDNS)}, ResolverIps: [][]byte{{192, 0, 2, 53}, v6}, PacketsPerSecond: 20},
		{Schedules: []*enrollv1.Schedule{never(arpSweep), every(arpRefresh, 2*time.Minute), every(reverseDNS, 24*time.Hour)}},
		{Schedules: []*enrollv1.Schedule{never(arpSweep), never(arpRefresh), never(reverseDNS)}},
		{Schedules: []*enrollv1.Schedule{every(ipSweep, 48*time.Hour), every(reverseDNS, 24*time.Hour)}},
	}
	if len(got.GetRanges()) != len(wantRanges) {
		t.Fatalf("there are %d ranges, want %d", len(got.GetRanges()), len(wantRanges))
	}
	for n, r := range got.GetRanges() {
		have := &enrollv1.Range{Schedules: r.GetSchedules(), ResolverIps: r.GetResolverIps(), PacketsPerSecond: r.GetPacketsPerSecond()}
		if !proto.Equal(have, wantRanges[n]) {
			t.Errorf("range %s is\n%v\nwant\n%v", r.GetRangeId(), have, wantRanges[n])
		}
	}
	if routed := got.GetRanges()[3].GetRouted(); !routed.GetNoTcp() || len(routed.GetTcpPorts()) != 0 {
		t.Errorf("without ports, the routed range says %v", routed)
	}
	want := &enrollv1.EyeConfig{Interfaces: []*enrollv1.Interface{
		{
			Name: "vlan30", AddressSpaceId: "home",
			Schedules: []*enrollv1.Schedule{never(ipv6Probe), every(neighborTable, 3*time.Minute), every(reverseDNS, 24*time.Hour)},
			Listening: &enrollv1.Listening{
				Protocols: []envelopev1.PassiveProtocol{
					envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_ARP, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_MDNS,
					envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_SSDP,
				},
				AskInterval: durationpb.New(20 * time.Minute),
			},
		},
		{
			Name: "vlan31", AddressSpaceId: "home",
			Schedules: []*enrollv1.Schedule{never(ipv6Probe), never(neighborTable), never(reverseDNS)},
			Listening: &enrollv1.Listening{Quiet: true},
		},
	}}
	if have := (&enrollv1.EyeConfig{Interfaces: got.GetInterfaces()}); !proto.Equal(have, want) {
		t.Errorf("the interfaces are\n%v\nwant\n%v", have, want)
	}

	// What the database doesn't take.
	for name, stmt := range map[string]string{
		"a sweep every second":   `UPDATE ranges SET sweep_every = '1 second'`,
		"an unknown protocol":    `UPDATE ranges SET listen = '{gopher}'`,
		"port 0":                 `UPDATE ranges SET tcp_ports = '{0}'`,
		"port 65536":             `UPDATE ranges SET tcp_ports = '{80,65536}'`,
		"no packets":             `UPDATE ranges SET packets_per_second = 0`,
		"no packets for the eye": `UPDATE eyes SET routed_packets_per_second = 0`,
	} {
		var pe *pgconn.PgError
		if _, err := i.DB.App.Exec(t.Context(), stmt); !errors.As(err, &pe) || pe.Code != "23514" {
			t.Errorf("%s: %v, want a check to fail", name, err)
		}
	}
}

// TestIntegrationConfigContents checks what an eye is told.
func TestIntegrationConfigContents(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	k := newKeys(t)
	eye, err := enrollWith(t, dial(t, i), k.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	var version uint64
	i.Tx(t, func(tx pgx.Tx) (err error) {
		for _, stmt := range []string{
			`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface)
				VALUES ('acme', 'r1', 'hq', 'home', $1, 'attached', '192.0.2.0/24', 'vlan30'),
					('acme', 'r2', 'lab', 'home', $1, 'attached', '2001:db8:1::/64', 'vlan31')`,
			`UPDATE eyes SET routed_packets_per_second = 500 WHERE eye_id = $1`,
			`INSERT INTO owned_networks (org_id, cidr) SELECT 'acme', '203.0.113.0/24' WHERE $1::text IS NOT NULL`,
			`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, anchor)
				VALUES ('acme', 'r3', 'hq', 'home', $1, 'routed', '198.51.100.0/24', '198.51.100.1')`,
			`INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr)
				SELECT 'acme', v.id, v.space, v.cidr::cidr FROM (VALUES
					('x1', NULL, '203.0.113.7/32'), ('x2', 'home', '192.0.2.128/25'), ('x3', 'dmz', '192.0.2.1/32')) AS v (id, space, cidr)
				WHERE $1::text IS NOT NULL`,
		} {
			if _, err := tx.Exec(t.Context(), stmt, eye.GetEyeId()); err != nil {
				return err
			}
		}
		version, err = i.Configs.Write(t.Context(), tx, "acme", eye.GetEyeId(), 0)
		return err
	})
	got, err := config(t, i, eye.GetEyeId(), k, eye.GetApiCurveKey())
	if err != nil {
		t.Fatal(err)
	}
	prefix := func(length uint32, ip ...byte) *envelopev1.IpPrefix {
		return &envelopev1.IpPrefix{NetworkIp: ip, Length: length}
	}
	v6 := make([]byte, 16)
	copy(v6, []byte{0x20, 0x01, 0x0d, 0xb8, 0, 1})
	want := &enrollv1.EyeConfig{
		Version: version, OrgId: "acme", EyeId: eye.GetEyeId(), SiteId: "hq",
		Ranges: []*enrollv1.Range{
			{
				RangeId: "r1", SiteId: "hq", AddressSpaceId: "home", Prefix: prefix(24, 192, 0, 2, 0),
				Reach:     &enrollv1.Range_Attached{Attached: &enrollv1.AttachedRange{Interface: "vlan30"}},
				Schedules: []*enrollv1.Schedule{every(arpSweep, 30*time.Minute), every(arpRefresh, 5*time.Minute), every(reverseDNS, 24*time.Hour)},
			},
			{
				RangeId: "r2", SiteId: "lab", AddressSpaceId: "home", Prefix: prefix(64, v6...),
				Reach: &enrollv1.Range_Attached{Attached: &enrollv1.AttachedRange{Interface: "vlan31"}},
				// ARP is only for IPv4.
				Schedules: []*enrollv1.Schedule{never(arpSweep), never(arpRefresh), every(reverseDNS, 24*time.Hour)},
			},
			{
				RangeId: "r3", SiteId: "hq", AddressSpaceId: "home", Prefix: prefix(24, 198, 51, 100, 0),
				Reach: &enrollv1.Range_Routed{Routed: &enrollv1.RoutedRange{
					AnchorIp: []byte{198, 51, 100, 1}, TcpPorts: []uint32{22, 80, 443, 445, 3389, 8080},
				}},
				Schedules: []*enrollv1.Schedule{every(ipSweep, 30*time.Minute), every(reverseDNS, 24*time.Hour)},
			},
		},
		Interfaces:             []*enrollv1.Interface{byDefault("vlan30"), byDefault("vlan31")},
		OwnedSpace:             []*envelopev1.IpPrefix{prefix(24, 203, 0, 113, 0)},
		RoutedPacketsPerSecond: 500,
		// Not the one in the address space that this eye has nothing to do with.
		Exclusions: []*enrollv1.Exclusion{
			{Prefix: prefix(32, 203, 0, 113, 7)},
			{AddressSpaceId: proto.String("home"), Prefix: prefix(25, 192, 0, 2, 128)},
		},
	}
	if !proto.Equal(got, want) {
		t.Errorf("the config is\n%v\nwant\n%v", got, want)
	}
	if version != 2 {
		t.Errorf("its version is %d, want 2", version)
	}

	// There's nothing to seal a config to once the eye is revoked.
	i.Tx(t, func(tx pgx.Tx) error { return server.RevokeEye(t.Context(), tx, "acme", eye.GetEyeId()) })
	if err := pgx.BeginFunc(context.Background(), i.DB.App, func(tx pgx.Tx) error {
		_, err := i.Configs.Write(t.Context(), tx, "acme", eye.GetEyeId(), 0)
		return err
	}); !errors.Is(err, server.ErrNotEnrolled) {
		t.Errorf("writing a config for a revoked eye: %v", err)
	}
}

// TestIntegrationEnrollDuringChange enrolls an eye while someone excludes a network. Whoever
// comes second has to see what the other one did.
func TestIntegrationEnrollDuringChange(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	c, k := dial(t, i), newKeys(t)
	r := k.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East")

	change, err := i.DB.App.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = change.Rollback(context.Background()) }()
	// Exercise the shared lock against enrollment through server.LockSettings.
	if err := db.LockSettings(t.Context(), change, "acme"); err != nil {
		t.Fatal(err)
	}
	type answer struct {
		eye *enrollv1.EnrollResponse
		err error
	}
	enrolled := make(chan answer, 1)
	go func() {
		eye, err := enrollWith(t, c, r)
		enrolled <- answer{eye, err}
	}()
	// Until the eye waits for the change to finish.
	for deadline := time.Now().Add(20 * time.Second); ; {
		var waiting bool
		if err := i.DB.App.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_database d ON d.oid = l.database
			WHERE d.datname = current_database() AND l.locktype = 'advisory' AND NOT l.granted)`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the eye didn't wait")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := change.Exec(t.Context(), `INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x', '203.0.113.7/32')`); err != nil {
		t.Fatal(err)
	}
	if err := change.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	a := <-enrolled
	if a.err != nil {
		t.Fatal(a.err)
	}
	got, err := config(t, i, a.eye.GetEyeId(), k, a.eye.GetApiCurveKey())
	if err != nil {
		t.Fatal(err)
	}
	if len(got.GetExclusions()) != 1 {
		t.Errorf("the eye's first config has the exclusions %v, want the new one", got.GetExclusions())
	}
}

// TestIntegrationChangeDuringEnrollment changes the settings while an eye that has been here before enrolls again.
// After a restore, the eye can have a newer config than any that the database knows, and ignores whatever isn't
// newer still. The change has to know that, although the enrollment isn't over when it begins.
func TestIntegrationChangeDuringEnrollment(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	c, k := dial(t, i), newKeys(t)
	eye, err := enrollWith(t, c, k.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	const had = 50
	again := newKeys(t).request(t, i.Token(t, server.TokenRequest{EyeID: eye.GetEyeId()}), "")
	enrollment, err := i.DB.Enrollment(t).Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = enrollment.Rollback(context.Background()) }()
	var outcome string
	if err := enrollment.QueryRow(t.Context(), `SELECT outcome FROM enroll_eye($1, $2, $3, '', $4, $5)`,
		enroll.SecretHash(again.GetTokenSecret()), again.GetNkey(), again.GetCurveKey(), had, db.NewID()).Scan(&outcome); err != nil || outcome != "enrolled" {
		t.Fatalf("enrolling again: %q, %v", outcome, err)
	}

	type answer struct {
		version uint64
		err     error
	}
	written := make(chan answer, 1)
	go func() {
		var a answer
		a.err = pgx.BeginFunc(context.Background(), i.DB.App, func(tx pgx.Tx) (err error) {
			a.version, err = i.Configs.Write(t.Context(), tx, "acme", eye.GetEyeId(), 0)
			return err
		})
		written <- a
	}()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		var waiting bool
		if err := i.DB.App.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0)`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if len(written) > 0 || time.Now().After(deadline) {
			t.Fatal("the change didn't wait")
		}
	}
	if err := enrollment.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if a := <-written; a.err != nil || a.version <= had {
		t.Errorf("the change wrote version %d, %v, and the eye ignores all up to %d", a.version, a.err, had)
	}
}
