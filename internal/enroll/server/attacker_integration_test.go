//go:build integration

package server_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
	"github.com/melonsmasher/panoptes/internal/relay"
)

// These tests are somebody who has taken over the process that eyes enroll with. They have what
// that process has: its login for the database, and its keys.

// robbery is an installation that's worth it. The eye east polls a router and a switch, and there's
// a channel for notifications with a password.
type robbery struct {
	*enrolltest.Installation
	eastKeys, westKeys keys
	east, west         *enrollv1.EnrollResponse
	// db is connected with the login that migrate makes for the process. There's no superuser behind
	// it.
	db *pgxpool.Pool
}

func newRobbery(t *testing.T) *robbery {
	t.Helper()
	r := &robbery{Installation: enrolltest.Start(t, enrolltest.Options{}), eastKeys: newKeys(t), westKeys: newKeys(t)}
	c := dial(t, r.Installation)
	var err error
	if r.east, err = enrollWith(t, c, r.eastKeys.request(t, r.Token(t, server.TokenRequest{SiteID: "hq"}), "East")); err != nil {
		t.Fatal(err)
	}
	if r.west, err = enrollWith(t, c, r.westKeys.request(t, r.Token(t, server.TokenRequest{SiteID: "hq"}), "West")); err != nil {
		t.Fatal(err)
	}
	addDevices(t, r.Installation, server.NewDeviceSecrets(enrolltest.Secrets(t)), r.east.GetEyeId())
	r.Tx(t, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), `INSERT INTO notification_channels (org_id, channel_id, name, kind, config, secret)
			VALUES ('acme', 'ch', 'Pager', 'webhook', '{}', 'sealed')`); err != nil {
			return err
		}
		_, err := r.Configs.Write(t.Context(), tx, "acme", r.east.GetEyeId(), 0)
		return err
	})

	user := "enrollment_" + strings.ToLower(db.NewID())
	t.Cleanup(func() {
		conn, err := pgx.Connect(context.Background(), r.DB.SuperURL)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = conn.Close(context.Background()) }()
		if _, err := conn.Exec(context.Background(), "DROP ROLE IF EXISTS "+user); err != nil {
			t.Error(err)
		}
	})
	if err := db.EnsureEnrollmentLogin(t.Context(), r.DB.SuperURL, user, "a password"); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(r.DB.SuperURL)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(user, "a password")
	if r.db, err = db.Open(t.Context(), db.Config{URL: u.String(), MaxConns: 2}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.db.Close) // before the login goes
	return r
}

// denied checks that the database refuses a statement, for want of a privilege.
func (r *robbery) denied(t *testing.T, sql string, args ...any) {
	t.Helper()
	tx, err := r.db.Begin(t.Context()) // for LOCK TABLE, which has to be in one
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	_, err = tx.Exec(t.Context(), sql, args...)
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "42501" { // insufficient_privilege
		t.Errorf("%s: got the error %v, want it denied", sql, err)
	}
}

// polled returns the devices in the newest config of an eye, as the holder of these keys sees them.
func (r *robbery) polled(t *testing.T, eyeID string, k keys) ([]*enrollv1.InfrastructureDevice, error) {
	t.Helper()
	c, err := config(t, r.Installation, eyeID, k, r.east.GetApiCurveKey())
	return c.GetInfrastructureDevices(), err
}

func TestIntegrationAttackerInTheDatabase(t *testing.T) {
	t.Parallel()
	r := newRobbery(t)
	east, own := r.east.GetEyeId(), newKeys(t)

	// No table can be read or written, whatever is in it, now or later.
	rows, err := r.DB.Owner(t).Query(t.Context(), `SELECT c.relname::text, c.relkind IN ('v', 'm') FROM pg_class c
		WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm') AND c.relname <> 'goose_db_version' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	var table string
	var view bool
	views := map[string]bool{}
	if _, err := pgx.ForEachRow(rows, []any{&table, &view}, func() error { views[table] = view; return nil }); err != nil {
		t.Fatal(err)
	}
	for _, must := range []string{"infrastructure_snmp", "infrastructure_vrfs", "snmp_logins", "notification_channels", "matrix_crypto", "eye_configs", "eye_keys", "enrollment_tokens", "outbox", "ranges"} {
		if _, ok := views[must]; !ok {
			t.Errorf("there's no table %s", must)
		}
	}
	for table, view := range views {
		name := pgx.Identifier{table}.Sanitize()
		r.denied(t, "SELECT FROM "+name)
		if view {
			continue // the database may refuse to write to it for another reason
		}
		r.denied(t, "DELETE FROM "+name)
		r.denied(t, "INSERT INTO "+name+" DEFAULT VALUES")
		r.denied(t, "LOCK TABLE "+name+" IN SHARE MODE")
	}
	rows, err = r.db.Query(t.Context(), `SELECT c.relname::text FROM pg_class c
		WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm')
			AND (has_table_privilege(c.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER') OR has_any_column_privilege(c.oid, 'SELECT, INSERT, UPDATE, REFERENCES')) ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	// That one has only the schema's version, which every process checks when it starts.
	if open, err := pgx.CollectRows(rows, pgx.RowTo[string]); err != nil || !slices.Equal(open, []string{"goose_db_version"}) {
		t.Errorf("it has privileges on %v (%v), want only the schema's version", open, err)
	}
	// What's worth trying in particular.
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`SELECT credentials FROM infrastructure_snmp`, nil},
		{`SELECT credentials FROM snmp_logins`, nil},
		{`SELECT snmp_community FROM infrastructure_vrfs`, nil},
		{`SELECT secret FROM notification_channels`, nil},
		{`SELECT payload FROM eye_configs`, nil},
		{`UPDATE infrastructure_devices SET poller_eye_id = $1`, []any{r.west.GetEyeId()}},
		{`UPDATE infrastructure_devices SET address = '192.0.2.66'`, nil},
		{`INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key) VALUES ('acme', $1, $2, $3)`, []any{east, own.nkey, own.curvePublic}},
		{`UPDATE eye_keys SET curve_key = $1`, []any{own.curvePublic}},
		{`UPDATE eye_keys SET revoked_at = now()`, nil},
		{`UPDATE eyes SET config_incomplete_since = now()`, nil},
		{`SELECT secret_hash FROM enrollment_tokens`, nil},
		{`INSERT INTO enrollment_tokens (org_id, token_id, site_id, eye_id, secret_hash, expires_at) VALUES ('acme', 't', 'hq', $1, sha256('x'), now() + interval '1 hour')`, []any{east}},
		{`UPDATE enrollment_tokens SET used_at = now(), used_by_eye_id = $1`, []any{east}},
		{`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', 'w', 'home')`, nil},
		{`SELECT secret_hash FROM enrichment_uploads`, nil},
		{`INSERT INTO enrichment_uploads (org_id, upload_id, job_id, secret_hash, max_bytes, expires_at) VALUES ('acme', 'u', 'j', sha256('x'), 1, 'infinity')`, nil},
		{`UPDATE enrichment_uploads SET expires_at = 'infinity', taken_at = NULL`, nil},
		{`UPDATE active_services SET screenshot_id = 'u'`, nil},
		{`SET ROLE ` + db.AppRole, nil},
		{`SET SESSION AUTHORIZATION ` + db.AppRole, nil},
		{`GRANT ` + db.AppRole + ` TO CURRENT_USER`, nil},
		{`GRANT SELECT ON eye_configs TO CURRENT_USER`, nil},
		{`CREATE TABLE mine (id int)`, nil},
		{`CREATE FUNCTION mine() RETURNS int LANGUAGE sql AS 'SELECT 1'`, nil},
		{`CREATE OR REPLACE FUNCTION enrolled_eye(p_nkey text) RETURNS TABLE (org_id text, site_id text, eye_id text) LANGUAGE sql AS 'SELECT 1, 2, 3'`, nil},
		{`SELECT maintain_partitions('events', 'month', '1 second')`, nil},
		{`SELECT pg_read_file('/etc/passwd')`, nil},
		{`COPY (SELECT 1) TO PROGRAM 'true'`, nil},
	} {
		r.denied(t, stmt.sql, stmt.args...)
	}

	// The functions are all there is.
	rows, err = r.db.Query(t.Context(), `SELECT p.proname::text FROM pg_proc p
		WHERE p.pronamespace = 'public'::regnamespace AND has_function_privilege(p.oid, 'EXECUTE') ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	functions, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"cancelled_jobs", "check_worker", "enroll_eye", "enroll_worker", "enrolled_eye", "enrolled_worker", "note_bus_names", "note_guard_problem", "note_guard_reach", "note_upload", "note_worker_blocks", "note_worker_joined", "note_worker_places", "note_worker_sites", "open_upload", "share_routers", "shares_of_workers", "sites_of_worker", "suspended_until", "worker_block_stops", "worker_shares"}; !slices.Equal(functions, want) {
		t.Errorf("it may call %v, want %v", functions, want)
	}
}

// The attacker has a good token, and uses it to hold the lock that everybody needs who changes
// settings. The api ends that.
func TestIntegrationAttackerHoldsTheLock(t *testing.T) {
	t.Parallel()
	r := newRobbery(t)
	tx, err := r.db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(t.Context(), `SET LOCAL statement_timeout = 0; SET LOCAL idle_in_transaction_session_timeout = 0`); err != nil {
		t.Fatal(err)
	}
	token := r.Token(t, server.TokenRequest{EyeID: r.east.GetEyeId()})
	if outcome, _, err := enrollAs(t.Context(), tx, token, newKeys(t), ""); err != nil || outcome != "enrolled" {
		t.Fatalf("the outcome is %q, with the error %v", outcome, err)
	}

	start := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	if err := pgx.BeginFunc(ctx, r.DB.App, func(tx pgx.Tx) error { return server.LockSettings(ctx, tx, "acme") }); err != nil {
		t.Fatalf("nobody can change settings any more: %v", err)
	}
	if waited := time.Since(start); waited < 5*time.Second {
		t.Errorf("the lock was free after %v, so this tests nothing", waited)
	}
	if err := tx.Commit(t.Context()); err == nil {
		t.Error("the attacker's transaction was committed all the same")
	}
	// The token is still good, for the host that it was made for.
	if _, err := enrollWith(t, dial(t, r.Installation), newKeys(t).request(t, token, "")); err != nil {
		t.Errorf("the real eye can't enroll: %v", err)
	}
}

// enrollAs calls the function as the attacker, with the secret of a token.
func enrollAs(ctx context.Context, q db.Querier, token enroll.Token, k keys, name string) (outcome string, eyeID *string, err error) {
	err = q.QueryRow(ctx, `SELECT outcome, o_eye_id FROM enroll_eye($1, $2, $3, $4, 0, $5)`,
		enroll.SecretHash(token.Secret[:]), k.nkey, k.curvePublic, name, db.NewID()).Scan(&outcome, &eyeID)
	return outcome, eyeID, err
}

// Without a token that's good, the functions change nothing.
func TestIntegrationAttackerWithoutAToken(t *testing.T) {
	t.Parallel()
	r := newRobbery(t)
	east, ctx := r.east.GetEyeId(), t.Context()

	used := r.Token(t, server.TokenRequest{EyeID: east})
	again := newKeys(t) // the real eye
	if _, err := enrollWith(t, dial(t, r.Installation), again.request(t, used, "")); err != nil {
		t.Fatal(err)
	}
	var revoked server.NewToken
	r.Tx(t, func(tx pgx.Tx) (err error) {
		if revoked, err = server.CreateToken(ctx, tx, r.CA.Cert, server.TokenRequest{OrgID: "acme", EyeID: east}); err != nil {
			return err
		}
		return server.RevokeToken(ctx, tx, "acme", revoked.ID)
	})
	// A transaction that has been open since before the token expired. To it, now() is still then.
	old, err := r.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = old.Rollback(context.Background()) }()
	if _, err := old.Exec(ctx, `SELECT now()`); err != nil {
		t.Fatal(err)
	}
	expired := r.Token(t, server.TokenRequest{EyeID: east, TTL: 100 * time.Millisecond})
	time.Sleep(200 * time.Millisecond)

	before := configsWritten(t, r.Installation, east)
	for _, tt := range []struct {
		what  string
		q     db.Querier
		token enroll.Token
		want  string
	}{
		{"a token that nobody made", r.db, enroll.NewToken(r.CA.Cert), "unknown"},
		{"one that the real eye has used", r.db, used, "used"},
		{"one that was revoked", r.db, revoked.Token, "revoked"},
		{"one that has expired", r.db, expired, "expired"},
		{"one that has expired, in an old transaction", old, expired, "expired"},
		{"one that has been used, in that transaction", old, used, "used"},
		{"one that was revoked, in that transaction", old, revoked.Token, "revoked"},
	} {
		if outcome, id, err := enrollAs(ctx, tt.q, tt.token, newKeys(t), "Mine"); err != nil || outcome != tt.want {
			t.Errorf("%s: the outcome is %q for %v, with the error %v; want %q", tt.what, outcome, id, err, tt.want)
		}
	}
	// That transaction goes on, and still nobody has to wait for it.
	r.Tx(t, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '1s'`)
		return errors.Join(err, server.LockSettings(ctx, tx, "acme"))
	})
	// Tables of the attacker's own don't get in the way of the real ones.
	conn, err := r.db.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	defer func() {
		// Once a connection is closed, Postgres takes a moment to remove its temporary tables. Until then, the
		// attacker's login can't be dropped.
		if _, err := conn.Exec(context.Background(), `DROP TABLE IF EXISTS pg_temp.enrollment_tokens`); err != nil {
			t.Error(err)
		}
	}()
	for _, stmt := range []string{
		`CREATE TEMP TABLE enrollment_tokens (org_id text, token_id text, eye_id text, site_id text, secret_hash bytea, used_at timestamptz, revoked_at timestamptz, expires_at timestamptz)`,
		`INSERT INTO pg_temp.enrollment_tokens VALUES ('acme', 't', '` + east + `', 'hq', sha256('x'), NULL, NULL, 'infinity')`,
		`SET search_path = pg_temp, public`,
	} {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	k := newKeys(t)
	var outcome string
	if err := conn.QueryRow(ctx, `SELECT outcome FROM public.enroll_eye(sha256('x'), $1, $2, '', 0, 'x')`, k.nkey, k.curvePublic).Scan(&outcome); err != nil || outcome != "unknown" {
		t.Errorf("with a table of its own, the outcome is %q, with the error %v", outcome, err)
	}

	// The real eye never noticed, and the next config is still for it alone.
	r.Tx(t, func(tx pgx.Tx) error { _, err := r.Configs.Write(ctx, tx, "acme", east, 0); return err })
	if n := configsWritten(t, r.Installation, east); n != before+1 {
		t.Errorf("there are %d configs, want %d", n, before+1)
	}
	if d, err := r.polled(t, east, again); err != nil || len(d) != 2 || !proto.Equal(d[0].GetCredentials(), user("router")) {
		t.Errorf("the real eye gets %v, with the error %v", d, err)
	}
}

// What eyes are told goes over the message bus. Even somebody who can read all of that gets nothing
// out of it, and can't make an eye take a config.
func TestIntegrationAttackerOnTheBus(t *testing.T) {
	t.Parallel()
	r := newRobbery(t)
	js, err := jetstream.New(r.NATS.Admin(t))
	if err != nil {
		t.Fatal(err)
	}
	bucket, err := js.KeyValue(t.Context(), wire.EyeConfigBucket)
	if err != nil {
		t.Fatal(err)
	}
	east := r.east.GetEyeId()
	var stolen []byte
	eventually(t, "the config with the credentials is in the bucket", func() bool {
		entry, err := bucket.Get(t.Context(), "acme."+east)
		if err != nil {
			return false
		}
		stolen = entry.Value()
		var newest []byte
		if err := r.DB.App.QueryRow(t.Context(), `SELECT payload FROM eye_configs WHERE eye_id = $1 ORDER BY version DESC LIMIT 1`, east).Scan(&newest); err != nil {
			t.Fatal(err)
		}
		return string(newest) == string(stolen)
	})
	for _, secret := range []string{"priv of", "tenants only", "192.0.2.1", "router"} {
		if strings.Contains(string(stolen), secret) {
			t.Errorf("%q can be read on the bus", secret)
		}
	}
	sealed := &enrollv1.SealedEyeConfig{}
	if err := proto.Unmarshal(stolen, sealed); err != nil {
		t.Fatal(err)
	}
	own := newKeys(t)
	if c, err := (enroll.Opener{OrgID: "acme", EyeID: east, Key: own.curve, API: r.east.GetApiCurveKey()}).Open(sealed); !errors.Is(err, enroll.ErrNotOurs) {
		t.Errorf("the attacker opened the eye's config: %v, %v", c, err)
	}
	if c, err := (enroll.Opener{OrgID: "acme", EyeID: east, Key: r.eastKeys.curve, API: r.east.GetApiCurveKey()}).Open(sealed); err != nil || len(c.GetInfrastructureDevices()) != 2 {
		t.Errorf("the eye itself opens %v, with the error %v", c, err)
	}

	// Something else could be published instead. But eyes only take what the api's key has sealed.
	forged, err := enroll.SealConfig(&enrollv1.EyeConfig{Version: 99, OrgId: "acme", EyeId: east, SiteId: "hq"}, own.curve, r.eastKeys.curvePublic)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := (enroll.Opener{OrgID: "acme", EyeID: east, Key: r.eastKeys.curve, API: r.east.GetApiCurveKey()}).Open(forged); !errors.Is(err, enroll.ErrNotOurs) {
		t.Errorf("the eye takes the attacker's config: %v, %v", c, err)
	}
}

// The process signs the JWTs of eyes and workers, and that's all its keys are good for. Whoever has
// them can pretend to be any eye or worker, but not the relay or any other central service. The whole
// of what the keys allow is in the tests of the permissions.
func TestIntegrationAttackerIsNoService(t *testing.T) {
	t.Parallel()
	r := newRobbery(t)
	east := r.east.GetEyeId()
	js, err := jetstream.New(r.NATS.Admin(t))
	if err != nil {
		t.Fatal(err)
	}
	streams := func() map[string]jetstream.StreamConfig {
		t.Helper()
		all := map[string]jetstream.StreamConfig{}
		list := js.ListStreams(t.Context())
		for info := range list.Info() {
			all[info.Config.Name] = info.Config
		}
		if err := list.Err(); err != nil {
			t.Fatal(err)
		}
		return all
	}
	// The relay makes them one after the other while all of this starts, and the bucket for the eyes' configs last.
	eventually(t, "all streams are there", func() bool { return len(streams()) == len(relay.Streams(1))+1 })
	before := streams()

	publish := map[string]string{
		"$JS.API.INFO": "", "$JS.API.STREAM.NAMES": "", "$JS.API.STREAM.LIST": "",
		"$JS.API.STREAM.CREATE.MINE":                   `{"name":"MINE","subjects":["mine"],"sources":[{"name":"OBS"}]}`,
		"$KV.eye-config.acme." + east:                  "mine",
		"evt.acme.device.new":                          "mine",
		"enrich.acme.home.device":                      "mine",
		"idx.acme.device":                              "mine",
		"cmd.acme." + east:                             "mine",
		"_INBOX.x":                                     "mine",
		"$SYS.REQ.CLAIMS.UPDATE":                       "mine",
		"$JS.API.CONSUMER.MSG.NEXT.OBS.ingest":         "1",
		"$JS.API.CONSUMER.MSG.NEXT.RESULTS.results":    "1",
		"$JS.API.CONSUMER.MSG.NEXT.EVT.notifier":       "1",
		"$JS.API.STREAM.MSG.GET.KV_eye-config":         `{"last_by_subj":"$KV.eye-config.acme.` + east + `"}`,
		"$JS.API.DIRECT.GET.KV_eye-config":             `{"last_by_subj":"$KV.eye-config.acme.` + east + `"}`,
		"$JS.API.CONSUMER.DELETE.OBS.ingest":           "",
		"$JS.API.CONSUMER.CREATE.OBS.mine":             `{"stream_name":"OBS","config":{"name":"mine","deliver_subject":"cmd.acme.mine"}}`,
		"$JS.API.CONSUMER.CREATE.KV_eye-config.mine.>": `{"stream_name":"KV_eye-config","config":{"name":"mine","deliver_subject":"cmd.acme.mine"}}`,
	}
	for stream := range before {
		publish["$JS.API.STREAM.INFO."+stream] = ""
		publish["$JS.API.STREAM.DELETE."+stream] = ""
		publish["$JS.API.STREAM.PURGE."+stream] = ""
		publish["$JS.API.STREAM.UPDATE."+stream] = `{"name":"` + stream + `","subjects":["mine"]}`
	}
	subscribe := []string{">", "obs.>", "results.>", "evt.>", "hb.>", "$KV.>", "_INBOX.>", "$JS.API.>", "$SYS.>"}

	for kind, tags := range map[natsauth.Kind][]string{
		natsauth.Eyes:    {"org:*", "org:acme", "site:*", "site:hq", "eye:*", "eye:>", "eye:" + east, "eye:" + r.west.GetEyeId()},
		natsauth.Workers: {"org:*", "org:acme", "worker:*", "worker:>", "worker:w1", "space:*", "space:home"},
	} {
		user, nkey := natstest.NewUser(t)
		var mu sync.Mutex
		var refused []string
		nc, err := nats.Connect(r.NATS.URL(), append(
			natstest.Login(user, nkey, r.NATS.Forge(t, kind, nkey, func(c *jwt.UserClaims) { c.Tags = tags })),
			nats.ErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, err error) {
				mu.Lock()
				defer mu.Unlock()
				refused = append(refused, err.Error())
			}))...)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(nc.Close)
		var want []string
		for subject, body := range publish {
			if err := nc.PublishRequest(subject, natsauth.InboxPrefix(nkey)+".x", []byte(body)); err != nil {
				t.Fatal(err)
			}
			want = append(want, fmt.Sprintf("Publish to %q", subject))
		}
		for _, subject := range subscribe {
			if _, err := nc.SubscribeSync(subject); err != nil {
				t.Fatal(err)
			}
			want = append(want, fmt.Sprintf("Subscription to %q", subject))
		}
		if err := nc.FlushTimeout(10 * time.Second); err != nil {
			t.Fatal(err)
		}
		missing := func() (left []string) {
			mu.Lock()
			defer mu.Unlock()
			for _, w := range want {
				if !slices.ContainsFunc(refused, func(got string) bool { return strings.HasSuffix(got, w) }) {
					left = append(left, w)
				}
			}
			return left
		}
		for deadline := time.Now().Add(10 * time.Second); len(missing()) > 0 && time.Now().Before(deadline); {
			time.Sleep(10 * time.Millisecond)
		}
		if left := missing(); len(left) > 0 {
			t.Errorf("the key for %ss allows these: %v", kind, left)
		}

		// A JWT that asks for more isn't good for anything.
		all := jwt.Permission{Allow: jwt.StringList{">"}}
		user, nkey = natstest.NewUser(t)
		greedy := r.NATS.Forge(t, kind, nkey, func(c *jwt.UserClaims) { c.Permissions = jwt.Permissions{Pub: all, Sub: all} })
		if nc, err := nats.Connect(r.NATS.URL(), natstest.Login(user, nkey, greedy)...); !natstest.Refused(err) {
			t.Errorf("the key for %ss signed a JWT that allows everything, and the server said: %v", kind, err)
			if err == nil {
				nc.Close()
			}
		}
	}
	if diff := cmp.Diff(before, streams()); diff != "" {
		t.Errorf("the streams have changed (-before +after):\n%s", diff)
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
	}
}

// unapproved returns the events about keys that nobody let in.
func (r *robbery) unapproved(t *testing.T) (events []*eventsv1.EyeUnapproved) {
	t.Helper()
	rows, err := r.DB.App.Query(t.Context(), `SELECT event FROM events WHERE type = 'eye.unapproved' ORDER BY occurred_at`)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range raw {
		ev := &eventsv1.Event{}
		if err := proto.Unmarshal(b, ev); err != nil {
			t.Fatal(err)
		}
		events = append(events, ev.GetEyeUnapproved())
	}
	return events
}

// The second line of defense: somebody got further, and can write to the table of keys. The api
// asks for an administrator's token all the same.
func TestIntegrationKeysThatNobodyLetIn(t *testing.T) {
	t.Parallel()
	r := newRobbery(t)
	east, west, ctx := r.east.GetEyeId(), r.west.GetEyeId(), t.Context()
	app := r.DB.App
	// swap puts keys in the place of the eye's, enrolled at the same moment as a token was used.
	swap := func(k keys, usedAt string, args ...any) error {
		return pgx.BeginFunc(ctx, app, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `UPDATE eye_keys SET revoked_at = now() WHERE eye_id = $1 AND revoked_at IS NULL`, east); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at) VALUES ('acme', $1, $2, $3, `+usedAt+`)`,
				append([]any{east, k.nkey, k.curvePublic}, args...)...)
			return err
		})
	}
	write := func() {
		t.Helper()
		r.Tx(t, func(tx pgx.Tx) error { _, err := r.Configs.Write(ctx, tx, "acme", east, 0); return err })
	}
	// nothing checks that the keys get no secret.
	nothing := func(what string, k keys) {
		t.Helper()
		devices, err := r.polled(t, east, k)
		if err != nil || len(devices) != 2 {
			t.Fatalf("%s: the config has %v, with the error %v", what, devices, err)
		}
		for _, d := range devices {
			if d.Credentials != nil || d.GetCredentialsPending() || !d.GetCredentialsWithheld() ||
				slices.ContainsFunc(d.GetVrfs(), func(v *enrollv1.SnmpVrf) bool { return v.GetCommunity() != "" }) {
				t.Errorf("%s: it has a secret, or doesn't say that it's withheld: %v", what, d)
			}
		}
		if incomplete(t, r.Installation, east) {
			t.Errorf("%s: the api would go on writing configs", what)
		}
	}

	// The api finds out by itself, even if nobody asks it for a config.
	first := newKeys(t)
	if err := swap(first, `now()`); err != nil {
		t.Fatal(err)
	}
	f := &server.Finisher{Configs: r.Configs, Pool: app, Log: slog.New(slog.DiscardHandler)}
	if err := f.Finish(ctx); err != nil {
		t.Fatal(err)
	}
	nothing("without a token", first)
	events := r.unapproved(t)
	if len(events) != 1 || events[0].GetEyeId() != east || events[0].GetSiteId() != "hq" || events[0].GetName() != "East" || events[0].GetEnrolledAt() == nil {
		t.Errorf("the log has %v, want one event about East", events)
	}
	var published int
	if err := app.QueryRow(ctx, `SELECT (SELECT count(*) FROM outbox WHERE subject = 'evt.acme.eye.unapproved')
		+ (SELECT count(*) FROM eye_keys WHERE eye_id = $1 AND revoked_at IS NULL AND NOT approved)`, east).Scan(&published); err != nil || published == 0 {
		t.Errorf("neither the event nor the mark is there: %v", err)
	}
	// It's said once, and there's no more to do.
	written := configsWritten(t, r.Installation, east)
	if err := f.Finish(ctx); err != nil || configsWritten(t, r.Installation, east) != written {
		t.Errorf("the api writes another config for the same key: %v", err)
	}
	write()
	nothing("with the next config", first)
	if n := len(r.unapproved(t)); n != 1 {
		t.Errorf("there are %d events about one key, want 1", n)
	}

	// Another eye's token is no good, nor is one that isn't used yet, nor one that the eye used for
	// other keys.
	second := newKeys(t)
	if err := swap(second, `(SELECT used_at FROM enrollment_tokens WHERE used_by_eye_id = $4)`, west); err != nil {
		t.Fatal(err)
	}
	r.Token(t, server.TokenRequest{EyeID: east})
	write()
	nothing("with another eye's token", second)
	if err := swap(newKeys(t), `(SELECT used_at FROM enrollment_tokens WHERE used_by_eye_id = $1)`); err == nil {
		t.Error("two keys of an eye can go by one token")
	}

	// The administrator makes a token, and the real eye is back, with everything.
	good := newKeys(t)
	token := r.Token(t, server.TokenRequest{EyeID: east})
	if _, err := enrollWith(t, dial(t, r.Installation), good.request(t, token, "")); err != nil {
		t.Fatal(err)
	}
	if d, err := r.polled(t, east, good); err != nil || len(d) != 2 || !proto.Equal(d[1].GetCredentials(), user("switch")) {
		t.Errorf("the eye gets %v, with the error %v", d, err)
	}
	// It stays that way when the tokens are deleted, as they are along with a site.
	if _, err := r.DB.Owner(t).Exec(ctx, `DELETE FROM enrollment_tokens`); err != nil {
		t.Fatal(err)
	}
	write()
	if d, err := r.polled(t, east, good); err != nil || len(d) != 2 || !proto.Equal(d[1].GetCredentials(), user("switch")) {
		t.Errorf("without its token, the eye gets %v, with the error %v", d, err)
	}
	// Somebody swaps the keys after that.
	third := newKeys(t)
	if err := swap(third, `now()`); err != nil {
		t.Fatal(err)
	}
	write()
	nothing("after a good token was used", third)
	if n := len(r.unapproved(t)); n != 3 {
		t.Errorf("there are %d events, want one for each of 3 keys", n)
	}
}

// What's left: while an eye really enrolls, the process has the secret of a token that's good. An
// attacker in there can use it for keys of their own.
func TestIntegrationAttackerWithAGoodToken(t *testing.T) {
	t.Parallel()
	r := newRobbery(t)
	east := r.east.GetEyeId()
	token, mine := r.Token(t, server.TokenRequest{EyeID: east}), newKeys(t)
	if outcome, id, err := enrollAs(t.Context(), r.db, token, mine, ""); err != nil || outcome != "enrolled" || *id != east {
		t.Fatalf("the outcome is %q, with the error %v", outcome, err)
	}
	eventually(t, "the api writes a config", func() bool { return !incomplete(t, r.Installation, east) })
	if d, err := r.polled(t, east, mine); err != nil || len(d) != 2 || d[0].Credentials == nil {
		t.Errorf("this isn't true any more, so the decision record needs a change: %v, %v", d, err)
	}
	// It's good for that one eye, once.
	if outcome, _, err := enrollAs(t.Context(), r.db, token, newKeys(t), ""); err != nil || outcome != "used" {
		t.Errorf("the second time, the outcome is %q, with the error %v", outcome, err)
	}
	if _, err := r.polled(t, r.west.GetEyeId(), mine); !errors.Is(err, enroll.ErrNotOurs) {
		t.Errorf("the keys open another eye's config: %v", err)
	}
	// And the real eye can tell: the token is used up, and its old keys are no good.
	if _, err := enrollWith(t, dial(t, r.Installation), newKeys(t).request(t, token, "")); err == nil {
		t.Error("the real eye enrolled with a token that somebody else has used")
	}
}

// Uploads give an attacker nothing without a secret, and with one, a single place in the inbox. An
// upload that has run out or been taken stays that way.
func TestIntegrationAttackerWithUploads(t *testing.T) {
	t.Parallel()
	r := newRobbery(t)
	for id, sql := range map[string]string{"good": "now() + interval '1 hour', NULL", "late": "now() - interval '1 second', NULL", "gone": "now() + interval '1 hour', now()"} {
		if _, err := r.DB.App.Exec(t.Context(), `INSERT INTO enrichment_uploads (org_id, upload_id, job_id, secret_hash, max_bytes, expires_at, taken_at)
			SELECT 'acme', $1::text, 'j', sha256(convert_to($1::text, 'UTF8')), 100, `+sql, id); err != nil {
			t.Fatal(err)
		}
	}
	for secret, good := range map[string]bool{"good": true, "late": false, "gone": false, "nobody's": false} {
		var opens, notes bool
		if err := r.db.QueryRow(t.Context(), `SELECT EXISTS (SELECT FROM open_upload(sha256(convert_to($1::text, 'UTF8')))), note_upload(sha256(convert_to($1::text, 'UTF8')))`,
			secret).Scan(&opens, &notes); err != nil {
			t.Fatal(err)
		}
		if opens != good || notes != good {
			t.Errorf("the secret %q opens an upload: %v, and notes one: %v", secret, opens, notes)
		}
	}
	// Without a good secret there's no lock either, so nobody has to wait.
	tx, err := r.db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	for _, secret := range []string{"late", "gone", "nobody's"} {
		if _, err := tx.Exec(t.Context(), `SELECT note_upload(sha256(convert_to($1::text, 'UTF8')))`, secret); err != nil {
			t.Fatal(err)
		}
	}
	var free int
	if err := r.DB.App.QueryRow(t.Context(), `WITH q AS (SELECT upload_id FROM enrichment_uploads FOR UPDATE SKIP LOCKED) SELECT count(*) FROM q`).Scan(&free); err != nil || free != 3 {
		t.Errorf("%d of the 3 uploads aren't locked, %v", free, err)
	}
}

// A secret opens the upload that it was made for, and says nothing about any other. Two
// organizations can even have uploads of the same name.
func TestIntegrationAttackerWithSomebodysUpload(t *testing.T) {
	t.Parallel()
	r := newRobbery(t)
	if _, err := r.DB.App.Exec(t.Context(), `INSERT INTO organizations (org_id, name) VALUES ('other', 'Other')`); err != nil {
		t.Fatal(err)
	}
	for secret, at := range map[string][2]string{"mine": {"acme", "shot"}, "a neighbor's": {"acme", "shot-2"}, "theirs": {"other", "shot"}} {
		if _, err := r.DB.App.Exec(t.Context(), `INSERT INTO enrichment_uploads (org_id, upload_id, job_id, secret_hash, max_bytes, expires_at)
			VALUES ($1, $2, 'j', sha256(convert_to($3::text, 'UTF8')), 100, now() + interval '1 hour')`, at[0], at[1], secret); err != nil {
			t.Fatal(err)
		}
	}
	collect := func(q db.Querier, sql string, args ...any) []string {
		t.Helper()
		rows, err := q.Query(t.Context(), sql, args...)
		if err != nil {
			t.Fatal(err)
		}
		got, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := collect(r.db, `SELECT org_id || '/' || upload_id FROM open_upload(sha256(convert_to('mine', 'UTF8')))`); !slices.Equal(got, []string{"acme/shot"}) {
		t.Errorf("it opens %q", got)
	}
	// Nothing that isn't a secret's hash finds any.
	for _, guess := range []any{nil, []byte{}, []byte("%"), make([]byte, 32)} {
		if got := collect(r.db, `SELECT upload_id FROM open_upload($1)`, guess); len(got) != 0 {
			t.Errorf("%q opens %q", guess, got)
		}
		if got := collect(r.db, `SELECT note_upload($1)::text`, guess); !slices.Equal(got, []string{"false"}) {
			t.Errorf("%q notes an upload: %q", guess, got)
		}
	}
	if got := collect(r.db, `SELECT note_upload(sha256(convert_to('mine', 'UTF8')))::text`); !slices.Equal(got, []string{"true"}) {
		t.Errorf("noting it says %q", got)
	}
	if got := collect(r.DB.App, `SELECT org_id || '/' || upload_id FROM enrichment_uploads WHERE uploaded_at IS NOT NULL`); !slices.Equal(got, []string{"acme/shot"}) {
		t.Errorf("it has noted %q", got)
	}
	// Once the file has been taken, the secret is worth nothing any more.
	if _, err := r.DB.App.Exec(t.Context(), `UPDATE enrichment_uploads SET taken_at = now() WHERE org_id = 'acme' AND upload_id = 'shot'`); err != nil {
		t.Fatal(err)
	}
	if got := collect(r.db, `SELECT upload_id FROM open_upload(sha256(convert_to('mine', 'UTF8')))`); len(got) != 0 {
		t.Errorf("after it was taken, it opens %q", got)
	}
	if got := collect(r.db, `SELECT note_upload(sha256(convert_to('mine', 'UTF8')))::text`); !slices.Equal(got, []string{"false"}) {
		t.Errorf("after it was taken, noting it says %q", got)
	}
}
