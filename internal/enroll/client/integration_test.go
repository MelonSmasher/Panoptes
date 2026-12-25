//go:build integration

package client_test

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"google.golang.org/protobuf/proto"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/natsauth"
)

var quiet = slog.New(slog.DiscardHandler)

// enrolled enrolls a new eye at the site hq and returns its directory.
func enrolled(t *testing.T, i *enrolltest.Installation, name string) (dir string, id client.Identity) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "eye")
	id, err := client.Enroll(t.Context(), client.EnrollRequest{
		Dir: dir, Server: i.URL, Token: i.Token(t, server.TokenRequest{SiteID: "hq"}).Text(), Name: name,
	})
	if err != nil {
		t.Fatal(err)
	}
	return dir, id
}

// process is an eye that's running.
type process struct {
	*client.Eye
	nc      *nats.Conn
	configs chan *enrollv1.EyeConfig
	// ended gets what Run returned.
	ended chan error
	stop  func()
}

func start(t *testing.T, dir string) *process {
	t.Helper()
	return startWith(t, dir, quiet)
}

func startWith(t *testing.T, dir string, log *slog.Logger) *process {
	t.Helper()
	eye, err := client.Open(dir, log)
	if err != nil {
		t.Fatal(err)
	}
	nc, err := eye.Connect(nats.ReconnectWait(50*time.Millisecond), nats.ReconnectJitter(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &process{Eye: eye, nc: nc, configs: make(chan *enrollv1.EyeConfig, 10), ended: make(chan error, 1)}
	watching := make(chan struct{})
	go func() { p.ended <- eye.Run(ctx) }()
	go func() {
		defer close(watching)
		if err := eye.WatchConfigs(ctx, nc, func(c *enrollv1.EyeConfig) { p.configs <- c }); err != nil {
			t.Errorf("WatchConfigs: %v", err)
		}
	}()
	stopped := false
	p.stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		<-watching
		nc.Close()
	}
	t.Cleanup(p.stop)
	return p
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (p *process) nextConfig(t *testing.T) *enrollv1.EyeConfig {
	t.Helper()
	select {
	case c := <-p.configs:
		return c
	case <-time.After(30 * time.Second):
		t.Fatal("no config came")
		return nil
	}
}

// works checks that the eye is really on the bus: the api hears its heartbeat.
func (p *process) works(t *testing.T, i *enrolltest.Installation) {
	t.Helper()
	subject := "hb.acme." + p.Identity().EyeID
	admin := i.NATS.Admin(t)
	heartbeats, err := admin.SubscribeSync(subject)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = heartbeats.Unsubscribe() }()
	eventually(t, "the api hears a heartbeat", func() bool {
		if admin.Flush() != nil || p.nc.Publish(natsauth.EyeSubject(subject), []byte("alive")) != nil {
			return false
		}
		_, err := heartbeats.NextMsg(200 * time.Millisecond)
		return err == nil
	})
}

func expiry(t *testing.T, id client.Identity) time.Time {
	t.Helper()
	claims, err := jwt.DecodeUserClaims(id.JWT)
	if err != nil {
		t.Fatal(err)
	}
	return time.Unix(claims.Expires, 0)
}

func revoke(t *testing.T, i *enrolltest.Installation, eyeID string) {
	t.Helper()
	i.Tx(t, func(tx pgx.Tx) error { return server.RevokeEye(t.Context(), tx, "acme", eyeID) })
}

func TestIntegrationEnrollAndRun(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	dir, id := enrolled(t, i, "East")
	if id.OrgID != "acme" || id.SiteID != "hq" || id.EyeID == "" {
		t.Errorf("enrolled as %+v", id)
	}
	if info, err := os.Stat(filepath.Join(dir, "identity.json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the identity has the mode %v, want 0600", info.Mode())
	}
	if _, err := client.Enroll(t.Context(), client.EnrollRequest{
		Dir: dir, Server: i.URL, Token: i.Token(t, server.TokenRequest{SiteID: "hq"}).Text(), Name: "Again",
	}); !errors.Is(err, client.ErrAlreadyEnrolled) {
		t.Errorf("enrolling twice: %v", err)
	}

	p := start(t, dir)
	p.works(t, i)
	first := p.nextConfig(t)
	if first.GetVersion() != 1 || first.GetEyeId() != id.EyeID {
		t.Errorf("the first config is %v", first)
	}

	// A change, which the running eye gets to hear about.
	write := func() (version uint64) {
		t.Helper()
		i.Tx(t, func(tx pgx.Tx) (err error) {
			version, err = i.Configs.Write(t.Context(), tx, "acme", id.EyeID, 0)
			return err
		})
		return version
	}
	i.Tx(t, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), `
			INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface)
			VALUES ('acme', 'r1', 'hq', 'home', $1, 'attached', '192.0.2.0/24', 'vlan30')`, id.EyeID); err != nil {
			return err
		}
		_, err := i.Configs.Write(t.Context(), tx, "acme", id.EyeID, 0)
		return err
	})
	second := p.nextConfig(t)
	if second.GetVersion() != 2 || len(second.GetRanges()) != 1 || second.GetRanges()[0].GetAttached().GetInterface() != "vlan30" {
		t.Errorf("the second config is %v", second)
	}
	// What it would report is what the api has stored.
	var version int64
	var hash []byte
	if err := i.DB.App.QueryRow(t.Context(), `
		SELECT version, payload_sha256 FROM eye_configs WHERE eye_id = $1 ORDER BY version DESC LIMIT 1`, id.EyeID).
		Scan(&version, &hash); err != nil {
		t.Fatal(err)
	}
	if want := (&enrollv1.AppliedEyeConfig{Version: uint64(version), Sha256: hash}); !proto.Equal(p.Applied(), want) {
		t.Errorf("the heartbeat says %v, want %v", p.Applied(), want)
	}
	p.stop()

	// It remembers after a restart, without anyone's help, and still sealed.
	stored, err := os.ReadFile(filepath.Join(dir, "config.sealed"))
	if err != nil || strings.Contains(string(stored), "vlan30") {
		t.Errorf("the stored config is readable, or there's the error %v", err)
	}
	i.SetEndpoint(false)
	i.NATS.Stop()
	p = start(t, dir)
	if !proto.Equal(p.Config(), second) || p.Applied().GetVersion() != 2 {
		t.Errorf("after a restart, it has %v", p.Config())
	}
	i.NATS.Restart(t)
	write()
	if third := p.nextConfig(t); third.GetVersion() != 3 {
		t.Errorf("after the outage, it got %v", third)
	}
}

// TestIntegrationAsksFirst: an eye that starts can tell when its config is the newest there is. Until
// then, it might send something to a device that was excluded while it was off.
func TestIntegrationAsksFirst(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	dir, id := enrolled(t, i, "East")
	asked := func(p *process) {
		t.Helper()
		select {
		case <-p.Asked():
		case <-time.After(30 * time.Second):
			t.Fatal("the eye has no answer")
		}
	}
	exclude := func(cidr string) {
		t.Helper()
		i.Tx(t, func(tx pgx.Tx) error {
			if _, err := tx.Exec(t.Context(), `INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', $1, $2)`, "x"+cidr, cidr); err != nil {
				return err
			}
			_, err := i.Configs.Write(t.Context(), tx, "acme", id.EyeID, 0)
			return err
		})
		// The eye isn't there to hear about it, so it waits on the bus.
		js, err := i.NATS.Admin(t).JetStream()
		if err != nil {
			t.Fatal(err)
		}
		eventually(t, "the config is on the bus", func() bool {
			info, err := js.ConsumerInfo(natsauth.EyeConfigStream, natsauth.EyeConfigConsumer("acme", id.EyeID))
			// If the eye was waiting for one when it stopped, the bus may have given it to nobody.
			return err == nil && info.NumPending+uint64(max(info.NumAckPending, 0)) == 1
		})
	}

	p := start(t, dir)
	p.nextConfig(t) // the first one may still be on its way to the bus when the eye asks
	p.stop()

	// Nothing is new. That's an answer too.
	p = start(t, dir)
	asked(p)
	if v := p.Config().GetVersion(); v != 1 || len(p.configs) > 0 {
		t.Errorf("without anything new, the config is version %d, and %d were announced", v, len(p.configs))
	}
	p.stop()

	// Something is excluded while it's off. When it has the answer, it knows that.
	exclude("192.0.2.9/32")
	p = start(t, dir)
	asked(p)
	if c := p.Config(); c.GetVersion() != 2 || len(c.GetExclusions()) != 1 {
		t.Errorf("when the eye has the answer, its config is %v, want the one with the exclusion", c)
	}
	p.stop()

	// The bus isn't there. That's no answer, however long it takes.
	exclude("192.0.2.10/32")
	i.NATS.Stop()
	p = start(t, dir)
	select {
	case <-p.Asked():
		t.Error("the eye has an answer from a bus that isn't there")
	case <-time.After(3 * time.Second):
	}
	if v := p.Config().GetVersion(); v != 2 {
		t.Errorf("without the bus, the config is version %d, want the stored one, 2", v)
	}
	i.NATS.Restart(t)
	asked(p)
	if v := p.Config().GetVersion(); v != 3 {
		t.Errorf("when the bus is back and the eye has the answer, its config is version %d, want 3", v)
	}
	p.stop()

	// One case is left. A config was on its way when the eye crashed, and never got there. Then the bus
	// has nothing to offer until ConfigAckWait is over, so the eye learns of it that much later.
	exclude("192.0.2.11/32")
	crashing, err := client.Open(dir, quiet)
	if err != nil {
		t.Fatal(err)
	}
	nc, err := crashing.Connect()
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "the config is on its way", func() bool {
		got, err := nc.Request("$JS.API.CONSUMER.MSG.NEXT."+natsauth.EyeConfigStream+"."+natsauth.EyeConfigConsumer("acme", id.EyeID), []byte("1"), time.Second)
		return err == nil && len(got.Data) > 0
	})
	nc.Close()
	lost := time.Now()
	p = start(t, dir)
	asked(p)
	if v := p.nextConfig(t).GetVersion(); v != 4 {
		t.Errorf("after the crash, it got version %d, want 4", v)
	}
	if took := time.Since(lost); took > enroll.ConfigAckWait+5*time.Second {
		t.Errorf("the config that got lost came after %s, want it soon after %s", took, enroll.ConfigAckWait)
	}
}

// An eye that can't store a config, because its disk is full or read-only, goes by it all the same. It
// has to store it later. After a restart, nobody would offer it again.
func TestIntegrationAConfigThatCannotBeStored(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	dir, _ := enrolled(t, i, "East")
	// Nothing can replace a directory that has something in it.
	path := filepath.Join(dir, "config.sealed")
	if err := os.MkdirAll(filepath.Join(path, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	p := start(t, dir)
	if v := p.nextConfig(t).GetVersion(); v != 1 || p.Applied().GetVersion() != 1 {
		t.Errorf("the config is version %d, and it goes by %d", v, p.Applied().GetVersion())
	}
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	eventually(t, "it's stored", func() bool { _, err := os.Stat(path); return err == nil })
	p.stop()
	if again, err := client.Open(dir, quiet); err != nil || again.Config().GetVersion() != 1 {
		t.Errorf("after a restart, it goes by %v, %v", again.Config(), err)
	}
	if len(p.configs) > 0 {
		t.Error("the same config was announced twice")
	}
}

// TestIntegrationExpiredEyeRecovers has to hold: an eye whose JWT expired
// while it was offline comes back by itself.
func TestIntegrationExpiredEyeRecovers(t *testing.T) {
	t.Parallel()
	const ttl = 4 * time.Second
	t.Run("switched off", func(t *testing.T) {
		t.Parallel()
		i := enrolltest.Start(t, enrolltest.Options{JWTTTL: ttl})
		dir, id := enrolled(t, i, "East")
		p := start(t, dir)
		p.works(t, i)
		p.stop()
		eventually(t, "the JWT has expired", func() bool { return time.Now().After(expiry(t, p.Identity()).Add(time.Second)) })
		p = start(t, dir)
		p.works(t, i)
		if !expiry(t, p.Identity()).After(expiry(t, id)) {
			t.Error("it's on the bus without a new JWT")
		}
	})
	t.Run("cut off", func(t *testing.T) {
		t.Parallel()
		i := enrolltest.Start(t, enrolltest.Options{JWTTTL: ttl})
		dir, _ := enrolled(t, i, "East")
		p := start(t, dir)
		p.works(t, i)
		// Nothing answers for longer than the JWT lives.
		i.SetEndpoint(false)
		i.NATS.Stop()
		eventually(t, "the JWT has expired", func() bool { return time.Now().After(expiry(t, p.Identity()).Add(time.Second)) })
		// NATS comes back first, and refuses it.
		i.NATS.Restart(t)
		time.Sleep(500 * time.Millisecond)
		if p.nc.IsConnected() {
			t.Error("NATS let an expired JWT in")
		}
		i.SetEndpoint(true)
		p.works(t, i)
	})
	t.Run("always on", func(t *testing.T) {
		t.Parallel()
		i := enrolltest.Start(t, enrolltest.Options{JWTTTL: ttl})
		dir, id := enrolled(t, i, "East")
		p := start(t, dir)
		for time.Now().Before(expiry(t, id).Add(2 * ttl)) {
			p.works(t, i)
			time.Sleep(100 * time.Millisecond)
		}
	})
}

// TestIntegrationRevokedEyeStaysOut is the other half: a revoked eye can't.
func TestIntegrationRevokedEyeStaysOut(t *testing.T) {
	t.Parallel()
	ended := func(t *testing.T, p *process) {
		t.Helper()
		select {
		case err := <-p.ended:
			if !errors.Is(err, client.ErrRevoked) {
				t.Errorf("Run returned %v, want ErrRevoked", err)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("the eye hasn't noticed that it was revoked")
		}
	}
	t.Run("while it's on", func(t *testing.T) {
		t.Parallel()
		i := enrolltest.Start(t, enrolltest.Options{})
		dir, id := enrolled(t, i, "East")
		other, _ := enrolled(t, i, "West")
		east, west := start(t, dir), start(t, other)
		east.works(t, i)
		west.works(t, i)
		// Its JWT is good for another day, but that doesn't help it.
		revoke(t, i, id.EyeID)
		ended(t, east)
		eventually(t, "the revoked eye is off the bus", func() bool { return !east.nc.IsConnected() })
		for range 10 {
			if east.nc.IsConnected() {
				t.Fatal("the revoked eye got back on the bus")
			}
			time.Sleep(50 * time.Millisecond)
		}
		west.works(t, i)
	})
	t.Run("while it's offline", func(t *testing.T) {
		t.Parallel()
		i := enrolltest.Start(t, enrolltest.Options{JWTTTL: 3 * time.Second})
		dir, id := enrolled(t, i, "East")
		revoke(t, i, id.EyeID)
		eventually(t, "the JWT has expired", func() bool { return time.Now().After(expiry(t, id).Add(time.Second)) })
		p := start(t, dir)
		ended(t, p)
		if p.nc.IsConnected() {
			t.Error("the revoked eye is on the bus")
		}
		// That can have been a mistake: somebody restored the wrong backup, and then the right one.
		if err := p.Readmitted(t.Context()); !errors.Is(err, client.ErrRevoked) {
			t.Errorf("while it's revoked, asking again gives %v", err)
		}
		again := func(revokedAt string) {
			i.Tx(t, func(tx pgx.Tx) error {
				_, err := tx.Exec(t.Context(), `UPDATE eye_keys SET revoked_at = `+revokedAt+` WHERE eye_id = $1`, id.EyeID)
				return err
			})
		}
		again("NULL")
		if err := p.Readmitted(t.Context()); err != nil || !time.Now().Before(expiry(t, p.Identity())) {
			t.Errorf("once it's known again, asking gives %v", err)
		}
		again("now()")

		// An admin can let it back in, with new keys.
		got, err := client.Enroll(t.Context(), client.EnrollRequest{
			Dir: dir, Server: i.URL, Token: i.Token(t, server.TokenRequest{EyeID: id.EyeID}).Text(), Replace: true,
		})
		if err != nil || got.EyeID != id.EyeID {
			t.Fatalf("enrolled again as %s, with the error %v", got.EyeID, err)
		}
		p.stop()
		start(t, dir).works(t, i)
	})
}

// TestIntegrationLostAnswer has the first answer get lost after the token was used up.
func TestIntegrationLostAnswer(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	dir := filepath.Join(t.TempDir(), "eye")
	r := client.EnrollRequest{Dir: dir, Server: i.URL, Token: i.Token(t, server.TokenRequest{SiteID: "hq"}).Text(), Name: "East"}
	first, err := client.Enroll(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	// As if it had never been stored: only the keys are left.
	if err := client.ForgetAnswer(dir, r.Token); err != nil {
		t.Fatal(err)
	}
	if again, err := client.Enroll(t.Context(), r); err != nil || again.EyeID != first.EyeID {
		t.Errorf("the second try: enrolled as %q, with the error %v; want %q", again.EyeID, err, first.EyeID)
	}
	var eyes int
	if err := i.DB.App.QueryRow(t.Context(), `SELECT count(*) FROM eyes`).Scan(&eyes); err != nil || eyes != 1 {
		t.Errorf("there are %d eyes, with the error %v; want 1", eyes, err)
	}
	// Someone who only has the token gets nowhere.
	r.Dir = filepath.Join(t.TempDir(), "thief")
	if _, err := client.Enroll(t.Context(), r); err == nil {
		t.Error("the token worked twice")
	}
}

// TestIntegrationMovedEye changes what an eye may do. It gets to hear of it with its next
// JWT, and reconnects with that.
func TestIntegrationMovedEye(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{JWTTTL: 6 * time.Second})
	dir, id := enrolled(t, i, "East")
	p := start(t, dir)
	p.works(t, i)
	if _, err := i.DB.App.Exec(t.Context(), `UPDATE eyes SET site_id = 'lab' WHERE eye_id = $1`, id.EyeID); err != nil {
		t.Fatal(err)
	}
	subject := "obs.acme.lab." + id.EyeID + ".snapshot"
	admin := i.NATS.Admin(t)
	observations, err := admin.SubscribeSync(subject)
	if err != nil {
		t.Fatal(err)
	}
	if err := admin.Flush(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the eye publishes from its new site", func() bool {
		_ = p.nc.Publish(natsauth.EyeSubject(subject), nil)
		_, err := observations.NextMsg(50 * time.Millisecond)
		return err == nil
	})
	if got := p.Identity().SiteID; got != "lab" {
		t.Errorf("the eye thinks it's at %s", got)
	}
}

// An eye that's moved to another site publishes from there within seconds, although its JWT, and its
// connection, are good for a day.
func TestIntegrationAMoveTakesHoldAtOnce(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	dir, id := enrolled(t, i, "East")
	p := start(t, dir)
	p.works(t, i)
	time.Sleep(1100 * time.Millisecond) // JWTs have whole seconds in them
	i.Tx(t, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), `UPDATE eyes SET site_id = 'lab' WHERE eye_id = $1`, id.EyeID); err != nil {
			return err
		}
		_, err := i.Configs.Write(t.Context(), tx, "acme", id.EyeID, 0) // as the api does then
		return err
	})
	moved := time.Now()
	admin := i.NATS.Admin(t)
	from := func(site string) func() bool {
		subject := "obs.acme." + site + "." + id.EyeID + ".snapshot"
		observations, err := admin.SubscribeSync(subject)
		if err != nil {
			t.Fatal(err)
		}
		if err := admin.Flush(); err != nil {
			t.Fatal(err)
		}
		return func() bool {
			_ = p.nc.Publish(natsauth.EyeSubject(subject), nil)
			_, err := observations.NextMsg(50 * time.Millisecond)
			return err == nil
		}
	}
	eventually(t, "the eye publishes from its new site", from("lab"))
	t.Logf("it took %v", time.Since(moved))
	if from("hq")() {
		t.Error("it can still publish from the old one")
	}
	if got := p.Identity().SiteID; got != "lab" {
		t.Errorf("the eye thinks it's at %s", got)
	}
}

// TestIntegrationForeignConfigs puts things into an eye's part of the bucket that the api
// never sealed for it.
func TestIntegrationForeignConfigs(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	east, eastID := enrolled(t, i, "East")
	_, westID := enrolled(t, i, "West")
	p := start(t, east)
	if first := p.nextConfig(t); first.GetVersion() != 1 {
		t.Fatalf("the first config is %v", first)
	}
	js, err := i.NATS.Admin(t).JetStream()
	if err != nil {
		t.Fatal(err)
	}
	var western []byte
	if err := i.DB.App.QueryRow(t.Context(), `SELECT payload FROM eye_configs WHERE eye_id = $1`, westID.EyeID).Scan(&western); err != nil {
		t.Fatal(err)
	}
	forged, err := proto.Marshal(&enrollv1.SealedEyeConfig{Version: 99, Sealed: []byte("trust me")})
	if err != nil {
		t.Fatal(err)
	}
	header := nats.Header{"Panoptes-Type": {"panoptes.enroll.v1.SealedEyeConfig"}}
	for _, msg := range []*nats.Msg{
		{Data: western, Header: header}, {Data: forged, Header: header}, {Data: []byte("junk"), Header: header}, {Data: nil},
	} {
		msg.Subject = "$KV.eye-config.acme." + eastID.EyeID
		if _, err := js.PublishMsg(msg); err != nil {
			t.Fatal(err)
		}
	}
	// The next real one still gets through, and nothing else did.
	i.Tx(t, func(tx pgx.Tx) error {
		_, err := i.Configs.Write(t.Context(), tx, "acme", eastID.EyeID, 0)
		return err
	})
	if next := p.nextConfig(t); next.GetVersion() != 2 || next.GetEyeId() != eastID.EyeID {
		t.Errorf("the next config is %v", next)
	}
}

// An eye that enrolls again goes by the config that it has until there's one for its new keys,
// however long that takes.
func TestIntegrationEnrollingAgainKeepsTheConfig(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	dir, id := enrolled(t, i, "East")
	p := start(t, dir)
	first := p.nextConfig(t)
	applied := p.Applied()
	p.stop()

	identity := func() string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, "identity.json"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	again := func(r server.TokenRequest) client.Identity {
		t.Helper()
		got, err := client.Enroll(t.Context(), client.EnrollRequest{Dir: dir, Server: i.URL, Token: i.Token(t, r).Text(), Name: "Another", Replace: true})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	// The api is down, and somebody enrolls the eye twice.
	i.SetAPI(false)
	for range 2 {
		if got := again(server.TokenRequest{EyeID: id.EyeID}); got.EyeID != id.EyeID {
			t.Fatalf("it's now %s, want %s", got.EyeID, id.EyeID)
		}
		p = start(t, dir)
		p.works(t, i)
		if !proto.Equal(p.Config(), first) || !proto.Equal(p.Applied(), applied) {
			t.Errorf("with new keys, it goes by %v, want %v", p.Config(), first)
		}
		p.stop()
	}
	if !strings.Contains(identity(), `"before"`) {
		t.Error("the eye has forgotten the key that opens its config")
	}

	// The api comes back.
	p = start(t, dir)
	i.SetAPI(true)
	next := p.nextConfig(t)
	if next.GetVersion() <= first.GetVersion() {
		t.Errorf("the new config is version %d, want more than %d", next.GetVersion(), first.GetVersion())
	}
	eventually(t, "it deletes the old key", func() bool { return !strings.Contains(identity(), `"before"`) })
	p.stop()
	if p = start(t, dir); !proto.Equal(p.Config(), next) {
		t.Errorf("after a restart, it goes by %v, want %v", p.Config(), next)
	}
	p.stop()

	// As another eye, it has no business with any of that.
	i.SetAPI(false)
	if got := again(server.TokenRequest{SiteID: "hq"}); got.EyeID == id.EyeID {
		t.Fatal("a token for a site gave new keys to an eye that exists")
	}
	if p = start(t, dir); p.Config() != nil || p.Applied() != nil {
		t.Errorf("another eye goes by the config of the one before it: %v", p.Config())
	}
	if _, err := os.Stat(filepath.Join(dir, "config.sealed")); !errors.Is(err, os.ErrNotExist) || strings.Contains(identity(), `"before"`) {
		t.Errorf("there's something left of the eye before: %v", err)
	}
}

// The config of an eye has the credentials of the switches that it reads, and logs end up in all sorts of
// places. None of these secrets is in what the eye logs, from when it enrolls to when it comes back.
func TestIntegrationNoSecretInTheLog(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	dir, id := enrolled(t, i, "East")
	secrets := map[string]string{"community": "hush-community", "authentication": "hush-authentication", "privacy": "hush-privacy", "VRF": "hush-vrf", "JWT": id.JWT}
	box := server.NewDeviceSecrets(enrolltest.Secrets(t))
	seal := func(c *enrollv1.SnmpCredentials, device string) []byte {
		sealed, err := box.SealCredentials(c, "acme", device)
		if err != nil {
			t.Fatal(err)
		}
		return sealed
	}
	vrf, err := box.SealCommunity(secrets["VRF"], "acme", "old", "guests")
	if err != nil {
		t.Fatal(err)
	}
	i.Tx(t, func(tx pgx.Tx) error {
		for _, stmt := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
				VALUES ('acme', 'old', 'Old', '192.0.2.1', 'hq', 'home', $1), ('acme', 'new', 'New', '192.0.2.2', 'hq', 'home', $1)`, []any{id.EyeID}},
			{`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version) VALUES ('acme', 'old', $1, 'v2c')`,
				[]any{seal(&enrollv1.SnmpCredentials{Kind: &enrollv1.SnmpCredentials_Community{Community: &enrollv1.SnmpCommunity{Community: secrets["community"]}}}, "old")}},
			{`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username) VALUES ('acme', 'new', $1, 'v3', 'reader')`,
				[]any{seal(&enrollv1.SnmpCredentials{Kind: &enrollv1.SnmpCredentials_User{User: &enrollv1.SnmpUser{
					Name: "reader", AuthPassphrase: secrets["authentication"], PrivPassphrase: secrets["privacy"],
				}}}, "new")}},
			{`INSERT INTO infrastructure_vrfs (org_id, infrastructure_device_id, vrf, address_space_id, snmp_context, snmp_community) VALUES ('acme', 'old', 'guests', 'dmz', '', $1)`, []any{vrf}},
		} {
			if _, err := tx.Exec(t.Context(), stmt.sql, stmt.args...); err != nil {
				return err
			}
		}
		_, err := i.Configs.Write(t.Context(), tx, "acme", id.EyeID, 0)
		return err
	})

	var mu sync.Mutex
	var written strings.Builder
	log := slog.New(slog.NewTextHandler(writer(func(b []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return written.Write(b)
	}), &slog.HandlerOptions{Level: slog.LevelDebug}))
	full := func(c *enrollv1.EyeConfig) bool {
		text := c.String()
		return !slices.ContainsFunc([]string{"community", "authentication", "privacy", "VRF"}, func(what string) bool { return !strings.Contains(text, secrets[what]) })
	}
	p := startWith(t, dir, log)
	for !full(p.nextConfig(t)) { // or else this test says nothing
	}
	p.works(t, i)
	p.stop()
	p = startWith(t, dir, log) // it has the config from before
	if !full(p.Config()) {
		t.Error("the config that the eye has stored doesn't have the credentials")
	}
	p.works(t, i)
	p.stop()

	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(written.String(), "got a new config") {
		t.Errorf("the log doesn't say that there's a config:\n%s", written.String())
	}
	for what, secret := range secrets {
		if strings.Contains(written.String(), secret) {
			t.Errorf("the log has the secret for %s:\n%s", what, written.String())
		}
	}
}

// writer is a function that takes what's written.
type writer func([]byte) (int, error)

func (w writer) Write(b []byte) (int, error) { return w(b) }
