//go:build integration

package channel

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sync/errgroup"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/webhook"
)

const key = "0123456789abcdef-key"

func keys(t *testing.T, letters ...string) *secrets.Keyring {
	t.Helper()
	var lines []string
	for _, l := range letters {
		lines = append(lines, strings.Repeat(l, 2*secrets.KeySize))
	}
	k, err := secrets.Parse(strings.Join(lines, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// store returns a store in a database with the organizations "acme" and "other". Both have the
// sites "hq" and "lab".
func store(t *testing.T) (*Store, *pgxpool.Pool) {
	t.Helper()
	return storeOn(t, dbtest.NewBeside(t, dbtest.Usual).Seen)
}

func storeOn(t *testing.T, pool *pgxpool.Pool) (*Store, *pgxpool.Pool) {
	t.Helper()
	for _, org := range []string{"acme", "other"} {
		for _, sql := range []string{
			`INSERT INTO organizations (org_id, name) VALUES ($1, $1)`,
			`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ($1, 'lan', 'LAN')`,
			`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ($1, 'hq', 'HQ', 'lan'), ($1, 'lab', 'Lab', 'lan')`,
		} {
			if _, err := pool.Exec(t.Context(), sql, org); err != nil {
				t.Fatal(err)
			}
		}
	}
	return NewStore(dbtest.AppOf(pool), keys(t, "a"), nil), pool
}

func create(t *testing.T, s *Store, org string, settings Settings, secret string) *Channel {
	t.Helper()
	c, err := s.Create(t.Context(), org, settings, secret)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func count(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) (n int) {
	t.Helper()
	if err := pool.QueryRow(t.Context(), sql, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return n
}

func TestIntegrationChannels(t *testing.T) {
	t.Parallel()
	s, pool := store(t)
	h, m, r := create(t, s, "acme", hook(), key), create(t, s, "acme", mail(), "hunter2"), create(t, s, "acme", rooms(), "")
	create(t, s, "other", hook(), key) // the name is only taken in one organization

	list, err := s.List(t.Context(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range list {
		got = append(got, fmt.Sprint(c.Name, " ", c.Kind, " ", c.HasSecret, " ", c.Enabled))
	}
	if want := []string{"Chat matrix false true", "On call webhook true true", "Operations email true true"}; !slices.Equal(got, want) {
		t.Errorf("the channels are %q, want %q", got, want)
	}

	// The database has the secret in no form that can be read.
	if n := count(t, pool, `SELECT count(*) FROM notification_channels c WHERE c::text LIKE '%hunter2%' OR position('hunter2'::bytea IN secret) > 0`); n != 0 {
		t.Error("a password is in the database as it is")
	}
	back, err := s.Get(t.Context(), "acme", m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if secret, err := s.Secret(back); err != nil || secret != "hunter2" {
		t.Errorf("the password comes back as %q, %v", secret, err)
	}
	if secret, err := s.Secret(r); err != nil || secret != "" {
		t.Errorf("a channel without a secret has %q, %v", secret, err)
	}

	// Other organizations' channels aren't there.
	if _, err := s.Get(t.Context(), "other", h.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("another organization's channel: %v, want ErrNotFound", err)
	}
	if err := s.Delete(t.Context(), "other", h.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting another organization's channel: %v, want ErrNotFound", err)
	}
	if _, err := s.Update(t.Context(), "other", h.ID, hook(), nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("changing another organization's channel: %v, want ErrNotFound", err)
	}

	same := hook()
	same.Name = "ON CALL"
	if _, err := s.Create(t.Context(), "acme", same, key); !errors.Is(err, ErrNameTaken) {
		t.Errorf("a second channel with a name: %v, want ErrNameTaken", err)
	}
	if _, err := s.Create(t.Context(), "acme", mail(), ""); err == nil {
		t.Error("a mail account without its password is taken")
	}
	if _, err := NewStore(dbtest.AppOf(pool), nil, nil).Create(t.Context(), "acme", same, key); !errors.Is(err, secrets.ErrNoKey) {
		t.Errorf("without a key to seal with: %v, want ErrNoKey", err)
	}
}

// What's done on a transaction is only there once that's committed, whatever begins another one inside.
func TestIntegrationOnATransaction(t *testing.T) {
	t.Parallel()
	s, pool := store(t)
	kept := create(t, s, "acme", rooms(), "")
	failed := errors.New("something else didn't work")
	err := pgx.BeginFunc(t.Context(), dbtest.AppOf(pool), func(tx pgx.Tx) error {
		on := s.On(tx)
		c := create(t, on, "acme", hook(), key)
		if secret, err := on.Secret(c); err != nil || secret != key {
			t.Errorf("its secret is %q, %v", secret, err)
		}
		if _, err := on.Test(t.Context(), "acme", c.ID); err != nil {
			t.Error(err)
		}
		if err := on.Delete(t.Context(), "acme", kept.ID); err != nil {
			t.Error(err)
		}
		return failed
	})
	if !errors.Is(err, failed) {
		t.Fatal(err)
	}
	if list, err := s.List(t.Context(), "acme"); err != nil || len(list) != 1 || list[0].ID != kept.ID || count(t, pool, `SELECT count(*) FROM alerts`) != 0 {
		t.Errorf("there are %d channels, %v", len(list), err)
	}
}

func TestIntegrationChangingAChannel(t *testing.T) {
	t.Parallel()
	s, _ := store(t)
	c := create(t, s, "acme", mail(), "hunter2")
	secret := func() string {
		t.Helper()
		now, err := s.Get(t.Context(), "acme", c.ID)
		if err != nil {
			t.Fatal(err)
		}
		got, err := s.Secret(now)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	change := mail()
	change.Name, change.Enabled, change.Email.Recipients = "Ops", false, []string{"new@example.com"}
	now, err := s.Update(t.Context(), "acme", c.ID, change, nil)
	if err != nil || now.Name != "Ops" || now.Enabled || !slices.Equal(now.Email.Recipients, []string{"new@example.com"}) || secret() != "hunter2" {
		t.Errorf("after a change without a password, the channel is %+v, %v, and the password %q", now, err, secret())
	}

	elsewhere := mail()
	elsewhere.Email.Host = "mail.evil.example"
	var bad *InvalidError
	if _, err := s.Update(t.Context(), "acme", c.ID, elsewhere, nil); !errors.As(err, &bad) {
		t.Errorf("sending the old password to another server: %v, want an InvalidError", err)
	}
	fresh := "correct horse"
	if _, err := s.Update(t.Context(), "acme", c.ID, elsewhere, &fresh); err != nil || secret() != fresh {
		t.Errorf("another server with its own password: %v, and the password is %q", err, secret())
	}
	open := mail()
	open.Email.Username = ""
	if now, err := s.Update(t.Context(), "acme", c.ID, open, nil); err != nil || now.HasSecret {
		t.Errorf("without a user name, there's still a password: %v", err)
	}
	if _, err := s.Update(t.Context(), "acme", c.ID, mail(), nil); err == nil {
		t.Error("a user name is taken without a password")
	}
	if _, err := s.Update(t.Context(), "acme", c.ID, hook(), &fresh); !errors.As(err, &bad) {
		t.Errorf("a mail channel becomes a webhook: %v, want an InvalidError", err)
	}
}

func TestIntegrationWarnings(t *testing.T) {
	t.Parallel()
	s, pool := store(t)
	c := create(t, s, "acme", rooms(), "")
	for _, want := range [][]string{{"look into this", "and this"}, {"look into this"}, nil, {"again"}} {
		if err := s.Warn(t.Context(), "acme", c.ID, want); err != nil {
			t.Fatal(err)
		}
		if got, err := s.Get(t.Context(), "acme", c.ID); err != nil || !slices.Equal(got.Health.Warnings, want) {
			t.Errorf("the warnings are %q, %v, want %q", got.Health.Warnings, err, want)
		}
	}
	if err := s.Delete(t.Context(), "acme", c.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Warn(t.Context(), "acme", c.ID, []string{"too late"}); err != nil {
		t.Errorf("a warning about a channel that's gone: %v", err)
	}
	if n := count(t, pool, `SELECT count(*) FROM notification_channel_health`); n != 0 {
		t.Error("a deleted channel has health")
	}
}

func TestIntegrationDeletingAChannel(t *testing.T) {
	t.Parallel()
	s, pool := store(t)
	c := create(t, s, "acme", hook(), key)
	if err := s.Subscribe(t.Context(), "acme", alert.NewDevice, []Subscription{{ChannelID: c.ID, AllSites: true}}); err != nil {
		t.Fatal(err)
	}
	id, err := s.Test(t.Context(), "acme", c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(t.Context(), `INSERT INTO alert_digest_items (org_id, channel_id, event_id, reason, trigger, occurred_at, added_at, content)
		VALUES ('acme', $1, 'e1', 'baseline', 'new_device', now(), now(), '{}')`, c.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(t.Context(), "acme", c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(t.Context(), "acme", c.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("a deleted channel: %v, want ErrNotFound", err)
	}
	if subs, err := s.Subscriptions(t.Context(), "acme"); err != nil || len(subs) != 0 {
		t.Errorf("its subscriptions are still there: %v, %v", subs, err)
	}
	if n := count(t, pool, `SELECT count(*) FROM alert_digest_items`) + count(t, pool, `SELECT count(*) FROM notification_channels WHERE secret IS NOT NULL`); n != 0 {
		t.Error("its secret or the start of a digest is still there")
	}
	if list, err := s.Results(t.Context(), "acme", id); err != nil || len(list) != 1 || list[0].State != Cancelled {
		t.Errorf("what was on its way is %+v, %v, want it cancelled", list, err)
	}
	if err := s.Delete(t.Context(), "acme", c.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting it again: %v, want ErrNotFound", err)
	}
	create(t, s, "acme", hook(), key) // its name is free
	for what, err := range map[string]error{
		"subscribing it": s.Subscribe(t.Context(), "acme", alert.NewDevice, []Subscription{{ChannelID: c.ID, AllSites: true}}),
		"testing it":     func() error { _, err := s.Test(t.Context(), "acme", c.ID); return err }(),
	} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v, want ErrNotFound", what, err)
		}
	}
}

func TestIntegrationReplacingTheKey(t *testing.T) {
	t.Parallel()
	s, pool := storeOn(t, dbtest.New(t).App) // it seals everybody's
	h, m := create(t, s, "acme", hook(), key), create(t, s, "other", mail(), "hunter2")
	create(t, s, "acme", rooms(), "")

	if n, failed, err := s.Reseal(t.Context()); n != 0 || len(failed) != 0 || err != nil {
		t.Errorf("with the same key, Reseal = %d, %v, %v; want nothing to do", n, failed, err)
	}
	both := NewStore(dbtest.AppOf(pool), keys(t, "b", "a"), nil)
	if n, failed, err := both.Reseal(t.Context()); n != 2 || len(failed) != 0 || err != nil {
		t.Errorf("with a new key, Reseal = %d, %v, %v; want 2 done", n, failed, err)
	}
	later := NewStore(dbtest.AppOf(pool), keys(t, "b"), nil)
	for _, want := range []struct{ org, id, secret string }{{"acme", h.ID, key}, {"other", m.ID, "hunter2"}} {
		c, err := later.Get(t.Context(), want.org, want.id)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := later.Secret(c); err != nil || got != want.secret {
			t.Errorf("without the old key, a secret opens as %q, %v", got, err)
		}
	}
	// A key that was replaced without keeping the old one can't be helped.
	lost := NewStore(dbtest.AppOf(pool), keys(t, "c"), nil)
	if n, failed, err := lost.Reseal(t.Context()); n != 0 || len(failed) != 2 || err != nil {
		t.Errorf("with a key that opens nothing, Reseal = %d, %v, %v; want 2 failed", n, failed, err)
	}
	if n, failed, err := NewStore(dbtest.AppOf(pool), nil, nil).Reseal(t.Context()); n != 0 || len(failed) != 0 || err != nil {
		t.Errorf("without a key, Reseal = %d, %v, %v; want nothing done", n, failed, err)
	}
}

// Many services have a secret in a webhook's path or query. A copy of the database alone doesn't give it away.
func TestIntegrationAddressesAreSealed(t *testing.T) {
	t.Parallel()
	s, pool := storeOn(t, dbtest.New(t).App) // it seals everybody's
	const whole = "https://hooks.example.com/v1/hunter2?token=hunter2"
	secretive := hook()
	secretive.Webhook.URL = whole
	inDatabase := func(what string) {
		t.Helper()
		if n := count(t, pool, `SELECT count(*) FROM notification_channels c WHERE c::text LIKE '%hunter2%'`); n != 0 {
			t.Errorf("%s: %d rows have the address in plain text", what, n)
		}
	}
	goesTo := func(s *Store, id, want string) {
		t.Helper()
		c, err := s.Get(t.Context(), "acme", id)
		if err != nil {
			t.Fatal(err)
		}
		if secret, err := s.Secret(c); err != nil || secret != key || c.Webhook.URL != want {
			t.Errorf("alerts go to %s, signed with %q, %v, want %s", c.Webhook.URL, secret, err, want)
		}
	}

	c := create(t, s, "acme", secretive, key)
	if c.Webhook.URL != whole {
		t.Errorf("a new channel is for %s", c.Webhook.URL)
	}
	inDatabase("a new channel")
	goesTo(s, c.ID, whole)
	if list, err := s.List(t.Context(), "acme"); err != nil || len(list) != 1 || list[0].Webhook.URL != whole {
		t.Errorf("the list has %+v, %v", list, err)
	}
	// Whoever reads it as part of something else gets what may be shown, and can't send anything there.
	if part, err := Lookup(t.Context(), pool, "acme", c.ID); err != nil || part.Webhook.URL != "https://hooks.example.com/…" {
		t.Errorf("without the key, it's %+v, %v", part, err)
	} else if _, err := s.Secret(part); err == nil {
		t.Error("a channel whose address nobody has opened gives out its secret")
	}
	other := secretive
	other.Webhook = &webhook.Config{URL: "https://hooks.example.com/v2/hunter2"}
	if now, err := s.Update(t.Context(), "acme", c.ID, other, nil); err != nil || now.Webhook.URL != other.Webhook.URL {
		t.Errorf("after a change, it's %+v, %v", now, err)
	}
	inDatabase("another address")
	goesTo(s, c.ID, other.Webhook.URL)

	// Neither passes for the other, or for another channel's.
	if _, err := pool.Exec(t.Context(), `UPDATE notification_channels SET address = secret`); err != nil {
		t.Fatal(err)
	}
	if swapped, err := s.Get(t.Context(), "acme", c.ID); err != nil || swapped.Webhook.URL != "https://hooks.example.com/…" {
		t.Errorf("with the secret in place of the address: %+v, %v", swapped, err)
	}
	if err := s.Delete(t.Context(), "acme", c.ID); err != nil {
		t.Fatal(err)
	}

	// Channels from before that. One of them is deleted, and kept all of its address.
	old, deleted := db.NewID(), db.NewID()
	sealed, err := s.seal("acme", old, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(t.Context(), `INSERT INTO notification_channels (org_id, channel_id, name, kind, config, secret, deleted_at) VALUES
		('acme', $1, 'Old', 'webhook', jsonb_build_object('url', $3::text, 'plain_http', true), $4, NULL),
		('acme', $2, 'Gone', 'webhook', jsonb_build_object('url', $3::text), NULL, now())`, old, deleted, whole, sealed); err != nil {
		t.Fatal(err)
	}
	goesTo(s, old, whole)
	if n, failed, err := s.Reseal(t.Context()); n != 1 || len(failed) != 0 || err != nil {
		t.Errorf("the first time, Reseal = %d, %v, %v; want 1 done", n, failed, err)
	}
	inDatabase("after sealing the ones from before")
	goesTo(s, old, whole)
	if now, err := s.Get(t.Context(), "acme", old); err != nil || !now.Webhook.PlainHTTP {
		t.Errorf("the rest of its configuration is %+v, %v", now, err)
	}
	if n := count(t, pool, `SELECT count(*) FROM notification_channels WHERE channel_id = $1 AND config->>'url' = 'https://hooks.example.com'`, deleted); n != 1 {
		t.Error("the deleted one doesn't say any more where it went")
	}
	if n, failed, err := s.Reseal(t.Context()); n != 0 || len(failed) != 0 || err != nil {
		t.Errorf("the second time, Reseal = %d, %v, %v; want nothing to do", n, failed, err)
	}

	// Another key.
	if n, failed, err := NewStore(pool, keys(t, "b", "a"), nil).Reseal(t.Context()); n != 1 || len(failed) != 0 || err != nil {
		t.Errorf("with a new key, Reseal = %d, %v, %v; want 1 done", n, failed, err)
	}
	goesTo(NewStore(pool, keys(t, "b"), nil), old, whole)

	// Without the right key, nothing is sent. The channel can still be turned off, and get a new address.
	lost := NewStore(pool, keys(t, "c"), nil)
	if n, failed, err := lost.Reseal(t.Context()); n != 0 || !slices.Equal(failed, []string{old}) || err != nil {
		t.Errorf("with a key that opens nothing, Reseal = %d, %v, %v; want 1 failed", n, failed, err)
	}
	now, err := lost.Get(t.Context(), "acme", old)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lost.Secret(now); !errors.Is(err, secrets.ErrCantOpen) {
		t.Errorf("without the right key, sending something fails with %v", err)
	}
	off := now.Settings
	off.Enabled = false
	if now, err := lost.Update(t.Context(), "acme", old, off, nil); err != nil || now.Enabled {
		t.Errorf("turning it off: %+v, %v", now, err)
	}
	goesTo(NewStore(pool, keys(t, "b"), nil), old, whole) // that has lost nothing
	fresh := key
	off.Webhook = &webhook.Config{URL: "https://hooks.example.com/v3/hunter2"}
	if _, err := lost.Update(t.Context(), "acme", old, off, &fresh); err != nil {
		t.Errorf("another address and secret: %v", err)
	}
	goesTo(lost, old, off.Webhook.URL)
	inDatabase("in the end")
}

func TestIntegrationSubscriptions(t *testing.T) {
	t.Parallel()
	s, pool := store(t)
	a, b, other := create(t, s, "acme", hook(), key), create(t, s, "acme", rooms(), ""), create(t, s, "other", hook(), key)
	set := func(subs ...Subscription) error {
		return s.Subscribe(t.Context(), "acme", alert.NewDevice, subs)
	}
	// A new channel hears of somebody guessing passwords and of networks that are nearly full, and of nothing else, until somebody says otherwise.
	first, err := s.Subscriptions(t.Context(), "acme")
	if err != nil || len(first) != 2 {
		t.Errorf("from the start, there's %+v, %v", first, err)
	}
	for _, trigger := range []alert.Trigger{alert.Guessing, alert.DHCPFull} {
		if on := first[trigger]; len(on) != 2 || !on[0].AllSites || !on[1].AllSites {
			t.Errorf("from the start, %s goes to %+v", trigger, on)
		}
		for _, org := range []string{"acme", "other"} {
			if err := s.Subscribe(t.Context(), org, trigger, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := set(Subscription{ChannelID: a.ID, AllSites: true}, Subscription{ChannelID: b.ID, Sites: []string{"lab", "hq"}, Randomized: Ignored}); err != nil {
		t.Fatal(err)
	}
	all, err := s.Subscriptions(t.Context(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	// By the channels' names.
	want := []Subscription{{ChannelID: b.ID, Sites: []string{"hq", "lab"}, Randomized: Ignored}, {ChannelID: a.ID, AllSites: true, Randomized: InDigest, Sites: []string{}}}
	if got := all[alert.NewDevice]; len(all) != 1 || fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("the subscriptions are %+v, want %+v", all, want)
	}

	var bad *InvalidError
	for what, sub := range map[string]Subscription{
		"no sites":                    {ChannelID: a.ID},
		"some sites and all":          {ChannelID: a.ID, AllSites: true, Sites: []string{"hq"}},
		"a site that isn't there":     {ChannelID: a.ID, Sites: []string{"moon"}},
		"a policy that doesn't exist": {ChannelID: a.ID, AllSites: true, Randomized: "maybe"},
	} {
		if err := set(sub); !errors.As(err, &bad) {
			t.Errorf("%s: %v, want an InvalidError", what, err)
		}
	}
	if err := set(Subscription{ChannelID: a.ID, AllSites: true}, Subscription{ChannelID: a.ID, AllSites: true}); !errors.As(err, &bad) {
		t.Errorf("a channel twice: %v, want an InvalidError", err)
	}
	if err := set(Subscription{ChannelID: other.ID, AllSites: true}); !errors.Is(err, ErrNotFound) {
		t.Errorf("another organization's channel: %v, want ErrNotFound", err)
	}
	if err := s.Subscribe(t.Context(), "acme", "full_moon", nil); !errors.As(err, &bad) {
		t.Errorf("a trigger that doesn't exist: %v, want an InvalidError", err)
	}
	if n := count(t, pool, `SELECT count(*) FROM notification_subscriptions`); n != 2 {
		t.Errorf("after mistakes, there are %d subscriptions, want the 2 from before", n)
	}

	// A site that goes away takes its part of the subscription along, and doesn't turn it into
	// one for all sites.
	if err := set(Subscription{ChannelID: a.ID, Sites: []string{"lab"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(t.Context(), `DELETE FROM sites WHERE org_id = 'acme' AND site_id = 'lab'`); err != nil {
		t.Fatal(err)
	}
	subs, _, err := Subscribed(t.Context(), dbtest.AppOf(pool), "acme", alert.NewDevice)
	if err != nil || len(subs) != 1 || subs[0].AllSites || len(subs[0].Sites) != 0 {
		t.Errorf("after its only site was deleted, the subscription is %+v, %v", subs, err)
	}

	// People who change the same trigger at the same time take turns.
	var g errgroup.Group
	for i := range 8 {
		id := []string{a.ID, b.ID}[i%2]
		g.Go(func() error { return set(Subscription{ChannelID: id, AllSites: true}) })
	}
	if err := g.Wait(); err != nil {
		t.Errorf("changing it at the same time: %v", err)
	}
	if err := set(); err != nil {
		t.Fatal(err)
	}
	if all, err := s.Subscriptions(t.Context(), "acme"); err != nil || len(all) != 0 {
		t.Errorf("after everybody left, the subscriptions are %v, %v", all, err)
	}
}

func TestIntegrationDeliveries(t *testing.T) {
	t.Parallel()
	s, pool := store(t)
	c := create(t, s, "acme", mail(), "hunter2")
	at := time.Date(2027, 1, 15, 8, 30, 0, 0, time.UTC)
	for i := range 4 {
		a := &alert.Alert{ID: db.NewID(), Type: alert.Single, CreatedAt: at.Add(time.Duration(i) * time.Minute), Title: alert.Say(fmt.Sprint("alert ", i))}
		for range 2 { // the second time changes nothing
			if err := Queue(t.Context(), dbtest.AppOf(pool), "acme", a, c); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := s.Test(t.Context(), "acme", c.ID); err != nil {
		t.Fatal(err)
	}

	var got []string
	f := Filter{Limit: 3}
	for {
		page, err := s.Deliveries(t.Context(), "acme", f)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range page {
			got = append(got, d.Title+" to "+d.Target)
		}
		if len(page) < f.Limit {
			break
		}
		p := page[len(page)-1].Position()
		f.After = &p
	}
	var want []string
	for i := 3; i >= 0; i-- {
		want = append(want, fmt.Sprint("alert ", i, " to ops@example.com"), fmt.Sprint("alert ", i, " to lead@example.com"))
	}
	if !slices.Equal(got, want) {
		t.Errorf("the deliveries are %q, want %q", got, want)
	}

	if _, err := pool.Exec(t.Context(), `UPDATE alert_deliveries SET state = 'failed', next_at = NULL, finished_at = now(), attempts = 7
		WHERE target = 'ops@example.com'`); err != nil {
		t.Fatal(err)
	}
	failed, err := s.Deliveries(t.Context(), "acme", Filter{States: []State{Failed}, ChannelID: c.ID, Limit: 10})
	if err != nil || len(failed) != 4 {
		t.Fatalf("%d deliveries have failed, %v, want 4", len(failed), err)
	}
	for _, tt := range []struct {
		org, channel, alert, target string
		n                           int
		err                         error
	}{
		{"other", c.ID, failed[0].AlertID, "ops@example.com", 0, ErrNoDelivery},
		{"acme", c.ID, failed[0].AlertID, "lead@example.com", 0, ErrNoDelivery}, // it hasn't failed
		{"acme", "", "", "", 0, ErrNoDelivery},
		{"acme", c.ID, failed[0].AlertID, "ops@example.com", 1, nil},
		{"acme", c.ID, "", "", 4, nil}, // the other three, and the test message
		{"acme", c.ID, "", "", 0, nil},
	} {
		if n, err := s.Retry(t.Context(), tt.org, tt.channel, tt.alert, tt.target); n != tt.n || !errors.Is(err, tt.err) {
			t.Errorf("Retry(%s, %s, %q, %q) = %d, %v; want %d, %v", tt.org, tt.channel, tt.alert, tt.target, n, err, tt.n, tt.err)
		}
	}
	if list, err := s.Deliveries(t.Context(), "other", Filter{Limit: 10}); err != nil || len(list) != 0 {
		t.Errorf("another organization sees %d deliveries, %v", len(list), err)
	}
}

func TestIntegrationSubscriptionsToPorts(t *testing.T) {
	t.Parallel()
	s, pool := store(t)
	a, b := create(t, s, "acme", hook(), key), create(t, s, "acme", mail(), "hunter2")
	for _, sql := range []string{
		`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen, merged_into)
			SELECT 'acme', id, 1, kind, status, now(), false, now(), now(), now(), into_id FROM (VALUES
				('sw1', 'infrastructure', 'active', NULL), ('sw2', 'infrastructure', 'active', NULL), ('old', 'mac', 'merged', 'sw2'), ('nas', 'mac', 'active', NULL)) v (id, kind, status, into_id)`,
		`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'old', 'sw2', now())`,
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES
			('acme', 'i1', 'core', '192.0.2.251', 'hq', 'lan', 'sw1'), ('acme', 'i2', 'attic', '192.0.2.252', 'hq', 'lan', 'sw2')`,
		`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, lag) VALUES
			('acme', 'i1', '0/1', 1, 6, true, NULL), ('acme', 'i1', '0/2', 2, 6, true, 'lag 1'), ('acme', 'i1', 'lag 1', 3, 161, false, NULL), ('acme', 'i2', '0/1', 1, 6, true, NULL)`,
	} {
		if _, err := pool.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	some := []Port{{SwitchID: "sw2", Name: ""}, {SwitchID: "sw1", Name: "0/1"}, {SwitchID: "sw1", Name: "0/2"}}
	if err := s.Subscribe(t.Context(), "acme", alert.NewOnPort, []Subscription{
		{ChannelID: a.ID, AllSites: true, Ports: some}, {ChannelID: b.ID, AllSites: true, Ports: []Port{{SwitchID: "sw1", Name: "0/1"}, {SwitchID: "sw1", Name: "0/1"}}, Randomized: InDigest},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Subscribe(t.Context(), "acme", alert.MACMoved, []Subscription{{ChannelID: a.ID, AllSites: true, Roaming: true}, {ChannelID: b.ID, AllSites: true}}); err != nil {
		t.Fatal(err)
	}
	all, err := s.Subscriptions(t.Context(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	for _, sub := range all[alert.NewOnPort] {
		want, randomized := slices.Clone(some), AsOthers // the default, for this trigger
		want[0].InfrastructureID, want[1].InfrastructureID, want[2].InfrastructureID = "i2", "i1", "i1"
		if sub.ChannelID == b.ID {
			want, randomized = want[1:2], InDigest
		}
		if !slices.Equal(sub.Ports, want) || sub.Randomized != randomized {
			t.Errorf("the subscription is %+v, want the ports %v, and %s", sub, want, randomized)
		}
	}
	for _, sub := range all[alert.MACMoved] {
		if sub.Roaming != (sub.ChannelID == a.ID) || sub.Randomized != InDigest || len(sub.Ports) != 0 {
			t.Errorf("the subscription is %+v", sub)
		}
	}

	watched := func(at Port) (names string) {
		t.Helper()
		got, err := Watched(t.Context(), dbtest.AppOf(pool), "acme", alert.NewOnPort, at)
		if err != nil {
			t.Fatal(err)
		}
		for name, c := range map[string]*Channel{"a": a, "b": b} {
			if got[c.ID] {
				names += name
			}
		}
		return names
	}
	for at, want := range map[Port]int{
		{SwitchID: "sw1", Name: "0/1"}: 2, {SwitchID: "sw1", Name: "lag 1"}: 1, {SwitchID: "sw1", Name: "0/3"}: 0, {SwitchID: "sw2", Name: "0/1"}: 1, {SwitchID: "sw2", Name: "anything"}: 1, {SwitchID: "old", Name: "0/1"}: 1, {SwitchID: "nas", Name: ""}: 0,
	} {
		if got := watched(at); len(got) != want {
			t.Errorf("%v is watched by %q, want %d", at, got, want)
		}
	}

	var bad *InvalidError
	for what, tt := range map[string]struct {
		trigger alert.Trigger
		sub     Subscription
	}{
		"no ports":                  {alert.NewOnPort, Subscription{}},
		"another port by stable ID": {alert.NewOnPort, Subscription{Ports: []Port{{InfrastructureID: "i1", Name: "0/9"}}}},
		"a port that isn't there":   {alert.NewOnPort, Subscription{Ports: []Port{{SwitchID: "sw1", Name: "0/9"}}}},
		"a device that's no switch": {alert.NewOnPort, Subscription{Ports: []Port{{SwitchID: "nas", Name: ""}}}},
		"too many ports":            {alert.NewOnPort, Subscription{Ports: slices.Repeat([]Port{{SwitchID: "sw1", Name: "0/1"}}, maxPorts+1)}},
		"ports for another one":     {alert.MACMoved, Subscription{Ports: some}},
		"roaming for another one":   {alert.NewOnPort, Subscription{Ports: some, Roaming: true}},
	} {
		tt.sub.ChannelID, tt.sub.AllSites = a.ID, true
		if err := s.Subscribe(t.Context(), "acme", tt.trigger, []Subscription{tt.sub}); !errors.As(err, &bad) {
			t.Errorf("%s: %v, want an InvalidError", what, err)
		}
	}

	// A switch that nobody polls any more takes its ports along.
	if _, err := pool.Exec(t.Context(), `DELETE FROM infrastructure_devices WHERE infrastructure_device_id = 'i1'`); err != nil {
		t.Fatal(err)
	}
	if got := watched(Port{SwitchID: "sw1", Name: "0/1"}); got != "" {
		t.Errorf("a port of a switch that's gone is still watched by %s", got)
	}
	if got := watched(Port{SwitchID: "sw2", Name: "0/1"}); got != "a" {
		t.Errorf("the other switch is watched by %q", got)
	}
}

func TestIntegrationSubscriptionsToRules(t *testing.T) {
	t.Parallel()
	s, pool := store(t)
	c := create(t, s, "acme", hook(), key)
	for _, sql := range []string{
		`INSERT INTO saved_searches (org_id, search_id, name, query, normalized, shared) VALUES ('acme', 's', 'Telnet', 'port:23', 'port:23', true)`,
		`INSERT INTO alert_rules (org_id, rule_id, name, search_id, mode, enabled) VALUES ('acme', '01JFXYZ', 'Telnet', 's', 'new', true)`,
	} {
		if _, err := pool.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	rule, subs := alert.ForRule("01JFXYZ"), []Subscription{{ChannelID: c.ID, AllSites: true}}
	if err := s.Subscribe(t.Context(), "acme", rule, subs); err != nil {
		t.Fatal(err)
	}
	if got, _, err := Subscribed(t.Context(), dbtest.AppOf(pool), "acme", rule); err != nil || len(got) != 1 || got[0].ChannelID != c.ID {
		t.Errorf("the rule's subscriptions are %+v, %v", got, err)
	}
	var bad *InvalidError
	for what, err := range map[string]error{
		"a rule that isn't there": s.Subscribe(t.Context(), "acme", alert.ForRule("x"), subs),
		"another organization's":  s.Subscribe(t.Context(), "other", rule, nil),
		"nothing but the prefix":  s.Subscribe(t.Context(), "acme", alert.ForRule(""), subs),
	} {
		if !errors.As(err, &bad) {
			t.Errorf("%s: %v, want an InvalidError", what, err)
		}
	}
}

// How many channels there can be is a matter of each organization.
func TestIntegrationAnotherOrganizationsChannels(t *testing.T) {
	t.Parallel()
	s, pool := store(t)
	if _, err := pool.Exec(t.Context(), `INSERT INTO notification_channels (org_id, channel_id, name, kind, enabled, config, secret, created_at, updated_at)
		SELECT 'other', 'c' || n, 'Channel ' || n, c.kind, c.enabled, c.config, c.secret, c.created_at, c.updated_at FROM generate_series(1, $1) n,
			(SELECT * FROM notification_channels WHERE channel_id = $2) c`, maxChannels, create(t, s, "other", hook(), key).ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(t.Context(), "acme", mail(), "hunter2"); err != nil {
		t.Errorf("our first channel, while somebody else has as many as there can be: %v", err)
	}
	if _, err := s.Create(t.Context(), "other", mail(), "hunter2"); err == nil {
		t.Error("somebody can have more than that")
	}
}
