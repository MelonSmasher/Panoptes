//go:build integration

package db_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sync/errgroup"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// SQLSTATE codes the schema's constraints fail with.
const (
	notNull    = "23502"
	foreignKey = "23503"
	unique     = "23505"
	check      = "23514"
	denied     = "42501"
)

var (
	nkeyA  = "U" + strings.Repeat("A", 55)
	nkeyB  = "U" + strings.Repeat("B", 55)
	curveA = "X" + strings.Repeat("A", 55)
	curveB = "X" + strings.Repeat("B", 55)
)

// seeded returns a database with two organizations. "acme" has address spaces "lan" and
// "lab", site "hq" in "lan", and eyes "east" and "west" there, which both route in "lan".
// "other" has one of each, called "o-lan", "o-hq" and "o-eye".
func seeded(t *testing.T) *pgxpool.Pool {
	t.Helper()
	app := dbtest.New(t).App
	must(t, app, `INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme'), ('other', 'Other')`)
	must(t, app, `INSERT INTO address_spaces (org_id, address_space_id, name) VALUES
		('acme', 'lan', 'LAN'), ('acme', 'lab', 'Lab'), ('other', 'o-lan', 'LAN')`)
	must(t, app, `INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES
		('acme', 'hq', 'HQ', 'lan'), ('other', 'o-hq', 'HQ', 'o-lan')`)
	must(t, app, `INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES
		('acme', 'east', 'hq', 'East', 'lan'), ('acme', 'west', 'hq', 'West', 'lan'),
		('other', 'o-eye', 'o-hq', 'East', 'o-lan')`)
	return app
}

func must(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(t.Context(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

type write struct {
	what string
	code string // "" if the write must succeed
	sql  string
	args []any
}

// try runs each write in a transaction of its own and rolls it back, so the cases don't
// affect each other.
func try(t *testing.T, app *pgxpool.Pool, writes []write) {
	t.Helper()
	rollback := errors.New("roll back")
	for _, w := range writes {
		var got error
		err := pgx.BeginFunc(t.Context(), app, func(tx pgx.Tx) error {
			_, got = tx.Exec(t.Context(), w.sql, w.args...)
			return rollback
		})
		if !errors.Is(err, rollback) {
			t.Fatalf("%s: %v", w.what, err)
		}
		if w.code == "" {
			if got != nil {
				t.Errorf("%s: %v, want it to work", w.what, got)
			}
			continue
		}
		wantCode(t, got, w.code, w.what)
	}
}

func TestIntegrationSitesAndEyes(t *testing.T) {
	t.Parallel()
	const (
		site = `INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ($1, $2, $3, $4)`
		eye  = `INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ($1, $2, $3, $4, $5)`
	)
	try(t, seeded(t), []write{
		{"a second site in the same address space", "", site, []any{"acme", "branch", "Branch", "lan"}},
		{"a site without an address space", notNull, site, []any{"acme", "branch", "Branch", nil}},
		{"a site in another organization's address space", foreignKey, site, []any{"acme", "branch", "Branch", "o-lan"}},
		{"a site ID with a dot", check, site, []any{"acme", "a.b", "Branch", "lan"}},
		{"two sites with one name", unique, site, []any{"acme", "branch", "HQ", "lan"}},
		{"a third eye", "", eye, []any{"acme", "north", "hq", "North", "lab"}},
		{"an eye ID with a wildcard", check, eye, []any{"acme", "*", "hq", "North", "lan"}},
		{"an eye at another organization's site", foreignKey, eye, []any{"acme", "north", "o-hq", "North", "lan"}},
		{"deleting a site that has eyes", foreignKey, `DELETE FROM sites WHERE org_id = 'acme'`, nil},
		{"deleting an unused address space", "", `DELETE FROM address_spaces WHERE address_space_id = 'lab'`, nil},
		{"deleting an eye", denied, `DELETE FROM eyes WHERE org_id = 'acme'`, nil},
		{"renaming an eye", "", `UPDATE eyes SET name = 'Far east' WHERE eye_id = 'east'`, nil},
		{"changing an eye's ID", denied, `UPDATE eyes SET eye_id = 'x' WHERE eye_id = 'east'`, nil},
	})
}

func TestIntegrationEyeKeys(t *testing.T) {
	t.Parallel()
	app := seeded(t)
	const key = `INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key) VALUES ($1, $2, $3, $4)`
	must(t, app, key, "acme", "east", nkeyA, curveA)
	try(t, app, []write{
		{"another eye's key", "", key, []any{"acme", "west", nkeyB, curveB}},
		{"a second active key", unique, key, []any{"acme", "east", nkeyB, curveB}},
		{"one nkey for two eyes", unique, key, []any{"acme", "west", nkeyA, curveB}},
		{"one nkey in two organizations", unique, key, []any{"other", "o-eye", nkeyA, curveB}},
		{"one curve key for two eyes", unique, key, []any{"acme", "west", nkeyB, curveA}},
		{"an account key as the nkey", check, key, []any{"acme", "west", "A" + nkeyB[1:], curveB}},
		{"a seed as the nkey", check, key, []any{"acme", "west", "SU" + nkeyB[1:], curveB}},
		{"the keys swapped", check, key, []any{"acme", "west", curveB, nkeyB}},
		{"replacing a key in place", denied, `UPDATE eye_keys SET nkey = $1`, []any{nkeyB}},
		{"deleting a key", denied, `DELETE FROM eye_keys`, nil},
	})

	// Enrolling again: revoke the old key, then add the new one.
	must(t, app, `UPDATE eye_keys SET revoked_at = now() WHERE org_id = 'acme' AND eye_id = 'east' AND revoked_at IS NULL`)
	must(t, app, key, "acme", "east", nkeyB, curveB)
	var active string
	err := app.QueryRow(t.Context(), `SELECT nkey FROM eye_keys WHERE org_id = 'acme' AND eye_id = 'east' AND revoked_at IS NULL`).Scan(&active)
	if err != nil {
		t.Fatal(err)
	}
	if active != nkeyB {
		t.Errorf("the active key is %s, want the new one", active)
	}
	// A revoked key stays known, so it can't come back as someone else's.
	try(t, app, []write{{"a revoked key on another eye", unique, key, []any{"acme", "west", nkeyA, curveA}}})
}

func TestIntegrationEnrollmentTokens(t *testing.T) {
	t.Parallel()
	app := seeded(t)
	const token = `INSERT INTO enrollment_tokens (org_id, token_id, site_id, secret_hash, expires_at)
		VALUES ($1, $2, $3, $4, now() + $5::text::interval)`
	hash := func(b byte) []byte { return []byte(strings.Repeat(string(rune(b)), 32)) }
	must(t, app, token, "acme", "t1", "hq", hash('a'), "1 hour")
	try(t, app, []write{
		{"a second token", "", token, []any{"acme", "t2", "hq", hash('b'), "1 hour"}},
		{"the same secret twice", unique, token, []any{"acme", "t2", "hq", hash('a'), "1 hour"}},
		{"a secret that isn't a SHA-256 hash", check, token, []any{"acme", "t2", "hq", []byte("plain"), "1 hour"}},
		{"a token that has already expired", check, token, []any{"acme", "t2", "hq", hash('b'), "-1 hour"}},
		{"a token for another organization's site", foreignKey, token, []any{"acme", "t2", "o-hq", hash('b'), "1 hour"}},
		{"used, but not by whom", check, `UPDATE enrollment_tokens SET used_at = now()`, nil},
		{"used by nobody known", foreignKey, `UPDATE enrollment_tokens SET used_at = now(), used_by_eye_id = 'x'`, nil},
		{"extending a token", denied, `UPDATE enrollment_tokens SET expires_at = now() + interval '1 year'`, nil},
	})

	// Two eyes race for one token. The guarded update lets exactly one of them have it.
	var won atomic.Int32
	g, ctx := errgroup.WithContext(t.Context())
	for _, eye := range []string{"east", "west"} {
		g.Go(func() error {
			tag, err := app.Exec(ctx, `UPDATE enrollment_tokens SET used_at = now(), used_by_eye_id = $1
				WHERE secret_hash = $2 AND used_at IS NULL AND revoked_at IS NULL AND expires_at > now()`, eye, hash('a'))
			won.Add(int32(tag.RowsAffected()))
			return err
		})
	}
	if err := g.Wait(); err != nil {
		t.Fatal(err)
	}
	if won.Load() != 1 {
		t.Errorf("%d eyes used the one-time token, want 1", won.Load())
	}
}

func TestIntegrationRanges(t *testing.T) {
	t.Parallel()
	app := seeded(t)
	const rng = `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface, anchor)
		VALUES ('acme', 'r', 'hq', $1, $2, $3, $4::text::cidr, $5, $6::text::inet)`
	try(t, app, []write{
		{"an attached range", "", rng, []any{"lan", "east", "attached", "192.0.2.0/24", "vlan30", nil}},
		{"an attached IPv6 range", "", rng, []any{"lan", "east", "attached", "2001:db8::/64", "vlan30", nil}},
		{"an attached range in another address space", "", rng, []any{"lab", "east", "attached", "192.0.2.0/24", "vlan30", nil}},
		{"an attached range without an interface", check, rng, []any{"lan", "east", "attached", "192.0.2.0/24", nil, nil}},
		{"an attached range with an empty interface", check, rng, []any{"lan", "east", "attached", "192.0.2.0/24", "", nil}},
		{"an attached range with an anchor", check, rng, []any{"lan", "east", "attached", "192.0.2.0/24", "vlan30", "192.0.2.1"}},
		{"a routed range", "", rng, []any{"lan", "east", "routed", "198.51.100.0/24", nil, "198.51.100.1"}},
		{"a routed range without an anchor", check, rng, []any{"lan", "east", "routed", "198.51.100.0/24", nil, nil}},
		{"a routed range whose anchor is a network", check, rng, []any{"lan", "east", "routed", "198.51.100.0/24", nil, "198.51.100.0/24"}},
		{"a routed range with an interface", check, rng, []any{"lan", "east", "routed", "198.51.100.0/24", "vlan30", "198.51.100.1"}},
		{"a routed IPv6 range", check, rng, []any{"lan", "east", "routed", "2001:db8::/64", nil, "198.51.100.1"}},
		{"a routed range outside the eye's routed address space", foreignKey, rng, []any{"lab", "east", "routed", "198.51.100.0/24", nil, "198.51.100.1"}},
		{"a kind that doesn't exist", check, rng, []any{"lan", "east", "wireless", "192.0.2.0/24", nil, nil}},
		{"an address with host bits as the CIDR", "22P02", rng, []any{"lan", "east", "attached", "192.0.2.7/24", "vlan30", nil}},
		{"another organization's eye", foreignKey, rng, []any{"lan", "o-eye", "attached", "192.0.2.0/24", "vlan30", nil}},
	})

	must(t, app, rng, "lan", "east", "routed", "198.51.100.0/24", nil, "198.51.100.1")
	const again = `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface)
		VALUES ('acme', 'r2', 'hq', 'lan', $1, 'attached', '198.51.100.0/24', 'vlan30')`
	try(t, app, []write{
		{"the same network from another eye", "", again, []any{"west"}},
		{"the same network twice on one eye", unique, again, []any{"east"}},
		{"moving the range out of the eye's routed address space", foreignKey, `UPDATE ranges SET address_space_id = 'lab'`, nil},
		{"moving the eye away from its routed ranges", foreignKey, `UPDATE eyes SET routed_address_space_id = 'lab' WHERE eye_id = 'east'`, nil},
		{"moving an eye that has no routed ranges", "", `UPDATE eyes SET routed_address_space_id = 'lab' WHERE eye_id = 'west'`, nil},
		{"deleting the range", "", `DELETE FROM ranges`, nil},
	})
}

func TestIntegrationExclusions(t *testing.T) {
	t.Parallel()
	app := seeded(t)
	const excl = `INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES ($1, $2, $3, $4::text::cidr)`
	must(t, app, excl, "acme", "everywhere", nil, "203.0.113.7/32")
	must(t, app, excl, "acme", "in-lan", "lan", "203.0.113.7/32")
	try(t, app, []write{
		{"the same address in another address space", "", excl, []any{"acme", "x", "lab", "203.0.113.7/32"}},
		{"the same address in another organization", "", excl, []any{"other", "x", nil, "203.0.113.7/32"}},
		{"an IPv6 network", "", excl, []any{"acme", "x", nil, "2001:db8::/32"}},
		{"everywhere, twice", unique, excl, []any{"acme", "x", nil, "203.0.113.7/32"}},
		{"one address space, twice", unique, excl, []any{"acme", "x", "lan", "203.0.113.7/32"}},
		{"another organization's address space", foreignKey, excl, []any{"acme", "x", "o-lan", "203.0.113.7/32"}},
		{"lifting an exclusion", "", `DELETE FROM exclusions WHERE exclusion_id = 'in-lan'`, nil},
	})
}

func TestIntegrationEyeConfigs(t *testing.T) {
	t.Parallel()
	app := seeded(t)
	const config = `INSERT INTO eye_configs (org_id, eye_id, version, message_type, payload) VALUES ('acme', $1, $2, 'test.Config', 'sealed')`
	const typed = `INSERT INTO eye_configs (org_id, eye_id, version, message_type, payload) VALUES ('acme', 'east', 9, $1, 'sealed')`
	must(t, app, config, "east", 1)
	try(t, app, []write{
		{"the next version", "", config, []any{"east", 2}},
		{"another eye's first version", "", config, []any{"west", 1}},
		{"version 0", check, config, []any{"east", 0}},
		// Two writers that both think they're writing version 1: one has to lose.
		{"a version that exists", unique, config, []any{"east", 1}},
		{"an eye that doesn't exist", foreignKey, config, []any{"north", 1}},
		{"no type", notNull, typed, []any{nil}},
		{"an empty type", check, typed, []any{""}},
		{"rewriting a version", denied, `UPDATE eye_configs SET payload = 'other'`, nil},
	})

	var hash []byte
	if err := app.QueryRow(t.Context(), `SELECT payload_sha256 FROM eye_configs`).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if want := sha256.Sum256([]byte("sealed")); !bytes.Equal(hash, want[:]) {
		t.Errorf("payload_sha256 is %x, want the hash of the payload, %x", hash, want)
	}
}

// What the api needs to reconcile an eye's config with its heartbeats.
func TestIntegrationReconcilingState(t *testing.T) {
	t.Parallel()
	app := seeded(t)
	const beat = `INSERT INTO eye_heartbeats (org_id, eye_id, received_at, eye_clock, guard_state, applied_config_version, applied_config_sha256)
		VALUES ('acme', $1, now(), now(), 'ok', $2, $3)`
	hash := sha256.Sum256([]byte("sealed"))
	must(t, app, beat, "east", 3, hash[:])
	try(t, app, []write{
		{"no config applied yet", "", beat, []any{"west", nil, nil}},
		{"a version without its hash", "", beat, []any{"west", 3, nil}},
		{"a hash without its version", check, beat, []any{"west", nil, hash[:]}},
		{"something that isn't a SHA-256 hash", check, beat, []any{"west", 3, []byte("short")}},
	})

	// Several api replicas see the same heartbeat. The guarded update lets one of them act,
	// and nobody again until the time is up.
	const act = `UPDATE eyes SET config_reconciled_at = now() WHERE org_id = 'acme' AND eye_id = 'east'
		AND (config_reconciled_at IS NULL OR config_reconciled_at <= now() - $1::text::interval)`
	var acted atomic.Int32
	g, ctx := errgroup.WithContext(t.Context())
	for range 4 {
		g.Go(func() error {
			tag, err := app.Exec(ctx, act, "5 minutes")
			acted.Add(int32(tag.RowsAffected()))
			return err
		})
	}
	if err := g.Wait(); err != nil {
		t.Fatal(err)
	}
	if acted.Load() != 1 {
		t.Errorf("%d replicas acted, want 1", acted.Load())
	}
	tag, err := app.Exec(t.Context(), act, "0")
	if err != nil {
		t.Fatal(err)
	}
	if tag.RowsAffected() != 1 {
		t.Error("nobody can act once the time is up")
	}
}

func TestIntegrationHeartbeats(t *testing.T) {
	t.Parallel()
	app := seeded(t)
	const beat = `INSERT INTO eye_heartbeats (org_id, eye_id, received_at, eye_clock, applied_config_version, guard_state)
		VALUES ('acme', $1, now() + $2::text::interval, now(), $3, $4)
		ON CONFLICT (org_id, eye_id) DO UPDATE SET received_at = EXCLUDED.received_at, eye_clock = EXCLUDED.eye_clock,
			applied_config_version = EXCLUDED.applied_config_version, guard_state = EXCLUDED.guard_state
		WHERE eye_heartbeats.received_at < EXCLUDED.received_at`
	must(t, app, beat, "east", "0", nil, "missing")
	must(t, app, beat, "east", "1 minute", 7, "ok")
	must(t, app, beat, "east", "-1 hour", 6, "stale") // delivered late
	var version int64
	var guard string
	err := app.QueryRow(t.Context(), `SELECT applied_config_version, guard_state FROM eye_heartbeats WHERE eye_id = 'east'`).Scan(&version, &guard)
	if err != nil {
		t.Fatal(err)
	}
	if version != 7 || guard != "ok" {
		t.Errorf("the eye's heartbeat says version %d and guard %s, want the newest one: 7 and ok", version, guard)
	}

	const status = `INSERT INTO eye_collector_status (org_id, eye_id, collector, target, state, message, since, reported_at)
		VALUES ('acme', 'east', $1, $2, $3, $4, now(), now())`
	must(t, app, status, "arp_sweep", "vlan30", "error", "interface missing")
	try(t, app, []write{
		{"a guard state that doesn't exist", check, beat, []any{"west", "0", nil, "unknown"}},
		{"another target", "", status, []any{"arp_sweep", "vlan40", "ok", ""}},
		{"the collector as a whole", "", status, []any{"arp_sweep", "", "ok", ""}},
		{"the same target twice", unique, status, []any{"arp_sweep", "vlan30", "ok", ""}},
		{"a state that doesn't exist", check, status, []any{"arp_sweep", "vlan40", "fine", ""}},
		{"a collector without a name", check, status, []any{"", "vlan40", "ok", ""}},
		{"clearing a status", "", `DELETE FROM eye_collector_status`, nil},
	})
}

// The rule that keeps routed ranges in the eye's one routed address space has a name of its
// own, so the api can turn its violation into a message people can act on.
func TestIntegrationRoutedAddressSpaceRuleIsNamed(t *testing.T) {
	t.Parallel()
	app := seeded(t)
	_, err := app.Exec(t.Context(), `
		INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, anchor)
		VALUES ('acme', 'r', 'hq', 'lab', 'east', 'routed', '198.51.100.0/24', '198.51.100.1')`)
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.ConstraintName != "ranges_in_routed_address_space" {
		t.Errorf("got %v, want a violation of ranges_in_routed_address_space", err)
	}
}
