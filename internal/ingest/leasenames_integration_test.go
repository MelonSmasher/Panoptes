//go:build integration

package ingest

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity/called"
	"github.com/melonsmasher/panoptes/internal/ingest/leases"
	"github.com/melonsmasher/panoptes/internal/ingest/nps"
)

// leaseWorld has two DHCP servers, and hosts that an eye has seen.
type leaseWorld struct {
	*world
	t     *testing.T
	i     *Ingest
	clock time.Time
}

func newLeaseWorld(t *testing.T) *leaseWorld {
	t.Helper()
	return newLeaseWorldOn(t, dbtest.NewBeside(t, dbtest.IfAsked))
}

func newLeaseWorldOn(t *testing.T, d *dbtest.DB) *leaseWorld {
	t.Helper()
	l := &leaseWorld{world: newWorldOn(t, d), t: t}
	l.clock = l.at(0)
	l.i = l.ingest(t, Config{Now: func() time.Time { return l.clock }})
	for _, id := range []string{"one", "two"} {
		l.exec(t, `INSERT INTO lease_servers (org_id, server_id, name, address_space_id, key_hash, created_at) VALUES ('acme', $1, $1, 'lan', $2, $3)`, id, nps.Hash(id), l.at(-60))
	}
	l.one(t, l.i, l.sweep(l.at(-30), macA+" 192.0.2.61", macB+" 192.0.2.62"))
	return l
}

// says has a server send its list: MAC addresses and names, by turns.
func (l *leaseWorld) says(minute float64, server string, pairs ...string) {
	l.t.Helper()
	l.sends(minute, server, pairs...)
	l.passes(minute + 0.5)
}

// sends does the same before ingest has looked at it.
func (l *leaseWorld) sends(minute float64, server string, pairs ...string) {
	l.t.Helper()
	p := leases.Post{Form: 1, Snapshot: fmt.Sprint(minute), Part: 1, Parts: 1, SentAt: l.at(minute), Unread: []string{"203.0.113.0/24"}}
	for n := 0; n < len(pairs); n += 2 {
		p.Leases = append(p.Leases, leases.Lease{IP: fmt.Sprintf("192.0.2.%d", 100+n), MAC: pairs[n], Name: pairs[n+1]})
	}
	if err := leases.Import(l.t.Context(), l.pool, nps.Hash(server), p, l.at(minute)); err != nil {
		l.t.Fatal(err)
	}
}

func (l *leaseWorld) passes(minute float64) {
	l.t.Helper()
	l.clock = l.at(minute)
	if err := l.i.nameByLease(l.t.Context(), "acme", l.clock); err != nil {
		l.t.Fatal(err)
	}
}

func (l *leaseWorld) names(what string, want ...string) {
	l.t.Helper()
	l.want(l.t, what, `SELECT mac AS a, name AS b, reporter AS c FROM device_names WHERE source = 'lease' ORDER BY mac`, want...)
}

const nameChanges = `SELECT count(*) AS a FROM events WHERE type = 'device.hostname_changed'`

func TestIntegrationLeasesNameDevices(t *testing.T) {
	t.Parallel()
	l := newLeaseWorld(t)
	was := l.query(t, `SELECT device_id AS a, last_seen AS b, (SELECT count(*) FROM bindings) AS c FROM devices ORDER BY 1`)
	l.says(0, "one", macA, "pc1.example.org", macB, "pc2")
	l.names("names", macA+" pc1.example.org lease", macB+" pc2 lease")
	l.want(t, "whether that's taken for a sign that they're there", `SELECT device_id AS a, last_seen AS b, (SELECT count(*) FROM bindings) AS c FROM devices ORDER BY 1`, was...)
	l.want(t, "first names are no news", nameChanges, "0")

	l.says(15, "one", macA, "other", macB, "pc2")
	l.names("a new name", macA+" other lease", macB+" pc2 lease")
	l.want(t, "that's told", nameChanges, "1")
	l.want(t, "the old one is history", `SELECT name AS a FROM device_name_history WHERE source = 'lease'`, "pc1.example.org")

	l.says(30, "one", macB, "pc2")
	l.names("a lease that has ended leaves the name", macA+" other lease", macB+" pc2 lease")
}

// Two servers of a pair hear of a new name one after the other, and a laptop goes from one's networks to the other's.
func TestIntegrationTwoServersNameADevice(t *testing.T) {
	t.Parallel()
	l := newLeaseWorld(t)
	l.says(0, "one", macA, "old")
	l.says(5, "two", macA, "older") // its first list, so nobody knows since when it says that
	l.says(15, "one", macA, "new")
	l.names("the one that changed last", macA+" new lease")
	l.says(20, "two", macA, "older")
	l.names("the other one says the same as before", macA+" new lease")
	l.says(30, "two", macA, "newest")
	l.names("now that one has changed last", macA+" newest lease")
	l.want(t, "nobody contradicts anybody", `SELECT count(*) AS a FROM eye_disagreements`, "0")

	// Somebody removes the second server.
	l.exec(t, `UPDATE lease_servers SET removed_at = $1 WHERE server_id = 'two'`, l.at(31))
	l.passes(32)
	l.names("the first one's counts again", macA+" new lease")
	l.want(t, "servers", `SELECT server_id AS a FROM lease_servers`, "one")
}

// The names that only a removed server gave are history, also those from before. What the other one has given as well stays.
func TestIntegrationWhatOnlyARemovedServerSaid(t *testing.T) {
	t.Parallel()
	l := newLeaseWorld(t)
	l.says(0, "one", macA, "right", macB, "same")
	l.says(5, "two", macA, "wrong", macB, "same")
	l.says(20, "two", macA, "worst", macB, "same")
	l.names("before", macA+" worst lease", macB+" same lease")
	version := l.query(t, `SELECT sum(version) AS a FROM devices`)
	// Both have the first network, and only the second server has the other one.
	const full = `SELECT network AS a FROM dhcp_scopes_full ORDER BY 1`
	l.exec(t, `INSERT INTO dhcp_scopes (org_id, server_id, network, first_ip, last_ip, active, paired, in_use, free, reserved, read_at)
		SELECT 'acme', x.server, x.network::cidr, x.network::cidr, x.network::cidr, true, true, 95, 5, 0, $1 FROM (VALUES ('one', '192.0.2.0/24'), ('two', '192.0.2.0/24'), ('two', '198.51.100.0/24')) x (server, network)`, l.at(20))
	l.exec(t, `INSERT INTO dhcp_scopes_full (org_id, address_space_id, network, since) VALUES ('acme', 'lan', '192.0.2.0/24', $1), ('acme', 'lan', '198.51.100.0/24', $1)`, l.at(20))
	l.exec(t, `UPDATE lease_servers SET removed_at = $1 WHERE server_id = 'two'`, l.at(36))
	if err := l.i.takeLeaseNames(t.Context(), "acme", 1, 1); err != nil {
		t.Fatal(err)
	}
	l.names("only its own go", macB+" same lease")
	if now := l.query(t, `SELECT sum(version) AS a FROM devices`); now[0] == version[0] {
		t.Error("the search doesn't hear of it")
	}
	l.passes(37)
	l.names("the other one's", macA+" right lease", macB+" same lease")
	l.want(t, "the full network that the other one has too", full, "192.0.2.0/24")

	// Without another server, nothing is left.
	l.exec(t, `UPDATE lease_servers SET removed_at = $1`, l.at(38))
	l.passes(39)
	l.names("after the last one")
	l.want(t, "full networks after the last one", full)
	l.want(t, "the history", `SELECT DISTINCT mac AS a, name AS b FROM device_name_history WHERE source = 'lease' ORDER BY 1, 2`, macA+" right", macA+" worst", macB+" same")
	l.want(t, "what's left of them", `SELECT (SELECT count(*) FROM lease_servers) + (SELECT count(*) FROM lease_names) + (SELECT count(*) FROM dhcp_leases) AS a`, "0")
}

// At the limit, the lease itself may be the only record of which server gave the name.
func TestIntegrationRemovingAServerAtTheNameLimit(t *testing.T) {
	t.Parallel()
	l := newLeaseWorld(t)
	l.says(0, "one", macA, "same")
	l.says(2, "two", macA, "same")
	l.exec(t, `DELETE FROM lease_names WHERE server_id = 'two'`)
	l.exec(t, `UPDATE lease_servers SET removed_at = $1 WHERE server_id = 'one'`, l.at(3))
	if err := l.i.takeLeaseNames(t.Context(), "acme", 1, 1); err != nil {
		t.Fatal(err)
	}
	l.names("the other server still says so", macA+" same lease")
	l.passes(4)
	l.exec(t, `UPDATE lease_servers SET removed_at = $1 WHERE server_id = 'two'`, l.at(5))
	l.passes(6)
	l.names("neither is left")
}

// A server's names in one address space say nothing about another one.
func TestIntegrationARemovedServerInAnotherSpace(t *testing.T) {
	t.Parallel()
	l := newLeaseWorld(t)
	l.says(0, "one", macA, "pc1")
	l.exec(t, `INSERT INTO lease_servers (org_id, server_id, name, address_space_id) VALUES ('acme', 'far', 'far', 'lab')`)
	l.exec(t, `INSERT INTO lease_names (org_id, server_id, mac, name) VALUES ('acme', 'far', $1, 'pc1')`, macA)
	l.exec(t, `UPDATE lease_servers SET removed_at = $1 WHERE server_id = 'one'`, l.at(1))
	l.passes(2)
	l.names("its name goes, though a server elsewhere has given the same")
}

// blocked waits until something waits for tx.
func (l *leaseWorld) blocked(tx pgx.Tx) {
	l.t.Helper()
	for range 500 {
		var waits bool
		if err := l.pool.QueryRow(l.t.Context(), `SELECT EXISTS (SELECT FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, int32(tx.Conn().PgConn().PID())).Scan(&waits); err != nil {
			l.t.Fatal(err)
		}
		if waits {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	l.t.Fatal("nobody waits")
}

// Another server's posts go on while one is removed, and nobody waits for them.
func TestIntegrationRemovingAServerDuringAPost(t *testing.T) {
	t.Parallel()
	l := newLeaseWorld(t)
	l.says(0, "one", macA, "pc1")
	l.says(5, "two", macA, "pc2")
	l.exec(t, `UPDATE lease_servers SET removed_at = $1 WHERE server_id = 'one'`, l.at(6))
	begin := func(sql string, args ...any) pgx.Tx {
		t.Helper()
		tx, err := l.seen.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) })
		if _, err := tx.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
		return tx
	}
	removes := func() chan error {
		done := make(chan error, 1)
		go func() { done <- l.i.nameByLease(t.Context(), "acme", l.at(7)) }()
		return done
	}
	// While it waits for a device, the other server can post.
	device := begin(`SELECT 1 FROM devices FOR UPDATE`)
	done := removes()
	l.blocked(device)
	post := begin(`SELECT 1 FROM lease_servers WHERE server_id = 'two' FOR UPDATE NOWAIT`)
	if err := device.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	// And while that one posts, it gets to its end.
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(20 * time.Second):
		t.Error("it waits for another server's post")
	}
	if err := post.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	l.want(t, "servers", `SELECT server_id AS a FROM lease_servers`, "two")
	l.names("the other one's name", macA+" pc2 lease")
}

// once makes something happen in the database the first time that a device gets a name from a lease. A sequence remembers
// that also if the transaction fails.
func (l *leaseWorld) once(owner *pgxpool.Pool, then string) {
	l.t.Helper()
	if _, err := owner.Exec(l.t.Context(), `CREATE SEQUENCE public.first_time;
		CREATE FUNCTION public.first_time() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN IF NEW.source = 'lease' AND nextval('public.first_time') = 1 THEN `+then+` END IF; RETURN NEW; END $$;
		CREATE TRIGGER first_time BEFORE INSERT ON public.device_names FOR EACH ROW EXECUTE FUNCTION public.first_time()`); err != nil {
		l.t.Fatal(err)
	}
}

func TestIntegrationNamesAreGivenAgainAfterAConflict(t *testing.T) {
	t.Parallel()
	d := dbtest.NewBeside(t, dbtest.IfAsked)
	l := newLeaseWorldOn(t, d)
	l.once(d.Owner(t), `RAISE EXCEPTION 'somebody was faster' USING ERRCODE = '40001';`)
	l.says(0, "one", macA, "pc1", macB, "pc2")
	l.names("nobody is left out", macA+" pc1 lease", macB+" pc2 lease")
}

func TestIntegrationAListThatComesWhileNamesAreGiven(t *testing.T) {
	t.Parallel()
	d := dbtest.NewBeside(t, dbtest.IfAsked)
	l := newLeaseWorldOn(t, d)
	l.sends(0, "one", macA, "pc1", macB, "pc2")
	// It comes when the first device has its name already.
	l.once(d.Owner(t), `UPDATE public.dhcp_leases SET name = 'renamed' WHERE mac = NEW.mac; UPDATE public.lease_servers SET heard_at = heard_at + interval '1 minute' WHERE server_id = 'one';`)
	l.clock = l.at(0.5)
	if err := l.i.pickLeaseNames(t.Context(), "acme", l.clock, false, 1); err != nil {
		t.Fatal(err)
	}
	l.names("the list from before", macA+" pc1 lease", macB+" pc2 lease")
	l.passes(2)
	l.names("the one that came meanwhile", macA+" renamed lease", macB+" pc2 lease")
}

// Two servers that have always disagreed don't take turns when a lease is renewed.
func TestIntegrationRenewalsDontRename(t *testing.T) {
	t.Parallel()
	l := newLeaseWorld(t)
	l.says(0, "one", macA, "pc1")
	l.says(5, "two", macA, "pc1.example.org")
	for n, longer := range []string{"one", "two", "one"} {
		l.exec(t, `UPDATE dhcp_leases SET until_at = $1::timestamptz + CASE server_id WHEN $2 THEN interval '2 days' ELSE interval '1 day' END`, l.at(0), longer)
		l.exec(t, `UPDATE lease_servers SET named_at = NULL`)
		l.passes(float64(10 + n))
		l.names("while "+longer+"'s lasts longer", macA+" pc1 lease")
	}
}

const (
	leasesOfAll = `SELECT host(ip) AS a, mac AS b FROM dhcp_leases ORDER BY ip`
	namesOfAll  = `SELECT mac AS a, name AS b FROM lease_names ORDER BY 1, 2`
	partsOfAll  = `SELECT x ->> 'mac' AS a FROM lease_parts, jsonb_array_elements(known) x ORDER BY 1`
)

// arrives keeps a part of a list that never gets complete, with leases at the same addresses as says.
func (l *leaseWorld) arrives(minute float64, server string, macs ...string) {
	l.t.Helper()
	p := leases.Post{Form: 1, Snapshot: "unfinished", Part: 1, Parts: 2, SentAt: l.at(minute)}
	for n, mac := range macs {
		p.Leases = append(p.Leases, leases.Lease{IP: fmt.Sprintf("192.0.2.%d", 100+2*n), MAC: mac, Name: "unfinished"})
	}
	if err := leases.Import(l.t.Context(), l.pool, nps.Hash(server), p, l.at(minute)); err != nil {
		l.t.Fatal(err)
	}
}

// Of leases in a network that's marked now, nothing stays that isn't about one of the installation's own devices.
func TestIntegrationLeasesInANetworkThatIsMarked(t *testing.T) {
	t.Parallel()
	l := newLeaseWorld(t)
	l.says(0, "one", macA, "pc1", macB, "Anna's phone") // at .100 and .102
	l.arrives(1, "two", macA, macB)
	l.mark(t, "guests", "192.0.2.102/32", "{}", l.at(2))
	if err := l.i.reviewVisitors(t.Context(), "acme", l.at(3)); err != nil {
		t.Fatal(err)
	}
	l.want(t, "leases", leasesOfAll, "192.0.2.100 "+macA)
	l.want(t, "names", namesOfAll, macA+" pc1")
	l.want(t, "parts", partsOfAll, macA)
	l.passes(5)
	l.names("names of devices", macA+" pc1 lease")
}

// A device can also be a visitor because of where else it has been. Its leases go too, wherever they are.
func TestIntegrationLeasesOfAVisitor(t *testing.T) {
	t.Parallel()
	l := newLeaseWorld(t)
	l.says(0, "one", macA, "Anna's phone", macB, "pc2")
	l.arrives(1, "two", macA, macB)
	l.mark(t, "guests", "192.0.2.61/32", "{}", l.at(2)) // where the eye has seen it
	if err := l.i.reviewVisitors(t.Context(), "acme", l.at(3)); err != nil {
		t.Fatal(err)
	}
	l.want(t, "who visits", `SELECT m.mac AS a FROM devices d JOIN device_macs m USING (org_id, device_id) WHERE d.visitor_since IS NOT NULL`, macA)
	l.want(t, "leases", leasesOfAll, "192.0.2.102 "+macB)
	l.want(t, "names", namesOfAll, macB+" pc2")
	l.want(t, "parts", partsOfAll, macB)
	l.names("after the review", macB+" pc2 lease")
	l.want(t, "the visitor's old name", `SELECT name AS a FROM device_name_history WHERE source = 'lease'`, "Anna's phone")
	l.exec(t, `UPDATE lease_servers SET removed_at = $1 WHERE server_id = 'one'`, l.at(4))
	l.passes(5)
	l.exec(t, `UPDATE visitor_networks SET removed_at = $1`, l.at(6))
	if err := l.i.reviewVisitors(t.Context(), "acme", l.at(6)); err != nil {
		t.Fatal(err)
	}
	l.names("after the server and the mark are gone")
}

// A list is being written while somebody marks a network, and has looked for such networks before that.
func TestIntegrationANetworkIsMarkedDuringAPost(t *testing.T) {
	t.Parallel()
	for name, another := range map[string]bool{"the first one": false, "a second one": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := dbtest.NewBeside(t, dbtest.IfAsked)
			l := newLeaseWorldOn(t, d)
			if another {
				l.mark(t, "other", "203.0.113.0/24", "{}", l.at(-20))
				if err := l.i.reviewVisitors(t.Context(), "acme", l.at(-19)); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := d.Owner(t).Exec(t.Context(), `CREATE FUNCTION public.pause() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock_shared(4242); RETURN NEW; END $$;
				CREATE TRIGGER pause BEFORE INSERT ON public.dhcp_leases FOR EACH ROW EXECUTE FUNCTION public.pause()`); err != nil {
				t.Fatal(err)
			}
			tx, err := l.seen.Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(t.Context()) //nolint:errcheck // it's over by then
			if _, err := tx.Exec(t.Context(), `SELECT pg_advisory_xact_lock(4242)`); err != nil {
				t.Fatal(err)
			}
			posted, reviewed := make(chan error, 1), make(chan error, 1)
			go func() {
				posted <- leases.Import(t.Context(), l.pool, nps.Hash("one"), leases.Post{Form: 1, Snapshot: "x", Part: 1, Parts: 1, SentAt: l.at(0),
					Leases: []leases.Lease{{IP: "192.0.2.100", MAC: macA, Name: "Anna's phone"}}}, l.at(0))
			}()
			l.blocked(tx)
			if another {
				if _, err := l.pool.Exec(t.Context(), `SELECT 1 FROM visitor_networks FOR UPDATE NOWAIT`); err == nil {
					t.Error("a network for visitors can change while a list is taken in")
				}
			}
			l.mark(t, "guests", "192.0.2.100/32", "{}", l.at(1))
			go func() { reviewed <- l.i.reviewVisitors(t.Context(), "acme", l.at(1)) }()
			for waiting := 0; waiting < 2; { // the post for this test, and the review for the post
				select {
				case err := <-reviewed:
					t.Fatalf("the review doesn't wait for the post: %v", err)
				case <-time.After(10 * time.Millisecond):
					if err := l.pool.QueryRow(t.Context(), `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0`).Scan(&waiting); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := tx.Commit(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := errors.Join(<-posted, <-reviewed); err != nil {
				t.Fatal(err)
			}
			l.want(t, "leases", leasesOfAll)
			l.want(t, "names", namesOfAll)
		})
	}
}

func TestIntegrationLeasesAreTidied(t *testing.T) {
	t.Parallel()
	l := newLeaseWorld(t)
	l.says(0, "one", macA, "first", macB, "pc2")
	l.says(15, "one", macA, "second", macB, "pc2")
	l.arrives(16, "two", macA)
	l.want(t, "before", namesOfAll, macA+" first", macA+" second", macB+" pc2")
	l.exec(t, `INSERT INTO dhcp_scope_days (org_id, address_space_id, network, day, in_use, free) SELECT 'acme', 'lan', '192.0.2.0/24', ($1::timestamptz AT TIME ZONE 'UTC')::date - n, n, 0 FROM unnest(ARRAY[0, 400, 401]) n`, l.at(70))
	if err := l.i.tidy(t.Context(), "acme", l.at(70)); err != nil {
		t.Fatal(err)
	}
	l.want(t, "a name that nobody has any more goes", namesOfAll, macA+" second", macB+" pc2")
	l.want(t, "how full a network was more than 400 days ago", `SELECT in_use AS a FROM dhcp_scope_days ORDER BY in_use`, "0", "400")
	l.want(t, "the rest of the list can still come", partsOfAll, macA)
	if err := l.i.tidy(t.Context(), "acme", l.at(77)); err != nil {
		t.Fatal(err)
	}
	l.want(t, "after an hour", partsOfAll)
}

// Whose lease it is has been clear when the list came, and isn't any more.
func TestIntegrationNamesForVisitorsAndSharedAddresses(t *testing.T) {
	t.Parallel()
	l := newLeaseWorld(t)
	l.sends(0, "one", macA, "whose", macB, "Anna's phone")
	l.exec(t, `UPDATE devices SET visitor_since = $1 WHERE device_id = (SELECT device_id FROM device_macs WHERE mac = $2)`, l.at(1), macB)
	l.exec(t, twin)
	l.passes(2)
	l.names("nobody gets a name")
}

const twin = `WITH d AS (INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', 'twin', 1, 'mac', 'active', now(), false, now(), now(), now()) RETURNING device_id)
	INSERT INTO device_macs (org_id, mac, address_space_id, device_id) SELECT 'acme', '` + macA + `', 'lab', device_id FROM d`

// Somebody splits a device just before it would get a name.
func TestIntegrationADeviceIsSplitBeforeItsName(t *testing.T) {
	t.Parallel()
	l := newLeaseWorld(t)
	l.sends(0, "one", macA, "whose")
	tx, err := l.seen.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context()) //nolint:errcheck // it's committed by then
	if _, err := tx.Exec(t.Context(), `SELECT 1 FROM devices WHERE device_id = (SELECT device_id FROM device_macs WHERE mac = $1) FOR UPDATE`, macA); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- l.i.nameByLease(t.Context(), "acme", l.at(1)) }()
	l.blocked(tx)
	if _, err := tx.Exec(t.Context(), twin); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	l.names("neither of the two gets it")
}

// A server that's switched off has no say for good.
func TestIntegrationASilentServer(t *testing.T) {
	t.Parallel()
	l := newLeaseWorld(t)
	l.says(0, "one", macA, "older")
	l.says(15, "one", macA, "old")
	l.exec(t, `UPDATE dhcp_leases SET until_at = $1`, l.at(60))
	l.says(90, "two", macA, "new")
	l.names("shortly after its lease has ended", macA+" old lease")
	l.exec(t, `UPDATE dhcp_leases SET until_at = $1 WHERE server_id = 'one'`, l.at(90-24*60))
	l.exec(t, `UPDATE lease_servers SET heard_at = $1 WHERE server_id = 'one'`, l.at(15-24*60))
	l.says(105, "two", macA, "new")
	l.names("more than a day later", macA+" new lease")
}

// With the first list, all devices that have announced a name get another one. That's no news about any of them.
func TestIntegrationTheFirstNameFromALease(t *testing.T) {
	t.Parallel()
	l := newLeaseWorld(t)
	l.exec(t, `INSERT INTO device_names (org_id, device_id, source, mac, address_space_id, name, reporter, first_seen, last_seen)
		SELECT 'acme', device_id, 'mdns', mac, 'lan', 'announced', 'east', $1, $1 FROM device_macs WHERE mac = '`+macA+`'`, l.at(-20))
	l.says(0, "one", macA, "leased")
	l.want(t, "the first one", nameChanges, "0")
	l.says(15, "one", macA, "renamed")
	l.want(t, "the second one", nameChanges, "1")
}

// What an eye has heard from the device itself comes first, and what a device announces comes after what the server knows.
func TestIntegrationWhichNameCounts(t *testing.T) {
	t.Parallel()
	l := newLeaseWorld(t)
	l.says(0, "one", macA, "by-lease", macB, "by-lease")
	l.exec(t, `INSERT INTO device_names (org_id, device_id, source, mac, address_space_id, name, reporter, first_seen, last_seen)
		SELECT 'acme', device_id, CASE mac WHEN '`+macA+`' THEN 'dhcp' ELSE 'mdns' END, mac, 'lan', 'heard', 'east', $1, $1 FROM device_macs WHERE mac IN ('`+macA+`', '`+macB+`')`, l.at(-20))
	l.want(t, "what they're called", `SELECT m.mac AS a, `+called.Own+` AS b FROM devices d JOIN device_macs m USING (org_id, device_id) WHERE m.mac IN ('`+macA+`', '`+macB+`') ORDER BY 1`, macA+" heard", macB+" by-lease")
}

// A newer name wins during grace. A list that misses its network cannot extend
// that grace, and no further list needs to arrive for the other name to win.
func TestIntegrationLeaseDeadlines(t *testing.T) {
	t.Parallel()
	l := newLeaseWorld(t)
	l.says(0, "one", macA, "first", macB, "first")
	l.says(15, "one", macA, "old", macB, "old")
	l.exec(t, `UPDATE dhcp_leases SET until_at = $1 WHERE mac = $2`, l.at(60), macA)
	l.says(90, "two", macA, "new", macB, "new")
	p := leases.Post{Form: 1, Snapshot: "missed", Part: 1, Parts: 1, SentAt: l.at(120), Unread: []string{"192.0.2.0/24"}}
	if err := leases.Import(t.Context(), l.pool, nps.Hash("one"), p, l.at(120)); err != nil {
		t.Fatal(err)
	}
	l.passes(120.5) // Process the missed list now, well before either deadline.
	const day = 24 * 60
	l.passes(60 + day - 1)
	l.names("before the first deadline", macA+" old lease", macB+" old lease")
	l.passes(60 + day)
	l.names("a day after the lease ended", macA+" new lease", macB+" old lease")
	l.passes(15 + 30*day - 1)
	l.names("before the second deadline", macA+" new lease", macB+" old lease")
	l.passes(15 + 30*day)
	l.names("thirty days after confirmation", macA+" new lease", macB+" new lease")
}

// A split moves the MAC and its name while server removal waits for the old owner.
func TestIntegrationSplitDuringLeaseRemoval(t *testing.T) {
	t.Parallel()
	l := newLeaseWorld(t)
	l.says(0, "one", macA, "away")
	l.exec(t, `UPDATE lease_servers SET removed_at = $1 WHERE server_id = 'one'`, l.at(1))
	tx, err := l.seen.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context()) //nolint:errcheck // it's committed by then
	if _, err := tx.Exec(t.Context(), `SELECT 1 FROM devices WHERE device_id = (SELECT device_id FROM device_macs WHERE mac = $1) FOR UPDATE`, macA); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- l.i.nameByLease(t.Context(), "acme", l.at(2)) }()
	l.blocked(tx)
	for _, table := range []string{"device_macs", "device_names"} {
		if _, err := tx.Exec(t.Context(), `UPDATE `+table+` SET device_id = (SELECT device_id FROM device_macs WHERE mac = $1) WHERE mac = $2`, macB, macA); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	l.names("after removal")
	l.want(t, "the new owner's history", `SELECT name AS a FROM device_name_history WHERE device_id = (SELECT device_id FROM device_macs WHERE mac = '`+macB+`')`, "away")
}

// The list ends a lease at the name limit before its device name commits.
// The import can no longer see any reason to keep a record of that name.
func TestIntegrationLeaseNameCommittedAfterItsProofGoes(t *testing.T) {
	t.Parallel()
	d := dbtest.NewBeside(t, dbtest.IfAsked)
	l := newLeaseWorldOn(t, d)
	l.sends(0, "one", macA, "late")
	l.exec(t, `INSERT INTO lease_names (org_id,server_id,mac,name)
		SELECT 'acme', 'one', ('02005e' || lpad(to_hex(i), 6, '0'))::macaddr, 'earlier' || i FROM generate_series(1,99999) i`)
	l.once(d.Owner(t), "PERFORM pg_advisory_xact_lock_shared(4243);")
	tx, err := l.seen.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context()) //nolint:errcheck // it's committed by then
	if _, err := tx.Exec(t.Context(), `SELECT pg_advisory_xact_lock(4243)`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- l.i.nameByLease(t.Context(), "acme", l.at(1)) }()
	l.blocked(tx)
	l.sends(2, "one", macB, "current")
	l.want(t, "no record left", namesOfAll, macB+" current")
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	l.want(t, "the late commit", `SELECT name AS a FROM device_names WHERE source = 'lease' AND mac = '`+macA+`'`, "late")
	l.passes(3)
	if err := l.i.tidy(t.Context(), "acme", l.at(63)); err != nil {
		t.Fatal(err)
	}
	l.names("after hourly cleanup", macB+" current lease")
	l.want(t, "history", `SELECT name AS a FROM device_name_history WHERE source = 'lease'`, "late")
}

// An ordinary device's lease is on a network just marked for visitors. A
// complete list comes before review, while the lease still identifies its IP.
func TestIntegrationLeaseListBeforeVisitorReview(t *testing.T) {
	t.Parallel()
	l := newLeaseWorld(t)
	l.says(0, "one", macA, "guest", macB, "office")
	l.mark(t, "guests", "192.0.2.100/32", "{}", l.at(1))
	l.sends(2, "one", macA, "guest", macB, "office")
	l.want(t, "leases before review", leasesOfAll, "192.0.2.102 "+macB)
	l.want(t, "names before review", namesOfAll, macB+" office")
	if err := l.i.reviewVisitors(t.Context(), "acme", l.at(3)); err != nil {
		t.Fatal(err)
	}
	l.names("after review", macB+" office lease")
	if err := l.i.tidy(t.Context(), "acme", l.at(65)); err != nil {
		t.Fatal(err)
	}
	l.names("after hourly cleanup", macB+" office lease")
	l.want(t, "remembered names", namesOfAll, macB+" office")
	l.want(t, "history", `SELECT name AS a FROM device_name_history WHERE source = 'lease'`, "guest")
}

// The second server has already been processed. Its lease gets a turn as
// soon as the first server's winning IP becomes a visitors' network.
func TestIntegrationLeaseChoiceAfterVisitorReview(t *testing.T) {
	t.Parallel()
	l := newLeaseWorld(t)
	l.says(0, "one", macA, "first")
	l.says(1, "two", macB, "", macA, "office")
	l.says(2, "one", macA, "guest")
	l.names("before review", macA+" guest lease")
	l.mark(t, "guests", "192.0.2.100/32", "{}", l.at(3))
	if err := l.i.reviewVisitors(t.Context(), "acme", l.at(4)); err != nil {
		t.Fatal(err)
	}
	l.passes(5)
	l.names("without another list", macA+" office lease")
}

// A missed network says nothing about when a name changed.
func TestIntegrationLeaseRankAfterAMissedNetwork(t *testing.T) {
	t.Parallel()
	l := newLeaseWorld(t)
	l.says(0, "one", macA, "first")
	l.says(20, "two", macA, "previous")
	l.says(30, "two", macA, "newest")
	p := leases.Post{Form: 1, Snapshot: "missed", Part: 1, Parts: 1, SentAt: l.at(40), Unread: []string{"192.0.2.0/24"}}
	if err := leases.Import(t.Context(), l.pool, nps.Hash("one"), p, l.at(40)); err != nil {
		t.Fatal(err)
	}
	l.says(50, "one", macA, "intermediate")
	l.names("the change dates from minute zero", macA+" newest lease")
	l.says(60, "two", macA, "newest")
	l.says(70, "one", macA, "intermediate")
	l.names("unchanged renewals", macA+" newest lease")
}

func TestIntegrationLeaseExpiryWaitsAtMostAnHour(t *testing.T) {
	t.Parallel()
	l := newLeaseWorld(t)
	l.says(0, "one", macA, "older")
	l.says(2, "one", macA, "old")
	l.exec(t, `UPDATE dhcp_leases SET until_at = $1`, l.at(3))
	l.exec(t, `UPDATE lease_servers SET named_at = NULL WHERE server_id = 'one'`)
	l.sends(24*60, "two", macA, "new")
	l.passes(24 * 60)
	l.passes(24*60 + 4)
	l.names("no full scan four minutes later", macA+" old lease")
	l.passes(25 * 60)
	l.names("after an hour", macA+" new lease")
	l.want(t, "no more deadlines for one", `SELECT count(*) AS a FROM lease_servers WHERE server_id = 'one' AND reconsider_at IS NOT NULL`, "0")
}

// The first batch has nothing to retire. The following one still matters.
func TestIntegrationLeaseRemovalPastASupportedName(t *testing.T) {
	t.Parallel()
	l := newLeaseWorld(t)
	l.says(0, "one", macA, "stays", macB, "goes")
	l.says(2, "two", macA, "stays")
	l.exec(t, `UPDATE lease_servers SET removed_at = $1 WHERE server_id = 'one'`, l.at(3))
	if err := l.i.takeLeaseNames(t.Context(), "acme", 1, 1); err != nil {
		t.Fatal(err)
	}
	l.names("the second batch was reached", macA+" stays lease")
}
