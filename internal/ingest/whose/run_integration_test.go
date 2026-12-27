//go:build integration

package whose

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/whose/reference"
)

// world is an organization with devices, two sign-in servers, and a clock.
type world struct {
	*testing.T
	pool  *pgxpool.Pool
	now   time.Time
	n     int
	owner string // where the database's owner connects to
	// heard is how much of the news about each device has been read.
	heard map[string]int
}

func newWorld(t *testing.T) *world {
	t.Helper()
	return newWorldOn(t, dbtest.New(t))
}

func newWorldOn(t *testing.T, d *dbtest.DB) *world {
	t.Helper()
	w := &world{T: t, heard: map[string]int{}, pool: d.App, owner: d.OwnerURL, now: time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -40).Add(9 * time.Hour)}
	w.exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Example')`)
	w.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'admin', 'admin', 'admin', '$argon2id$')`)
	w.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'east', 'East', 'east'), ('acme', 'west', 'West', 'west')`)
	return w
}

func (w *world) exec(sql string, args ...any) {
	w.Helper()
	if _, err := w.pool.Exec(w.Context(), sql, args...); err != nil {
		w.Fatalf("%s: %v", sql, err)
	}
}

func (w *world) device(id string, macs ...string) {
	w.Helper()
	w.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', $1, 1, 'mac', 'active', $2, false, $2, $2, $2)`, id, w.now)
	for _, mac := range macs {
		w.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, $2)`, mac, id)
	}
}

// signsIn has an account sign in, and stores that as package nps does. A computer's account ends with a dollar sign.
func (w *world) signsIn(server, mac, account, policy string) {
	w.Helper()
	w.n++
	kind := "person"
	if strings.HasSuffix(account, "$") {
		kind = "computer"
	}
	w.exec(`INSERT INTO signin_days AS d (org_id, server_id, mac, kind, identity_key, policy, day, first_at, last_at, total, number, ticks, account, nas, nas_address, port, authentication, provider)
		VALUES ('acme', $1, $2::text::macaddr, $3, $4, $5, ($6::timestamptz AT TIME ZONE 'UTC')::date, $6, $6, 1, $7::bigint, $7::bigint, $8, '', '192.0.2.1', 'Wi-Fi', '', '')
		ON CONFLICT (org_id, server_id, mac, kind, identity_key, policy, day) DO UPDATE SET last_at = EXCLUDED.last_at, total = d.total + 1`,
		server, mac, kind, sidOf(account), policy, w.now, w.n, `EXAMPLE\`+account)
}

// sidOf makes up an SID for an account.
func sidOf(account string) string {
	n := uint32(7)
	for _, c := range account {
		n = n*31 + uint32(c) //nolint:gosec // small
	}
	return fmt.Sprintf("S-1-5-21-1-2-3-%d", n)
}

// itself is for a world whose clock the database knows nothing of.
func itself(_ context.Context, _ db.Querier, now time.Time) (time.Time, error) { return now, nil }

func (w *world) run() Count {
	w.Helper()
	c, err := run(w.Context(), w.pool, "acme", w.now, itself)
	if err != nil {
		w.Fatal(err)
	}
	return c
}

// mark says of a policy, on both servers, whether it's only for personal devices.
func (w *world) mark(policy string, personal bool) {
	w.Helper()
	w.exec(`INSERT INTO signin_policies (org_id, server_id, policy, personal, set_by, set_at) SELECT 'acme', s, $1, $2, 'admin', now() FROM unnest(ARRAY['east', 'west']) s
		ON CONFLICT (org_id, server_id, policy) DO UPDATE SET personal = EXCLUDED.personal`, policy, personal)
}

func (w *world) later(days int) { w.now = w.now.AddDate(0, 0, days) }

// says returns what people see of a device: whose, of whom, how sure, and who said so.
func (w *world) says(id string) string {
	w.Helper()
	var ownership, account, use, computer string
	var byHand, personByHand bool
	var points, days, computers int
	err := w.pool.QueryRow(w.Context(), `SELECT n.ownership, n.ownership_chosen, n.account, n.person_chosen, coalesce(a.use, ''), coalesce(a.points, 0), coalesce(a.days, 0), coalesce(a.computer, ''), coalesce(a.computers, 0)
		FROM device_whose_now n LEFT JOIN device_whose a USING (org_id, device_id) WHERE org_id = 'acme' AND device_id = $1`, id).
		Scan(&ownership, &byHand, &account, &personByHand, &use, &points, &days, &computer, &computers)
	if err == pgx.ErrNoRows { //nolint:errorlint // it isn't wrapped
		return "nothing"
	}
	if err != nil {
		w.Fatal(err)
	}
	out := ownership
	if byHand {
		out += " by hand"
	}
	if account != "" {
		out += ", " + strings.TrimPrefix(account, `EXAMPLE\`)
	}
	if personByHand {
		out += " by hand"
	}
	if use != "" {
		out += fmt.Sprintf(", %s %d/%d", use, points, days)
	}
	if computer != "" {
		out += ", " + strings.TrimPrefix(computer, `EXAMPLE\`)
	}
	if computers > 0 {
		out += fmt.Sprintf(" of %d", computers)
	}
	return out
}

func (w *world) expect(when, id, want string) {
	w.Helper()
	if got := w.says(id); got != want {
		w.Errorf("%s: %s is %q, want %q", when, id, got, want)
	}
}

// told returns the news about a device since the last time, and version its version.
func (w *world) told(id string) (list []string) {
	w.Helper()
	rows, _ := w.pool.Query(w.Context(), `SELECT event FROM events WHERE org_id = 'acme' AND device_id = $1 AND type = 'device.whose_changed' ORDER BY occurred_at, event_id OFFSET $2`, id, w.heard[id])
	raw, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		w.Fatal(err)
	}
	w.heard[id] += len(raw)
	for _, b := range raw {
		var ev eventsv1.Event
		if err := proto.Unmarshal(b, &ev); err != nil {
			w.Fatal(err)
		}
		d := ev.GetDeviceWhoseChanged()
		s := fmt.Sprintf("%s>%s %s>%s", d.GetOldOwnership(), d.GetOwnership(), d.GetOldAccount(), d.GetAccount())
		if ev.GetBaseline() {
			s += " (baseline)"
		}
		list = append(list, strings.ReplaceAll(s, `EXAMPLE\`, ""))
	}
	return list
}

func (w *world) version(id string) (n int64) {
	w.Helper()
	if err := w.pool.QueryRow(w.Context(), `SELECT version FROM devices WHERE org_id = 'acme' AND device_id = $1`, id).Scan(&n); err != nil {
		w.Fatal(err)
	}
	return n
}

func (w *world) choose(id string, c Choice) {
	w.Helper()
	if err := pgx.BeginFunc(w.Context(), w.pool, func(tx pgx.Tx) error {
		return Choose(w.Context(), tx, "acme", identity.DeviceID(id), c, "admin", w.now)
	}); err != nil {
		w.Fatal(err)
	}
}

const phone, laptop, dock = "02:00:5e:00:53:01", "02:00:5e:00:53:02", "02:00:5e:00:53:03"

func TestIntegrationWhoseItIs(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("phone", phone)
	w.device("laptop", laptop)
	for range 6 {
		w.signsIn("east", phone, "sam", "Own")
		w.signsIn("east", laptop, "jo", "Staff")
		w.signsIn("west", laptop, "PC-042$", "")
		w.later(1)
	}
	w.run()
	w.expect("before anybody has said anything", "phone", "unknown, sam, main 6/6")
	w.expect("before anybody has said anything", "laptop", "unknown, jo, main 6/6, PC-042$")

	w.mark("Own", true)
	w.exec(`INSERT INTO whose_settings VALUES ('acme', true, 'admin', now())`)
	w.told("phone")
	if c := w.run(); c.Changed != 2 {
		t.Errorf("%d devices changed", c.Changed)
	}
	w.expect("the policy is for personal devices", "phone", "personal, sam, main 6/6")
	w.expect("only the company's computers join the domain", "laptop", "company, jo, main 6/6, PC-042$")
	if got := w.told("phone"); len(got) != 1 || got[0] != "unknown>personal sam>sam" {
		t.Errorf("the timeline has %q", got)
	}

	// Nothing has changed, so nothing is written, and one more sign-in is no reason to put the device into the index again.
	version := w.version("phone")
	if c := w.run(); c.Changed != 0 || c.Devices != 2 {
		t.Errorf("a second run: %+v", c)
	}
	w.signsIn("east", phone, "sam", "Own")
	if c := w.run(); c.Changed != 0 || w.version("phone") != version {
		t.Errorf("a sign-in: %+v, version %d and %d", c, version, w.version("phone"))
	}
	w.expect("one more day", "phone", "personal, sam, main 7/7")

	// By hand always wins, and what the sign-ins say below that is no news.
	company, person := Company, "Room 12"
	w.choose("phone", Choice{Ownership: &company, Person: &person})
	w.mark("Own", false)
	w.run()
	w.expect("by hand", "phone", "company by hand, Room 12 by hand, main 7/7")
	if got := w.told("phone"); len(got) != 0 {
		t.Errorf("news about what doesn't count: %q", got)
	}
	unknown, nobody := Unknown, ""
	w.choose("phone", Choice{Ownership: &unknown, Person: &nobody})
	w.expect("taken back", "phone", "unknown, sam, main 7/7")
}

// A device uses so many policies in a day that some aren't stored by name. Whatever they were, it isn't personal.
func TestIntegrationPoliciesWithoutAName(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("phone", phone)
	w.signsIn("east", phone, "sam", "Own")
	w.signsIn("east", phone, "sam", Other)
	w.run()
	w.mark("Own", true)
	w.mark(Other, true)
	w.run()
	w.expect("all policies are marked, even that one", "phone", "unknown, early 0/1")
}

// Two devices become one and two again. Each has its own answer after that, and what was said about it.
func TestIntegrationMergedAndTakenApart(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(`INSERT INTO whose_settings VALUES ('acme', true, 'admin', now())`)
	w.device("phone", phone)
	w.device("laptop", laptop)
	for range 6 {
		w.signsIn("east", phone, "sam", "Own")
		w.signsIn("east", laptop, "PC-042$", "")
		w.later(1)
	}
	w.run()
	w.mark("Own", true)
	w.run()
	w.expect("before", "phone", "personal, sam, main 6/6")
	person := "Robin"
	w.choose("phone", Choice{Person: &person})

	w.exec(`UPDATE device_macs SET device_id = 'laptop' WHERE device_id = 'phone'`)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'phone', 'laptop', $1)`, w.now)
	w.run()
	w.expect("merged", "laptop", "company, Robin by hand, main 6/6, PC-042$")
	if got := w.says("phone"); got != "unknown, Robin by hand" {
		t.Errorf("what's left of it says %q", got)
	}

	w.exec(`DELETE FROM device_aliases`)
	w.exec(`UPDATE device_macs SET device_id = 'phone' WHERE mac = $1::text::macaddr`, phone)
	w.run()
	w.expect("taken apart", "phone", "personal, Robin by hand, main 6/6")
	w.expect("taken apart", "laptop", "company, PC-042$")
}

// Devices that two computers share, that somebody else has too, and that are only visiting.
func TestIntegrationWhoseItIsNot(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("dock", dock)
	w.device("phone", phone)
	w.device("laptop", laptop)
	for range 6 {
		w.signsIn("east", dock, "sam", "Staff")
		w.signsIn("east", phone, "sam", "Staff")
		w.later(1)
	}
	w.signsIn("east", dock, "PC-1$", "")
	w.run()
	w.expect("one computer", "dock", "unknown, sam, main 6/6, PC-1$")
	w.later(1)
	w.signsIn("east", dock, "PC-2$", "")
	w.run()
	w.expect("two computers", "dock", "unknown, adapter 0/0 of 2")
	w.later(15)
	w.run()
	w.expect("the first never came back, and nobody has signed in since", "dock", "unknown, PC-2$")

	w.exec(`INSERT INTO device_macs (org_id, mac, device_id, address_space_id) VALUES ('acme', $1::text::macaddr, 'laptop', 'other')`, phone)
	w.run()
	w.expect("two devices have its address", "phone", "nothing")
	w.expect("two devices have its address", "laptop", "nothing")
}

// A school has several sign-in servers, and its computers use whichever answers.
func TestIntegrationOneComputerSeveralServers(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(`INSERT INTO whose_settings VALUES ('acme', true, 'admin', now())`)
	w.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'north', 'North', 'north'), ('acme', 'south', 'South', 'south')`)
	w.device("laptop", laptop)
	w.device("other", phone)
	for range 6 {
		for _, server := range []string{"east", "west", "east"} {
			w.signsIn(server, laptop, "PC-042$", "")
			w.signsIn(server, laptop, "jo", "Staff")
		}
		for _, server := range []string{"east", "north", "west", "south", "east", "south"} {
			w.signsIn(server, phone, "PC-043$", "")
			w.signsIn(server, phone, "sam", "Staff")
		}
		w.run()
		w.expect("two servers", "laptop", w.says("laptop")) // it's there at all
		w.later(1)
	}
	w.run()
	w.expect("two servers", "laptop", "company, jo, main 6/6, PC-042$")
	w.expect("four servers", "other", "company, sam, main 6/6, PC-043$")
}

// By hand, somebody else has it. That the sign-ins name another one now is nothing that anybody sees, so nothing is indexed.
func TestIntegrationNothingChangesBehindWhatWasSaid(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("phone", phone)
	for range 6 {
		w.signsIn("east", phone, "sam", "Staff")
		w.later(1)
	}
	w.run()
	company, person := Company, "Room 12"
	w.choose("phone", Choice{Ownership: &company, Person: &person})
	version := w.version("phone")
	for range 20 {
		w.signsIn("east", phone, "jo", "Staff")
		w.later(1)
	}
	if c := w.run(); c.Changed != 0 || w.version("phone") != version {
		t.Errorf("%+v, version %d and %d", c, version, w.version("phone"))
	}
	var account string
	if err := w.pool.QueryRow(t.Context(), `SELECT account FROM device_whose WHERE device_id = 'phone'`).Scan(&account); err != nil || account != `EXAMPLE\jo` {
		t.Errorf("below that, it's %q: %v", account, err)
	}
	nobody := ""
	w.choose("phone", Choice{Person: &nobody})
	w.expect("without that", "phone", "company by hand, jo, main 20/20")
}

// One works out what depends on what was said, right after somebody has said it. The timeline takes back what's wrong.
func TestIntegrationSaidByHandAndTakenBack(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("ipad", phone)
	w.signsIn("east", phone, "it", "Own")
	w.run()
	w.mark("Own", true)
	w.run()
	w.expect("before", "ipad", "personal, it, early 1/1")
	w.told("ipad")
	company := Company
	w.choose("ipad", Choice{Ownership: &company})
	if err := One(t.Context(), w.pool, "acme", w.now, "ipad"); err != nil {
		t.Fatal(err)
	}
	w.expect("the company's by hand", "ipad", "company by hand, early 0/1")
	unknown := Unknown
	w.choose("ipad", Choice{Ownership: &unknown})
	if err := One(t.Context(), w.pool, "acme", w.now, "ipad"); err != nil {
		t.Fatal(err)
	}
	w.told("ipad")
	w.signsIn("west", phone, "it", "Staff") // it was late
	w.run()
	w.expect("something speaks against it", "ipad", "unknown, early 0/1")
	if got := w.told("ipad"); len(got) != 1 || got[0] != "personal>unknown it>" {
		t.Errorf("the timeline has %q", got)
	}
}

// Before somebody marks a policy, they can see what that would do.
func TestIntegrationPreview(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(`INSERT INTO whose_settings VALUES ('acme', true, 'admin', now())`)
	for id, mac := range map[string]string{"phone": phone, "laptop": laptop, "tablet": dock} {
		w.device(id, mac)
		w.signsIn("east", mac, "sam", "Own")
	}
	w.signsIn("east", laptop, "PC-042$", "")
	company := Company
	w.choose("tablet", Choice{Ownership: &company})
	w.run()
	preview := func(personal bool) string {
		t.Helper()
		ids, err := Preview(t.Context(), w.pool, "acme", Policy{"east", "Own"}, personal)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(ids, " ")
	}
	if got := preview(true); got != "phone" {
		t.Errorf("marking it changes %q", got)
	}
	w.mark("Own", true)
	w.mark(Other, true)
	w.run()
	if got := preview(false); got != "phone" {
		t.Errorf("and taking it back %q", got)
	}
	if got := preview(true); got != "" {
		t.Errorf("the same again changes %q", got)
	}
}

// Somebody has split a MAC address by address space. What was on it may be what proves that it's the company's.
func TestIntegrationASplitMAC(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("laptop", laptop, phone)
	w.device("other")
	w.signsIn("east", laptop, "PC-042$", "")
	w.signsIn("east", phone, "sam", "Own")
	w.run()
	w.mark("Own", true)
	w.run()
	w.expect("a joined laptop", "laptop", "unknown, early 0/1, PC-042$")
	w.exec(`INSERT INTO device_macs (org_id, mac, device_id, address_space_id) VALUES ('acme', $1::text::macaddr, 'other', 'other')`, laptop)
	w.run()
	w.expect("its cable is two devices' now", "laptop", "unknown, early 0/1")
}

// What somebody has said keeps a device, also if it was about a part of it. What the sign-ins say doesn't, and neither does what was
// taken back.
func TestIntegrationWhatKeepsADevice(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("phone", phone)
	w.device("tablet", dock)
	w.signsIn("east", phone, "sam", "Staff")
	w.run()
	kept := func(when, id string, want bool) {
		t.Helper()
		var is bool
		if err := w.pool.QueryRow(t.Context(), `SELECT is_kept('acme', $1)`, id).Scan(&is); err != nil || is != want {
			t.Errorf("%s, %s is kept: %v, want %v (%v)", when, id, is, want, err)
		}
	}
	kept("with an answer from the sign-ins", "phone", false)
	company, unknown := Company, Unknown
	w.choose("phone", Choice{Ownership: &company})
	kept("said by hand", "phone", true)
	w.exec(`UPDATE device_macs SET device_id = 'tablet' WHERE device_id = 'phone'`)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'phone', 'tablet', $1)`, w.now)
	kept("said about a part of it", "tablet", true)
	w.choose("tablet", Choice{Ownership: &unknown})
	kept("and taken back", "tablet", false)
	w.choose("tablet", Choice{Ownership: &company})
	kept("and said again", "tablet", true)

	// A never-answered switch at an address keeps the host there only while the switch is still in service.
	w.device("host", laptop)
	w.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`)
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`)
	w.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', 'b1', 'lan', '192.0.2.50', $1::text::macaddr, 'host', 1, $2, $2, $2, '5 minutes')`, laptop, w.now)
	w.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id)
		VALUES ('acme', 'sw', 'sw', '192.0.2.50', 'hq', 'lan')`)
	kept("at a never-answered switch's address", "host", true)
	w.exec(`UPDATE infrastructure_devices SET displaced_at = $1 WHERE org_id = 'acme' AND infrastructure_device_id = 'sw'`, w.now)
	kept("once that switch is displaced", "host", false)
	w.exec(`UPDATE infrastructure_devices SET displaced_at = NULL, out_of_service_at = $1 WHERE org_id = 'acme' AND infrastructure_device_id = 'sw'`, w.now)
	kept("once that switch is out of service", "host", false)
}

// What an administrator says while a run is on its way counts in everything that the run still writes, and only one runs at a time.
func TestIntegrationOneRunAtATime(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	lock, err := alone(t.Context(), w.pool, "acme")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 400*time.Millisecond)
	defer cancel()
	if _, err := Run(ctx, w.pool, "acme", w.now); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a second run at the same time: %v", err)
	}
	if other, err := alone(t.Context(), w.pool, "globex"); err != nil {
		t.Error(err)
	} else {
		other.Release(t.Context())
	}
	lock.Release(t.Context())
	w.run()
}

// A choice that was taken back for a device stays taken back, whatever is merged and taken apart later.
func TestIntegrationTakenBackStaysThat(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for id, mac := range map[string]string{"x": phone, "a": laptop, "b": dock} {
		w.device(id, mac)
	}
	alice, nobody := "Alice", ""
	merge := func(from, into string) time.Time {
		w.exec(`UPDATE device_aliases SET new_device_id = $2 WHERE new_device_id = $1`, from, into)
		w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', $1, $2, $3)`, from, into, w.now)
		return w.now
	}
	apart := func(since time.Time, id string, with ...string) {
		w.exec(`DELETE FROM device_aliases WHERE old_device_id = $1`, id)
		w.exec(`UPDATE device_aliases SET new_device_id = $1 WHERE old_device_id = ANY ($2)`, id, with)
		if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
			return TakenApart(t.Context(), tx, "acme", identity.DeviceID(id), since)
		}); err != nil {
			t.Fatal(err)
		}
	}
	w.choose("x", Choice{Person: &alice})
	first := merge("x", "a")
	w.expect("merged", "a", "unknown, Alice by hand")
	w.later(1)
	w.choose("a", Choice{Person: &nobody})
	w.expect("taken back", "a", "nothing")
	w.later(1)
	second := merge("a", "b")
	w.later(1)
	apart(second, "a", "x")
	w.expect("merged with another one and taken apart", "a", "nothing")
	apart(first, "x")
	w.expect("alone again, as before all that", "x", "unknown, Alice by hand")
}

// Two devices share a MAC address, each in its own address space. If one is deleted, nobody can tell which of the two somebody had signed in on. So
// that doesn't count for the other one, and it takes another sign-in to say whose that is.
func TestIntegrationDeletingOneOfTwo(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("one", laptop)
	w.device("two", phone)
	w.exec(`INSERT INTO device_macs (org_id, mac, device_id, address_space_id) VALUES ('acme', $1::text::macaddr, 'two', 'other')`, laptop)
	w.mark("Own", true)
	for range 6 {
		w.signsIn("east", laptop, "PC-042$", "")
		w.signsIn("east", laptop, "jo", "Staff")
		w.signsIn("east", phone, "sam", "Own")
		w.later(1)
	}
	w.run()
	w.expect("something may be missing", "two", "unknown, sam, main 6/6")
	// What delete_device does with what goes by MAC address, for the first one.
	for _, table := range []string{"signin_days", "signin_seen", "signin_taken"} {
		w.exec(`WITH macs AS (SELECT mac FROM device_macs WHERE device_id = 'one'), alone AS (SELECT mac FROM macs m WHERE NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.mac = m.mac AND o.device_id <> 'one'))
			DELETE FROM ` + table + ` t WHERE ` + w.storeCondition(table))
	}
	w.exec(`DELETE FROM device_macs WHERE device_id = 'one'`)
	w.run()
	w.expect("nobody has signed in since", "two", "nothing")
	w.exec(`UPDATE signin_taken SET taken_at = $1`, w.now) // the database has another clock than this world
	w.later(1)
	w.signsIn("east", laptop, "PC-042$", "")
	w.run()
	w.expect("now it's the computer's", "two", "unknown, PC-042$")
}

func (w *world) storeCondition(table string) (condition string) {
	w.Helper()
	if err := w.pool.QueryRow(w.Context(), `SELECT condition FROM device_stores WHERE table_name = $1`, table).Scan(&condition); err != nil {
		w.Fatal(err)
	}
	return condition
}

// Devices with all kinds of habits, over more than a year, through the database: records come in late, days go by count, devices are
// merged and taken apart, servers are deleted, and accounts left out. At each moment, the answers are those of somebody who has all
// the sign-ins that there ever were. This compares the names, too.
func TestIntegrationRandomWorlds(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	n := 20
	if given, err := strconv.Atoi(os.Getenv("PANOPTES_WHOSE_DEVICES")); err == nil {
		n = given
	}
	r := rand.New(rand.NewPCG(5, 11)) //nolint:gosec // it has to be the same each time
	mac := func(i int, address string) string {
		return fmt.Sprintf("02:00:5e:%02x:%02x:0%s", i/250, i%250, address)
	}
	id := func(i int, address string) string { return fmt.Sprintf("dev-%d-%s", i, address) }
	w.now = begins
	const length = 420
	var coming []arrival
	for i := range n { // each has two addresses, which are one device or two
		for _, address := range []string{"a", "b"} {
			w.device(id(i, address), mac(i, address))
			coming = append(coming, random(r, mac(i, address), length)...)
		}
	}
	slices.SortStableFunc(coming, func(a, b arrival) int { return a.here.Compare(b.here) })
	one, set, ever, taken := make([]bool, n), randomSet(r), map[string][]reference.SignIn{}, map[string]time.Time{}
	say := func() {
		w.exec(`DELETE FROM signin_accounts`)
		w.exec(`DELETE FROM signin_policies`)
		w.exec(`DELETE FROM whose_settings`)
		for who := range set.LeftOut {
			w.exec(`INSERT INTO signin_accounts (org_id, identity_key, account, person, set_by, set_at) VALUES ('acme', $1, $1, false, 'admin', now())`, who)
		}
		for p, yes := range set.Personal {
			w.exec(`INSERT INTO signin_policies (org_id, server_id, policy, personal, set_by, set_at) VALUES ('acme', $1, $2, $3, 'admin', now())`, p.Server, p.Name, yes)
		}
		if set.OnlyCompanyComputers != nil {
			w.exec(`INSERT INTO whose_settings VALUES ('acme', $1, 'admin', now())`, *set.OnlyCompanyComputers)
		}
	}
	say()
	for day := 0; day < length+30; day += 1 + r.IntN(3) {
		midnight := begins.AddDate(0, 0, day)
		if r.IntN(60) == 0 {
			server := []string{"east", "west"}[r.IntN(2)]
			for m, list := range ever {
				for _, s := range list {
					if s.Server == server {
						taken[m] = midnight
					}
				}
				ever[m] = slices.DeleteFunc(list, func(s reference.SignIn) bool { return s.Server == server })
			}
			w.exec(`DELETE FROM signin_servers WHERE server_id = $1`, server)
			w.exec(`UPDATE signin_taken SET taken_at = $1 WHERE taken_at > now() - interval '1 minute'`, midnight) // the database has its own clock
			w.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', $1, $1, $1)`, server)
			say()
		}
		if r.IntN(25) == 0 {
			set = randomSet(r)
			say()
		}
		w.now = midnight.Add(23*time.Hour + 30*time.Minute)
		rows := &pgx.Batch{}
		for ; len(coming) > 0 && !coming[0].here.After(w.now); coming = coming[1:] {
			s := coming[0].SignIn
			if !s.At.After(taken[s.Address]) {
				continue
			}
			ever[s.Address] = append(ever[s.Address], s)
			kind := "person"
			if s.Computer {
				kind = "computer"
			}
			rows.Queue(`INSERT INTO signin_days AS d (org_id, server_id, mac, kind, identity_key, policy, day, first_at, last_at, total, number, ticks, account, nas, nas_address, port, authentication, provider)
				VALUES ('acme', $1, $2::text::macaddr, $3, $4, $5, ($6::timestamptz AT TIME ZONE 'UTC')::date, $6, $6, 1, 1, 1, $4, '', '', 'Wi-Fi', '', '')
				ON CONFLICT (org_id, server_id, mac, kind, identity_key, policy, day) DO UPDATE SET first_at = least(d.first_at, EXCLUDED.first_at), last_at = greatest(d.last_at, EXCLUDED.last_at)`,
				s.Server, s.Address, kind, s.Who, s.Policy, s.At)
		}
		rows.Queue(`DELETE FROM signin_days WHERE last_at < $1 AND kind <> 'person'`, w.now.AddDate(0, 0, -90)) // as package nps does
		for i := range one {
			if r.IntN(40) == 0 { // somebody makes one device of the two, or takes that back
				one[i] = !one[i]
				if one[i] {
					rows.Queue(`UPDATE device_macs SET device_id = $2 WHERE device_id = $1`, id(i, "b"), id(i, "a"))
				} else {
					rows.Queue(`UPDATE device_macs SET device_id = $1 WHERE mac = $2::text::macaddr`, id(i, "b"), mac(i, "b"))
				}
			}
		}
		if err := w.pool.SendBatch(t.Context(), rows).Close(); err != nil {
			t.Fatal(err)
		}
		w.run()
		got := map[string]reference.Answer{}
		list, _ := w.pool.Query(t.Context(), `SELECT device_id, ownership, use, account, points, days, maybe_anew FROM device_whose`)
		var device string
		var a reference.Answer
		if _, err := pgx.ForEachRow(list, []any{&device, &a.Whose, &a.Use, &a.Named, &a.Points, &a.Days, &a.Anew}, func() error {
			if a.Adapter = a.Use == "adapter"; a.Adapter {
				a.Use = ""
			}
			got[device] = a
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		for i := range one {
			for _, address := range []string{"a", "b"} {
				macs := []string{mac(i, address)}
				if one[i] {
					if macs = []string{mac(i, "a"), mac(i, "b")}; address == "b" {
						if a, there := got[id(i, "b")]; there {
							t.Fatalf("a part of another device has an answer: %+v", a)
						}
						continue
					}
				}
				world := reference.World{Now: w.now, OnlyCompanyComputers: set.OnlyCompanyComputers, Personal: map[[2]string]bool{}, LeftOut: set.LeftOut}
				for p, yes := range set.Personal {
					world.Personal[[2]string{p.Server, p.Name}] = yes
				}
				var all []reference.SignIn
				for _, m := range macs {
					if all = append(all, ever[m]...); taken[m].After(world.TakenAway) {
						world.TakenAway = taken[m]
					}
				}
				want, is := reference.Of(all, world), got[id(i, address)]
				if want.Computer = ""; is.Whose == "" {
					is.Whose = "unknown"
				}
				if is != want {
					t.Fatalf("%s (one: %v) on day %d:\n got %+v\nwant %+v", id(i, address), one[i], day, is, want)
				}
			}
		}
	}
}

// The search has whose a device is, so it's indexed again if that's another answer, and only then.
func TestIntegrationIndexedAgain(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("phone", phone)
	w.run()
	version := w.version("phone")
	for range 5 {
		w.signsIn("east", phone, "sam", "Staff")
		w.later(1)
	}
	w.run()
	after := w.version("phone")
	if after == version {
		t.Error("the index doesn't hear of Sam")
	}
	w.signsIn("east", phone, "sam", "Staff")
	w.run()
	if v := w.version("phone"); v != after {
		t.Errorf("one more day has it indexed again: %d and %d", after, v)
	}
}

// A server is deleted, and years go by. What followed from the server goes at once, and time alone changes nothing.
func TestIntegrationWhatIsGone(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(`INSERT INTO whose_settings VALUES ('acme', true, 'admin', now())`)
	w.mark("Own", true)
	w.device("phone", phone)
	w.device("laptop", laptop)
	for range 6 {
		w.signsIn("east", phone, "sam", "Own")
		w.signsIn("west", phone, "sam", "Staff")
		w.signsIn("west", phone, "PC-666$", "") // from a key that somebody has stolen
		w.signsIn("east", laptop, "jo", "Staff")
		w.signsIn("east", laptop, "PC-042$", "")
		w.later(1)
	}
	w.run()
	w.expect("a false computer", "phone", "company, sam, main 6/6, PC-666$")
	w.exec(`DELETE FROM signin_servers WHERE server_id = 'west'`)
	w.now = time.Now().UTC() // the database notes that with its own clock
	w.run()
	w.expect("its server is deleted, and what's left says nothing any more", "phone", "nothing")
	w.expect("the other one's", "laptop", "company, jo, main 6/6, PC-042$")
	w.later(1)
	w.signsIn("east", phone, "sam", "Own")
	w.run()
	w.expect("the next sign-in", "phone", "personal, early 0/1")
	version := w.version("phone")
	for range 3 {
		w.later(400)
		w.exec(`DELETE FROM signin_days WHERE kind <> 'person' AND last_at < $1`, w.now.AddDate(0, 0, -90)) // as package nps does by the real date
		if c := w.run(); c.Changed != 0 {
			t.Errorf("time alone changes %d devices", c.Changed)
		}
	}
	w.expect("years later", "phone", "personal, early 0/1")
	w.expect("years later", "laptop", "company, jo, main 6/6, PC-042$")
	if v := w.version("phone"); v != version {
		t.Errorf("the phone is put into the index again: %d and %d", version, v)
	}
	w.exec(`DELETE FROM signin_servers`)
	w.run()
	w.expect("all servers are deleted", "phone", "nothing")
	w.expect("all servers are deleted", "laptop", "nothing")
}

// Of each account, the last days stay, however old they are. A day that's in the future because of a wrong clock takes nobody's place.
func TestIntegrationDaysGoByCount(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("phone", phone)
	w.now = w.now.AddDate(0, 0, -400)
	for d := range Kept + 30 {
		if d < 10 {
			w.signsIn("west", phone, "jo", "Own")
		}
		w.signsIn("east", phone, "sam", "Own")
		w.signsIn("east", phone, "sam", "Staff") // two rows for one day
		w.later(1)
	}
	now := w.now
	w.later(300)
	w.signsIn("east", phone, "sam", "Own")
	w.device("laptop", laptop)
	for d := range 150 {
		w.now = now.AddDate(0, 0, d-149)
		w.signsIn("east", laptop, "alma", "Staff")
	}
	w.now = now
	w.run()
	days := func(who string) (n int, whole bool) {
		t.Helper()
		if err := w.pool.QueryRow(t.Context(), `SELECT (SELECT count(DISTINCT day) FROM signin_days WHERE identity_key = $1 AND last_at <= $2), whole FROM signin_seen WHERE identity_key = $1`, sidOf(who), now).Scan(&n, &whole); err != nil {
			t.Fatal(err)
		}
		return n, whole
	}
	if n, whole := days("sam"); n != Kept || whole {
		t.Errorf("%d of Sam's days are there, all of them: %v", n, whole)
	}
	if n, whole := days("jo"); n != 10 || !whole {
		t.Errorf("%d of Jo's days are there, all of them: %v", n, whole)
	}
	// Somebody who's there each day gets rid of a day as soon as there's one too many.
	w.now = now.AddDate(0, 0, 1)
	w.signsIn("east", laptop, "alma", "Staff")
	w.run()
	now = w.now
	if n, whole := days("alma"); n != 150 || whole {
		t.Errorf("%d of Alma's 151 days are there, all of them: %v", n, whole)
	}
	w.later(420)
	w.signsIn("east", phone, "sam", "Own")
	w.run()
	if n, whole := days("jo"); n != 0 || whole {
		t.Errorf("more than 400 days behind, Jo has %d days, all of them: %v", n, whole)
	}
}

// A sign-in from when the clock was years ahead must never make everybody else look 400 days behind and delete their days.
func TestIntegrationAFutureSignInDeletesNobodysDays(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("phone", phone)
	for range 10 {
		w.signsIn("east", phone, "sam", "Own")
		w.later(1)
	}
	now := w.now
	w.run()

	// Somebody signs in while the clock is two years ahead, and noteAll records them in signin_seen.
	w.now = now.AddDate(2, 0, 0)
	w.signsIn("east", phone, "jo", "Own")
	if err := noteAll(t.Context(), w.pool, "acme", time.Time{}, w.now); err != nil {
		t.Fatal(err)
	}

	// Once the clock is right again and pruning runs, Sam's days stay intact.
	w.now = now.AddDate(0, 0, 2)
	w.run()
	var n int
	var whole bool
	if err := w.pool.QueryRow(t.Context(), `SELECT (SELECT count(DISTINCT day) FROM signin_days WHERE identity_key = $1 AND last_at <= $2), whole FROM signin_seen WHERE identity_key = $1`, sidOf("sam"), w.now).Scan(&n, &whole); err != nil {
		t.Fatal(err)
	}
	if n != 10 || !whole {
		t.Errorf("a future sign-in deleted Sam's days: %d left, whole=%v", n, whole)
	}
}

// The clock jumps ahead by 500 days, and somebody new signs in. Neither is anybody too far behind because of that, nor do the days since
// then take the place of those before. Once the date is right, both go as ever.
func TestIntegrationAClockThatJumpsDeletesNobodysDays(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	w.device("phone", phone)
	w.device("laptop", laptop)
	today := time.Now().UTC().Add(-time.Minute)
	before := today.AddDate(0, 0, -500)
	for n := range Kept {
		w.now = before.AddDate(0, 0, n-Kept)
		w.signsIn("east", laptop, "alma", "Staff")
		if n >= Kept-10 {
			w.signsIn("east", phone, "sam", "Own")
		}
	}
	w.now = today
	w.signsIn("east", phone, "jo", "Own")
	w.signsIn("east", laptop, "alma", "Staff")
	for _, c := range []struct {
		what, clock string
		sam, alma   int
	}{
		{"while there's doubt", `UPDATE clock_state SET trusted = (now() AT TIME ZONE 'UTC')::date - 500, last = (now() AT TIME ZONE 'UTC')::date, watched = 1, skipped = 499, person = true`, 10, Kept + 1},
		{"once the date is right", `SELECT clock_right((now() AT TIME ZONE 'UTC')::date)`, 0, Kept},
	} {
		if _, err := d.Owner(t).Exec(t.Context(), c.clock); err != nil {
			t.Fatal(err)
		}
		w.exec(`UPDATE whose_runs SET pruned_at = 'epoch'`) // as if it was the next day
		if _, err := Run(t.Context(), w.pool, "acme", time.Now()); err != nil {
			t.Fatal(err)
		}
		var sam, alma int
		if err := w.pool.QueryRow(t.Context(), `SELECT count(DISTINCT day) FILTER (WHERE identity_key = $1), count(DISTINCT day) FILTER (WHERE identity_key = $2) FROM signin_days`, sidOf("sam"), sidOf("alma")).Scan(&sam, &alma); err != nil {
			t.Fatal(err)
		}
		if sam != c.sam || alma != c.alma {
			t.Errorf("%s, there are %d of Sam's days and %d of Alma's, want %d and %d", c.what, sam, alma, c.sam, c.alma)
		}
	}
}

// Someone who's only visiting is nobody's device. Once somebody says that it belongs here, everything that was stored counts.
func TestIntegrationAVisitor(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("phone", phone)
	w.mark("Own", true)
	for range 6 {
		w.signsIn("east", phone, "sam", "Own")
		w.later(1)
	}
	w.exec(`UPDATE devices SET visitor_since = $1 WHERE device_id = 'phone'`, w.now)
	w.run()
	w.expect("visiting", "phone", "nothing")
	if n := w.told("phone"); len(n) != 0 {
		t.Errorf("there's news about a visitor: %q", n)
	}
	w.exec(`UPDATE devices SET known = true WHERE device_id = 'phone'`)
	w.run()
	w.expect("it belongs here", "phone", "personal, sam, main 6/6")
}

// A server that was cut off for some days sends what it has, and it turns out that somebody else was the first.
func TestIntegrationTheFirstOneComesLate(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("phone", phone)
	w.mark("Own", true)
	w.later(4)
	w.signsIn("east", phone, "sam", "Own")
	w.signsIn("west", phone, "jo", "Own")
	w.run()
	first := w.says("phone")
	now := w.now
	for _, who := range []string{"sam", "jo"} { // whoever it was at first, the other one can still have been there before
		w.now = now.AddDate(0, 0, map[string]int{"sam": -1, "jo": -2}[who])
		w.signsIn(map[string]string{"sam": "east", "jo": "west"}[who], phone, who, "Own")
		w.now = now
		w.run()
		if got, want := w.says("phone"), who+", early"; !strings.Contains(got, want) {
			t.Errorf("%s was there before, and it's %q, at first %q", who, got, first)
		}
	}
}

// What's left of a device that's a part of another one now has no news of its own: that one has them.
func TestIntegrationAPartHasNoNews(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("one", phone)
	w.device("two", laptop)
	w.mark("Own", true)
	for range 6 {
		w.signsIn("east", phone, "sam", "Own")
		w.later(1)
	}
	w.run()
	if n := w.told("one"); len(n) != 1 {
		t.Fatalf("before: %q", n)
	}
	w.exec(`UPDATE device_macs SET device_id = 'two' WHERE device_id = 'one'`)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'one', 'two', $1)`, w.now)
	w.run()
	if n := w.told("one"); len(n) != 0 {
		t.Errorf("the part has news: %q", n)
	}
	w.expect("merged", "two", "personal, sam, main 6/6")
}

// Two devices share a MAC address, and what signed in on it wasn't stored. Once only one of them has it, that doesn't make it personal:
// it takes another sign-in.
func TestIntegrationNoLongerShared(t *testing.T) {
	t.Parallel()
	for how, end := range map[string]string{
		"deleted": `DELETE FROM device_macs WHERE device_id = 'one'`,
		"merged":  `UPDATE device_macs SET device_id = 'two' WHERE device_id = 'one'`,
	} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.device("one", laptop)
			w.device("two", phone)
			w.exec(`INSERT INTO device_macs (org_id, mac, device_id, address_space_id) VALUES ('acme', $1::text::macaddr, 'two', 'other')`, laptop)
			w.mark("Own", true)
			for range 6 {
				w.signsIn("east", phone, "sam", "Own")
				w.later(1)
			}
			w.run()
			w.expect("shared", "two", "unknown, sam, main 6/6")
			w.exec(end)
			w.run()
			w.expect("no longer, and nobody has signed in since", "two", "nothing")
			w.exec(`UPDATE signin_taken SET taken_at = $1`, w.now) // the database has another clock than this world
			w.later(1)
			w.signsIn("east", phone, "sam", "Own")
			w.run()
			w.expect("somebody has", "two", "personal, early 0/1")
		})
	}
	// Merging and taking apart takes nothing away if only one device had the MAC address, also in two address spaces.
	w := newWorld(t)
	w.device("one", laptop)
	w.device("two", phone)
	w.exec(`INSERT INTO device_macs (org_id, mac, device_id, address_space_id) VALUES ('acme', $1::text::macaddr, 'one', 'other')`, laptop)
	for _, sql := range []string{
		`UPDATE device_macs SET device_id = 'two' WHERE device_id = 'one'`,
		`UPDATE device_macs SET device_id = 'one' WHERE mac = '` + laptop + `'`,
		`UPDATE device_macs SET presence = '[{}]'`,
		`DELETE FROM device_macs WHERE mac = '` + laptop + `' AND address_space_id = 'other'`,
	} {
		w.exec(sql)
		var n int
		if err := w.pool.QueryRow(t.Context(), `SELECT count(*) FROM signin_taken`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%d marks after %s, %v", n, sql, err)
		}
	}
}

// Whoever is named has it, and what's shared is nobody's: the table takes nothing else, whatever a later version of the rule comes to.
func TestIntegrationNothingIsSharedAndSomebodys(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("phone", phone)
	for _, c := range []struct {
		use, person string
		ok          bool
	}{{"main", "sam", true}, {"main", "", false}, {"shared", "", true}, {"shared", "sam", false}, {"early", "", true}, {"early", "sam", true}, {"adapter", "sam", false}, {"", "sam", false}, {"", "", true}} {
		_, err := w.pool.Exec(t.Context(), `INSERT INTO device_whose (org_id, device_id, ownership, use, person, account, at_least, points, days, computer, computers, maybe_anew, policies, barred, unsure, changed_at)
			VALUES ('acme', 'phone', 'personal', $1, $2, $2, false, 0, 0, '', 0, false, '[]', false, false, now())`, c.use, c.person)
		if (err == nil) != c.ok {
			t.Errorf("%q and %q: %v", c.use, c.person, err)
		}
		w.exec(`DELETE FROM device_whose`)
	}
}

// Somebody says something about a device before the next run has written down who signed in on it. That's done for this device then. If
// somebody comes in just between the two, nobody is named, and not an SID.
func TestIntegrationNoNameYet(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("phone", phone)
	w.run()
	for range 6 {
		w.signsIn("east", phone, "sam", "Staff")
		w.later(1)
	}
	company := Company
	w.choose("phone", Choice{Ownership: &company})
	if _, err := work(t.Context(), w.pool, inventory.New(w.pool, inventory.Config{}), "acme", []string{"phone"}, w.now); err != nil {
		t.Fatal(err)
	}
	w.expect("not written down", "phone", "company by hand")
	if err := One(t.Context(), w.pool, "acme", w.now, "phone"); err != nil {
		t.Fatal(err)
	}
	w.expect("written down", "phone", "company by hand, sam, main 6/6")
	for _, n := range w.told("phone") {
		if strings.Contains(n, "S-1-") {
			t.Errorf("the timeline has an SID: %q", n)
		}
	}
}

// While the days that are too many are thrown away, sign-ins still come in: nothing holds on to their server's row.
func TestIntegrationThrowingAwayHoldsUpNobody(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("phone", phone)
	now := w.now
	for d := range Kept + 5 {
		w.now = now.AddDate(0, 0, d-Kept-4)
		w.signsIn("east", phone, "sam", "Staff")
	}
	tx, err := w.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.WithoutCancel(t.Context())) //nolint:errcheck // it's committed by then
	if _, err := tx.Exec(t.Context(), `SELECT 1 FROM signin_days ORDER BY day LIMIT 1 FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	ran := make(chan error, 1)
	go func() {
		_, err := Run(t.Context(), w.pool, "acme", now)
		ran <- err
	}()
	for end, waits := time.Now().Add(20*time.Second), false; !waits; time.Sleep(20 * time.Millisecond) {
		if err := w.pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, int32(tx.Conn().PgConn().PID())).Scan(&waits); err != nil { //nolint:gosec // it's a process
			t.Fatal(err)
		}
		select {
		case err := <-ran:
			t.Fatalf("it was through without waiting for that day: %v", err)
		default:
		}
		if time.Now().After(end) {
			t.Fatal("it never got to throwing away")
		}
	}
	w.exec(`SELECT 1 FROM signin_servers WHERE server_id = 'east' FOR UPDATE NOWAIT`)
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-ran; err != nil {
		t.Fatal(err)
	}
}

// An administrator leaves a laptop to the sign-ins again, and since the last run a computer has signed in on it, or the help desk. So it
// isn't personal, not even for a moment, and the timeline never says that it turned out to be.
func TestIntegrationWhatCameSinceTheLastRun(t *testing.T) {
	t.Parallel()
	for who, want := range map[string]string{"PC-1$": "company, sam, main 6/6, PC-1$", "help": "unknown, sam, main 6/6"} {
		t.Run(who, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.exec(`INSERT INTO whose_settings VALUES ('acme', true, 'admin', now())`)
			w.exec(`INSERT INTO signin_accounts (org_id, identity_key, account, person, set_by, set_at) VALUES ('acme', $1, 'EXAMPLE\help', false, 'admin', now())`, sidOf("help"))
			w.mark("Own", true)
			w.device("laptop", laptop)
			company, unknown := Company, Unknown
			w.choose("laptop", Choice{Ownership: &company})
			for range 6 {
				w.signsIn("east", laptop, "sam", "Own")
				w.later(1)
			}
			w.run()
			w.told("laptop")
			w.signsIn("east", laptop, who, "Own")
			w.choose("laptop", Choice{Ownership: &unknown})
			if err := One(t.Context(), w.pool, "acme", w.now, "laptop"); err != nil {
				t.Fatal(err)
			}
			w.expect("left to the sign-ins", "laptop", want)
			for _, n := range w.told("laptop") {
				if strings.Contains(n, ">personal") {
					t.Errorf("the timeline says %q", n)
				}
			}
		})
	}
}

// Alice and Bob have shared a laptop. Long after that, the help desk has it once. That's an account that's left out, so it takes nobody's days.
func TestIntegrationTheHelpDeskTakesNoDays(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(`INSERT INTO signin_accounts (org_id, identity_key, account, person, set_by, set_at) VALUES ('acme', $1, 'EXAMPLE\help', false, 'admin', now())`, sidOf("help"))
	w.device("laptop", laptop)
	now := w.now
	for d := range 60 {
		w.now = now.AddDate(0, 0, d-515)
		w.signsIn("east", laptop, "alice", "Staff")
	}
	for d := range 90 {
		w.now = now.AddDate(0, 0, d-515)
		w.signsIn("east", laptop, "bob", "Staff")
	}
	w.now = now.AddDate(0, 0, -425)
	w.run()
	before := w.says("laptop")
	w.now = now
	w.signsIn("east", laptop, "help", "Staff")
	w.run()
	var n int
	if err := w.pool.QueryRow(t.Context(), `SELECT count(*) FROM signin_days WHERE identity_key = $1`, sidOf("alice")).Scan(&n); err != nil || n != 60 {
		t.Errorf("%d of Alice's 60 days are left, %v", n, err)
	}
	w.expect("as before the help desk came", "laptop", before)
}

// Somebody signed in while the device was a visitor's, and that wasn't stored. So nobody can say for sure that it's personal, but who has it
// goes on being known.
func TestIntegrationASignInThatWasNotStored(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("phone", phone)
	w.mark("Own", true)
	for range 6 {
		w.signsIn("east", phone, "sam", "Own")
		w.later(1)
	}
	w.run()
	w.expect("before", "phone", "personal, sam, main 6/6")
	w.exec(`INSERT INTO signin_taken (org_id, mac, skipped_at) VALUES ('acme', $1::text::macaddr, $2)`, phone, w.now)
	w.signsIn("east", phone, "sam", "Own")
	w.run()
	w.expect("one wasn't stored", "phone", "unknown, sam, main 7/7")
	var unsure bool
	if err := w.pool.QueryRow(t.Context(), `SELECT unsure FROM device_whose WHERE device_id = 'phone'`).Scan(&unsure); err != nil || !unsure {
		t.Errorf("that it isn't sure is written down: %v, %v", unsure, err)
	}
	for range 20 {
		w.later(1)
		w.signsIn("east", phone, "sam", "Own")
	}
	w.run()
	w.expect("20 days later", "phone", "personal, sam, main 20/20")
}

// Any server could have taken a sign-in. Until the fifth day, a gap in any of their logs speaks against personal.
// What somebody says by hand stays.
func TestIntegrationAGapInAServersLog(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		gap  string // how long ago it was over, as an interval, or none
		by   string
		want string
	}{
		"in between":                 {"3 days", "east", "unknown, early 0/4"},
		"none":                       {"", "", "personal, sam, early 4/4"},
		"before the days that count": {"90 days", "east", "personal, sam, early 4/4"},
		"of another server":          {"3 days", "west", "unknown, early 0/4"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.device("phone", phone)
			w.device("tablet", laptop)
			w.mark("Own", true)
			for range 4 {
				w.later(1)
				w.signsIn("east", phone, "sam", "Own")
				w.signsIn("east", laptop, "sam", "Own")
			}
			own := Personal
			w.choose("tablet", Choice{Ownership: &own})
			if tc.gap != "" {
				w.exec(`INSERT INTO signin_gaps (org_id, server_id, since, until_at) VALUES ('acme', $1, $2::timestamptz - $3::text::interval - interval '1 hour', $2::timestamptz - $3::text::interval)`, tc.by, w.now, tc.gap)
			}
			w.run()
			w.expect("with that gap", "phone", tc.want)
			w.expect("said by hand", "tablet", "personal by hand, sam, early 4/4")
		})
	}
}

// The rows about gaps go after a while, and with their server. That something is missing is still so then. Only new days with a sign-in
// make a difference.
func TestIntegrationAGapIsRemembered(t *testing.T) {
	t.Parallel()
	for name, forget := range map[string]string{"after a while": `DELETE FROM signin_gaps`, "with its server": `DELETE FROM signin_servers WHERE server_id = 'west'`} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.device("phone", phone)
			w.mark("Own", true)
			for range 4 {
				w.later(1)
				w.signsIn("east", phone, "sam", "Own")
			}
			w.exec(`INSERT INTO signin_gaps (org_id, server_id, since, until_at) VALUES ('acme', 'west', $1::timestamptz - interval '2 days', $1::timestamptz - interval '1 day')`, w.now)
			w.run()
			w.expect("with the gap", "phone", "unknown, early 0/4")
			w.exec(forget)
			w.run()
			w.expect("once its row is gone", "phone", "unknown, early 0/4")
			if err := One(t.Context(), w.pool, "acme", w.now, "phone"); err != nil {
				t.Fatal(err)
			}
			w.expect("for one device", "phone", "unknown, early 0/4")
			w.later(1)
			w.signsIn("east", phone, "sam", "Own")
			w.run()
			w.expect("on the fifth day", "phone", "personal, sam, main 5/5")
		})
	}
}

// A device that's only known by its address has no MAC address. Saying something about it has nothing to do with anybody's sign-ins.
func TestIntegrationWithoutAMAC(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("address")
	w.device("phone", phone)
	w.signsIn("east", phone, "sam", "Staff")
	company := Company
	w.choose("address", Choice{Ownership: &company})
	if err := One(t.Context(), w.pool, "acme", w.now, "address"); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := w.pool.QueryRow(t.Context(), `SELECT count(*) FROM signin_seen`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d accounts of other devices are written down, %v", n, err)
	}
	w.expect("said by hand", "address", "company by hand")
	// Not even if it's asked for without any, whichever way that's written.
	for _, none := range [][]string{nil, {}} {
		if err := noteOn(t.Context(), w.pool, "acme", none, w.now); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.pool.QueryRow(t.Context(), `SELECT count(*) FROM signin_seen`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d accounts are written down for no MAC address, %v", n, err)
	}
}

// Throwing away days takes the accounts' rows in the same order as whoever writes them down. So while it waits for the first one, it doesn't
// hold any other.
func TestIntegrationThrowingAwayInOrder(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	const devices = 20
	w.exec(`INSERT INTO signin_days (org_id, server_id, mac, kind, identity_key, policy, day, first_at, last_at, total, number, ticks, account, nas, nas_address, port, authentication, provider)
		SELECT 'acme', 'east', ('02:00:5e:00:54:' || lpad(to_hex(m), 2, '0'))::macaddr, 'person', 'S-1', 'Staff', ($1::timestamptz AT TIME ZONE 'UTC')::date - d, $1::timestamptz - d * interval '1 day', $1::timestamptz - d * interval '1 day', 1, 1, 1, 'EXAMPLE\sam', '', '', '', '', ''
		FROM generate_series(1, $2::integer) m, generate_series(0, $3::integer) d`, w.now, devices, Kept+3)
	if err := noteAll(t.Context(), w.pool, "acme", time.Time{}, w.now); err != nil {
		t.Fatal(err)
	}
	tx, err := w.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.WithoutCancel(t.Context())) //nolint:errcheck // it's committed by then
	if _, err := tx.Exec(t.Context(), `SELECT 1 FROM signin_seen ORDER BY server_id, mac LIMIT 1 FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	var macs []string
	for m := range devices {
		macs = append(macs, fmt.Sprintf("02:00:5e:00:54:%02x", m+1))
	}
	// Not with a whole run: writing down who signed in would wait for that row before this gets its turn.
	ran := make(chan error, 1)
	go func() { ran <- prune(t.Context(), w.pool, "acme", w.now, macs) }()
	for end, waits := time.Now().Add(20*time.Second), false; !waits; time.Sleep(20 * time.Millisecond) {
		if err := w.pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, int32(tx.Conn().PgConn().PID())).Scan(&waits); err != nil { //nolint:gosec // it's a process
			t.Fatal(err)
		}
		if time.Now().After(end) {
			t.Fatal("it never waited for the first one")
		}
	}
	var free int
	if err := w.pool.QueryRow(t.Context(), `SELECT count(*) FROM (SELECT 1 FROM signin_seen FOR UPDATE SKIP LOCKED) x`).Scan(&free); err != nil || free != devices-1 {
		t.Errorf("%d of the other %d are free, %v", free, devices-1, err)
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-ran; err != nil {
		t.Fatal(err)
	}
	var whole int
	if err := w.pool.QueryRow(t.Context(), `SELECT count(*) FILTER (WHERE whole) FROM signin_seen`).Scan(&whole); err != nil || whole != 0 {
		t.Errorf("%d accounts still have all their days, %v", whole, err)
	}
}

// Only a computer has signed in on it. Nobody hears of that, but a search for devices about which nobody knows whose they are finds it, and
// doesn't once that's gone.
func TestIntegrationTheIndexHearsOfAComputer(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("laptop", laptop)
	w.signsIn("east", laptop, "PC-042$", "")
	for _, there := range []bool{true, false} {
		if !there {
			w.exec(`DELETE FROM signin_servers`)
		}
		before := w.version("laptop")
		c := w.run()
		var rows int
		if err := w.pool.QueryRow(t.Context(), `SELECT count(*) FROM device_whose WHERE ownership = 'unknown'`).Scan(&rows); err != nil || rows != map[bool]int{true: 1}[there] {
			t.Fatalf("%d rows, %v", rows, err)
		}
		if w.version("laptop") == before {
			t.Errorf("there's a row: %v, and the index hasn't heard of it", there)
		}
		if news := w.told("laptop"); c.Changed != 0 || len(news) != 0 {
			t.Errorf("there's a row: %v, and people hear of it: %+v, %q", there, c, news)
		}
		if before = w.version("laptop"); w.run().Changed != 0 || w.version("laptop") != before {
			t.Errorf("there's a row: %v, and it goes into the index again and again", there)
		}
	}
}

// What somebody has said of a device, or of a part of it, worked out for the devices that are asked for, and not for all there are.
func TestIntegrationWhatWasSaidOneByOne(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) SELECT 'acme', 'd' || n, 1, 'mac', 'active', $1, false, $1, $1, $1 FROM generate_series(1, 600) n`, w.now)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) SELECT 'acme', 'd' || n, 'd' || (401 + n % 60), $1 FROM generate_series(1, 200) n`, w.now)
	w.exec(`INSERT INTO device_whose_choices (org_id, device_id, fact, value, chosen_by, chosen_at, set_aside, set_aside_at)
		SELECT 'acme', 'd' || n, f, CASE f WHEN 'person' THEN 'Room ' || n ELSE CASE WHEN n % 3 = 0 THEN 'company' ELSE 'personal' END END, 'admin', $1::timestamptz - (n * 7919 % 50) * interval '1 hour', n % 5 = 0, CASE WHEN n % 5 = 0 THEN $1::timestamptz END
		FROM generate_series(1, 600) n, unnest(ARRAY['ownership', 'person']) f WHERE (n * 31 + length(f)) % 4 <> 0`, w.now)
	owner, err := pgx.Connect(t.Context(), w.owner)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(context.WithoutCancel(t.Context())) }()
	if _, err := owner.Exec(t.Context(), `ANALYZE`); err != nil { // the app's role may not
		t.Fatal(err)
	}
	const said = `SELECT DISTINCT ON (d.org_id, d.device_id, c.fact) d.org_id, d.device_id, c.fact, c.value, c.person, c.chosen_by, c.chosen_at
		FROM devices d JOIN device_whose_choices c ON c.org_id = d.org_id AND (c.device_id = d.device_id
			OR c.device_id IN (SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = d.org_id AND a.new_device_id = d.device_id))
		WHERE NOT c.set_aside ORDER BY d.org_id, d.device_id, c.fact, c.device_id = d.device_id DESC, c.chosen_at DESC, c.device_id`
	var all, wrong int
	if err := w.pool.QueryRow(t.Context(), `WITH a AS (`+said+`), b AS (TABLE device_whose_choices_now) SELECT (SELECT count(*) FROM a), (SELECT count(*) FROM ((TABLE a EXCEPT TABLE b) UNION ALL (TABLE b EXCEPT TABLE a)) x)`).Scan(&all, &wrong); err != nil || all < 200 || wrong != 0 {
		t.Errorf("of %d, %d are different, %v", all, wrong, err)
	}
	// The other view says the same again.
	if err := w.pool.QueryRow(t.Context(), `WITH a AS (`+said+`), b AS (SELECT device_id, 'person' AS fact, account AS value FROM device_whose_now WHERE person_chosen UNION ALL SELECT device_id, 'ownership', ownership FROM device_whose_now WHERE ownership_chosen)
		SELECT count(*) FROM ((SELECT device_id, fact, value FROM a EXCEPT TABLE b) UNION ALL (TABLE b EXCEPT SELECT device_id, fact, value FROM a)) x`).Scan(&wrong); err != nil || wrong != 0 {
		t.Errorf("in device_whose_now, %d are different, %v", wrong, err)
	}
	rows, _ := w.pool.Query(t.Context(), `EXPLAIN (ANALYZE, TIMING off, COSTS off) SELECT * FROM unnest(ARRAY['d401', 'd402', 'd7']) k (device_id) JOIN device_whose_now n ON n.org_id = 'acme' AND n.device_id = k.device_id`)
	plan, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	// A table as small as this is read whole to find three of its rows. But what was said is looked up for those three only.
	for _, line := range plan {
		m := regexp.MustCompile(`actual rows=([\d.]+) loops=(\d+)`).FindStringSubmatch(line)
		if m == nil || strings.Contains(line, " on devices ") {
			continue
		}
		rows, _ := strconv.ParseFloat(m[1], 64)
		if loops, _ := strconv.ParseFloat(m[2], 64); rows*loops > 60 || loops > 60 {
			t.Fatalf("for three devices, it looks at more:\n%s", strings.Join(plan, "\n"))
		}
	}
}

// Somebody holds a device in the queue for longer than the hourly run wants to wait. Then it writes nothing down and says so, and the next one
// does all of it.
func TestIntegrationARunThatGivesUp(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("laptop", "02:00:5e:00:53:01")
	w.device("other", "02:00:5e:00:53:02")
	w.exec(`INSERT INTO classify_queue (org_id, device_id, baseline) SELECT org_id, device_id, false FROM devices ON CONFLICT DO NOTHING`)
	w.signsIn("east", "02:00:5e:00:53:01", `EXAMPLE\PC-1$`, "")
	w.signsIn("east", "02:00:5e:00:53:02", `EXAMPLE\PC-2$`, "")
	noted := func() (n int) {
		t.Helper()
		if err := w.pool.QueryRow(t.Context(), `SELECT count(*) FROM signin_seen`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	held, err := w.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer held.Rollback(context.WithoutCancel(t.Context())) //nolint:errcheck // it's ended by then
	if _, err := held.Exec(t.Context(), `SELECT 1 FROM classify_queue WHERE device_id = 'laptop' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if _, err := run(ctx, w.pool, "acme", w.now, itself); !errors.Is(err, errGaveWay) {
		t.Errorf("while somebody holds a device, the run ends with %v", err)
	}
	if n := noted(); n != 0 {
		t.Errorf("it has written down %d sign-ins", n)
	}
	if err := held.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.exec(`DELETE FROM classify_queue`)
	w.now = w.now.Add(time.Hour)
	w.run()
	var queued int
	if err := w.pool.QueryRow(t.Context(), `SELECT count(*) FROM classify_queue`).Scan(&queued); err != nil || noted() != 2 || queued != 2 {
		t.Errorf("an hour later, %d sign-ins are written down, and %d devices are looked at again, %v; want 2 and 2", noted(), queued, err)
	}
}
