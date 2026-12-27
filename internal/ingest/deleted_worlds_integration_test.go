//go:build integration

package ingest

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/api"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
)

// Property: nobody goes whom nobody has deleted, and nobody comes back whom somebody has deleted.
//
// In a random world, eyes see hosts, and some of what they saw arrives hours later. People merge devices, split them, take that
// back and delete some. Somebody makes backups, and restores any of them. Each sighting is one fact about one MAC address, and
// can be told from all others. So after each step, it's known which facts have to be there, and which mustn't:
//
//   - Deleting a device takes exactly the facts about its MAC addresses.
//   - Merging, splitting and taking that back lose none.
//   - After a restore, everything from the backup is there, but for what somebody had deleted. If they were told that it stays
//     deleted, none of that is there. If they were told that a restore can bring it back, it must still go if the journal retains its ID.
//     The same goes for whoever was there already when an older backup was restored.
//   - Whatever arrives late brings back none of what was deleted.
//
// PANOPTES_SEED_OFFSET and PANOPTES_SEED_ROUNDS try other worlds, and more of them.
func TestIntegrationPropertyDeletedStaysDeleted(t *testing.T) {
	t.Parallel()
	first := number(t, seedOffset, 1)
	for s := first; s < first+number(t, seedRounds, 4); s++ {
		t.Run(fmt.Sprintf("seed=%d", s), func(t *testing.T) {
			t.Parallel()
			h := newHistory(t, s)
			t.Cleanup(func() {
				if t.Failed() {
					t.Logf("this is what happened:\n%s\nand the log ends with:\n%s", strings.Join(h.did, "\n"), h.log.String()[max(0, h.log.Len()-1500):])
				}
			})
			for range 90 {
				if h.step(t); t.Failed() {
					return
				}
			}
			t.Log(h.counts)
		})
	}
}

type fact struct{ mac, at string }

type facts map[fact]bool

func (f facts) minus(g facts) facts {
	out := facts{}
	for x := range f {
		if !g[x] {
			out[x] = true
		}
	}
	return out
}

func (f facts) both(g facts) facts { return f.minus(f.minus(g)) }

func (f facts) String() string {
	list := slices.SortedFunc(maps.Keys(f), func(a, b fact) int { return cmp.Or(strings.Compare(a.mac, b.mac), strings.Compare(a.at, b.at)) })
	return fmt.Sprintf("%d: %v", len(list), list[:min(len(list), 6)])
}

// history is one world, and what somebody who had watched all of it would know.
type history struct {
	*world
	r      *rand.Rand
	hosts  int
	d      *dbtest.DB
	super  *pgxpool.Pool
	dir    string
	ingest *Ingest
	// people are signed in as an administrator.
	devices apiv1connect.DeviceServiceClient
	same    apiv1connect.SameDeviceServiceClient
	log     *strings.Builder

	minute  float64
	late    []*envelopev1.Envelope // what's still on its way
	there   facts
	ever    facts // what has been there at some time, whether or not it was deleted since
	backups []backup
	deleted []goner
	// gone are the facts that somebody has deleted, and were told that they stay deleted, and maybe those of which they were
	// told that a restore can bring them back. ids are the devices that stay deleted.
	gone, maybe facts
	ids         map[string]bool
	// since is when the device with a MAC address was last deleted, in this line of time. What eyes saw of it before that, and still
	// send, doesn't count. If a backup is from before a device was there at all, nothing knows any more that somebody has
	// deleted it, and what's late makes it anew. The guide says so.
	since map[string]time.Time

	did    []string
	counts map[string]int
}

type backup struct {
	name      string
	from      time.Time
	has, ever facts
	since     map[string]time.Time
}

// goner is a device that was deleted, with its MAC addresses. ever is all that had been seen of anybody until then, in that line of time:
// after a restore, another one begins.
type goner struct {
	macs []string
	ever facts
}

func newHistory(t *testing.T, seed uint64) *history {
	d := dbtest.New(t)
	h := &history{world: newWorldOn(t, d), r: rand.New(rand.NewPCG(seed, 0x64656c)), d: d, dir: t.TempDir(), there: facts{}, ever: facts{}, gone: facts{}, maybe: facts{}, ids: map[string]bool{}, since: map[string]time.Time{}, counts: map[string]int{}, log: &strings.Builder{}} //nolint:gosec // a test
	h.hosts = 3 + h.r.IntN(6)                                                                                                                                                                                                                                                        // the fewer there are, the more happens to each
	var err error
	if h.super, err = pgxpool.New(t.Context(), d.SuperURL); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.super.Close)
	// The world's story takes place in the hours before now. A deletion has to be a part of it, or everything that's seen would be from
	// before that.
	h.root(t, `CREATE SCHEMA test; CREATE TABLE test.clock (at timestamptz); INSERT INTO test.clock VALUES (now()); GRANT USAGE ON SCHEMA test TO PUBLIC; GRANT SELECT ON test.clock TO PUBLIC;
		CREATE FUNCTION test.in_the_story() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.deleted_at := (SELECT at FROM test.clock); RETURN NEW; END $$;
		CREATE TRIGGER in_the_story BEFORE INSERT OR UPDATE ON deleted_macs FOR EACH ROW EXECUTE FUNCTION test.in_the_story()`)
	h.exec(t, `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'boss', 'boss', 'admin', '$argon2id$x')`)
	h.exec(t, `INSERT INTO deletion_settings (org_id, by_hand, set_at) VALUES ('acme', true, now())`)
	hash := sha256.Sum256(token)
	h.exec(t, `INSERT INTO sessions (org_id, session_id, user_id, token_hash, expires_at, confirmed_by) VALUES ('acme', 's', 'boss', $1, now() + interval '1 day', $1)`, hash[:])
	h.exec(t, `UPDATE sessions SET confirmed_at = now()`) // merging takes that too
	h.starts(t)
	return h
}

// token is what the administrator's cookies have in them.
var token = make([]byte, 32)

type cookies struct{ http.RoundTripper }

func (c cookies) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for _, name := range []string{"__Host-panoptes-session", "__Host-panoptes-confirmed"} {
		r.AddCookie(&http.Cookie{Name: name, Value: base64.RawURLEncoding.EncodeToString(token)}) //nolint:gosec // a request's cookie
	}
	return c.RoundTripper.RoundTrip(r)
}

// starts is the server's start, which also follows a restore.
func (h *history) starts(t *testing.T) {
	h.ingest = h.world.ingest(t, Config{Deletions: h.dir})
	h.ingest.log = slog.New(slog.NewTextHandler(h.log, nil))
	srv, err := api.New(api.Config{Pool: h.pool, Log: slog.New(slog.NewTextHandler(h.log, nil)), Deletions: h.dir})
	if err != nil {
		t.Fatal(err)
	}
	web := httptest.NewTLSServer(srv.Handler())
	t.Cleanup(web.Close)
	c := &http.Client{Transport: cookies{web.Client().Transport}}
	h.devices, h.same = apiv1connect.NewDeviceServiceClient(c, web.URL), apiv1connect.NewSameDeviceServiceClient(c, web.URL)
}

func (h *history) root(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := h.super.Exec(t.Context(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func (h *history) facts(t *testing.T) facts {
	t.Helper()
	rows, _ := h.super.Query(t.Context(), `SELECT DISTINCT mac::text, to_char(seen_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') FROM sightings`)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (f fact, err error) { return f, row.Scan(&f.mac, &f.at) })
	if err != nil {
		t.Fatal(err)
	}
	out := facts{}
	for _, f := range list {
		out[f] = true
	}
	return out
}

func (h *history) notes(kind, format string, args ...any) {
	h.did = append(h.did, fmt.Sprintf("%3d  minute %4.0f  %s: ", len(h.did)+1, h.minute, kind)+fmt.Sprintf(format, args...))
	h.counts[kind]++
}

func (h *history) step(t *testing.T) {
	t.Helper()
	h.minute += 3 + h.r.Float64()*4
	h.root(t, `UPDATE test.clock SET at = $1`, h.at(h.minute))
	switch k := h.r.IntN(100); {
	case k < 38:
		h.sees(t)
	case k < 52:
		h.merges(t)
	case k < 60:
		h.splits(t)
	case k < 70:
		h.takesBack(t)
	case k < 81:
		h.deletes(t)
	case k < 89:
		h.backsUp(t)
	case k < 97:
		h.restores(t)
	default:
		h.again(t)
	}
	h.never(t)
}

// never checks what may never be.
func (h *history) never(t *testing.T) {
	t.Helper()
	if back := h.there.both(h.gone); len(back) > 0 {
		t.Errorf("this was deleted for good, and is back: %s", back)
	}
	for _, id := range h.query(t, `SELECT device_id AS a FROM devices`) {
		if h.ids[id] {
			t.Errorf("the device %s was deleted for good, and is back", id)
		}
	}
	h.want(t, "what points to nobody", `SELECT t.what, t.id FROM (SELECT 'binding' AS what, device_id AS id FROM bindings UNION SELECT 'name', device_id FROM device_names UNION SELECT 'MAC', device_id FROM device_macs
		UNION SELECT 'address', provisional_device_id FROM addresses) t WHERE t.id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM devices d WHERE d.device_id = t.id)`)
}

// same checks that all facts are as before.
func (h *history) unchanged(t *testing.T) {
	t.Helper()
	now := h.facts(t)
	if lost, new := h.there.minus(now), now.minus(h.there); len(lost)+len(new) > 0 {
		t.Errorf("this is lost: %s\nand this is new: %s", lost, new)
	}
	h.there = now
}

func (h *history) sees(t *testing.T) {
	t.Helper()
	var envs []*envelopev1.Envelope
	for range 1 + h.r.IntN(3) {
		at := h.at(h.minute - h.r.Float64()*2)
		var env *envelopev1.Envelope
		if h.r.IntN(3) == 0 {
			env = h.arp(at, h.mac(), h.ip())
		} else {
			var pairs []string
			for range 1 + h.r.IntN(5) {
				pairs = append(pairs, h.mac()+" "+h.ip())
			}
			env = h.sweep(at, pairs...)
		}
		if h.r.IntN(4) == 0 {
			h.late = append(h.late, env)
		} else {
			envs = append(envs, env)
		}
	}
	late := 0
	for len(h.late) > 0 && h.r.IntN(3) == 0 {
		n := h.r.IntN(len(h.late))
		envs = append(envs, h.late[n])
		h.late = slices.Delete(h.late, n, n+1)
		late++
	}
	if len(envs) == 0 {
		return
	}
	if h.r.IntN(6) == 0 { // the bus delivers something once more
		h.late = append(h.late, envs[h.r.IntN(len(envs))])
	}
	h.deliver(t, h.ingest, envs...)
	now := h.facts(t)
	h.notes("seen", "%d messages, %d of them late", len(envs), late)
	if lost := h.there.minus(now); len(lost) > 0 {
		t.Errorf("because of what eyes saw, this is lost: %s", lost)
	}
	for f := range now.minus(h.there) {
		at, err := time.Parse(time.RFC3339Nano, f.at)
		if err != nil {
			t.Fatal(err)
		}
		if since, ok := h.since[f.mac]; ok && at.Before(since.Add(clockTolerance)) {
			t.Errorf("this is from before %s was deleted, and arrived late: %v", f.mac, f)
		}
		// This one counts in this line of time. In another one, it was deleted.
		if h.gone[f] {
			delete(h.gone, f)
			h.maybe[f] = true
		}
	}
	h.there = now
	h.ever = maps.Clone(h.ever)
	maps.Copy(h.ever, now)
}

func (h *history) mac() string { return fmt.Sprintf("00:00:5e:00:53:%02x", 0x10+h.r.IntN(h.hosts)) }
func (h *history) ip() string  { return fmt.Sprintf("192.0.2.%d", 20+h.r.IntN(12)) }

// some returns the ID of any device, and "" if there's none.
func (h *history) some(t *testing.T) string {
	t.Helper()
	list := h.query(t, `SELECT device_id AS a FROM devices WHERE status <> 'merged' ORDER BY 1`)
	if len(list) == 0 {
		return ""
	}
	return list[h.r.IntN(len(list))]
}

// refused reports whether a call was turned down, for a reason that people can have.
func refused(t *testing.T, err error) bool {
	t.Helper()
	if c := connect.CodeOf(err); err != nil && c != connect.CodeFailedPrecondition && c != connect.CodeInvalidArgument && c != connect.CodeNotFound {
		t.Error(err)
	}
	return err != nil
}

func (h *history) merges(t *testing.T) {
	t.Helper()
	a, b := h.some(t), h.some(t)
	if a == b {
		return
	}
	if _, err := h.same.MergeDevices(t.Context(), connect.NewRequest(&apiv1.MergeDevicesRequest{DeviceId: a, OtherDeviceId: b})); refused(t, err) {
		return
	}
	h.notes("merged", "%s has become a part of %s", b, a)
	h.unchanged(t)
}

func (h *history) splits(t *testing.T) {
	t.Helper()
	list := h.query(t, `SELECT device_id AS a, max(mac::text) AS b FROM device_macs GROUP BY device_id HAVING count(*) > 1 ORDER BY 1`)
	if len(list) == 0 {
		return
	}
	id, mac, _ := strings.Cut(list[h.r.IntN(len(list))], " ")
	resp, err := h.same.SplitDevice(t.Context(), connect.NewRequest(&apiv1.SplitDeviceRequest{DeviceId: id, Off: &apiv1.SplitOff{Macs: []*apiv1.SplitOff_Mac{{Mac: mac}}}}))
	if refused(t, err) {
		return
	}
	h.notes("split", "%s of %s is %s now", mac, id, resp.Msg.GetNewDeviceId())
	h.unchanged(t)
}

func (h *history) takesBack(t *testing.T) {
	t.Helper()
	list := h.query(t, `SELECT decision_id AS a, kind AS b, device_id AS c, other_device_id AS d FROM device_decisions WHERE undone_at IS NULL ORDER BY decided_at DESC, 1`)
	if len(list) == 0 {
		return
	}
	what := list[h.r.IntN(len(list))]
	id, _, _ := strings.Cut(what, " ")
	if _, err := h.same.UndoDecision(t.Context(), connect.NewRequest(&apiv1.UndoDecisionRequest{DecisionId: id})); refused(t, err) {
		return
	}
	h.notes("taken back", "%s", what)
	h.unchanged(t)
}

func (h *history) deletes(t *testing.T) {
	t.Helper()
	id := h.some(t)
	// Those that have been one with another are the ones that a restore can get wrong.
	if list := h.query(t, `SELECT DISTINCT d.device_id AS a FROM devices d JOIN device_decisions x ON d.device_id IN (x.device_id, x.other_device_id) WHERE d.status <> 'merged' ORDER BY 1`); len(list) > 0 && h.r.IntN(2) == 0 {
		id = list[h.r.IntN(len(list))]
	}
	if id == "" {
		return
	}
	h.exec(t, `UPDATE sessions SET confirmed_at = now()`)
	p, err := h.devices.PreviewDeletion(t.Context(), connect.NewRequest(&apiv1.PreviewDeletionRequest{DeviceId: id}))
	if err != nil {
		t.Fatal(err)
	}
	all := append([]string{id}, p.Msg.GetPartIds()...)
	// Check the evidence before deletion removes it. Only a link outside
	// this group or a digest of a former peer can excuse a missing entry.
	// Neither an anonymous dash nor an undo warning identifies a peer.
	peers := h.query(t, `SELECT other_device_id FROM parted_devices
		WHERE org_id='acme' AND device_id = ANY($1) AND other_device_id <> ALL($1)
		AND (other_device_id ~ '^-[0-9a-f]{32}$' OR EXISTS (
			SELECT 1 FROM devices d WHERE d.org_id='acme' AND d.device_id=other_device_id))`, all)
	macs := h.query(t, `SELECT mac::text AS a FROM device_macs WHERE device_id = $1 ORDER BY 1`, id)
	resp, err := h.devices.DeleteDevice(t.Context(), connect.NewRequest(&apiv1.DeleteDeviceRequest{DeviceId: id, PartIds: p.Msg.GetPartIds(), OwnershipRevision: p.Msg.GetOwnershipRevision()}))
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) == 0 {
		noted := h.journalIDs(t)
		for _, deleted := range all {
			if !noted[deleted] {
				t.Errorf("deleted device %s missing from journal without a split from another device", deleted)
			}
		}
	}
	stays := resp.Msg.GetStaysDeleted()
	h.notes(map[bool]string{true: "deleted for good", false: "deleted"}[stays], "%v with %v", all, macs)
	if stays == p.Msg.GetReturns() {
		t.Errorf("before, it says that a restore brings it back: %v, and after, that it stays deleted: %v", p.Msg.GetReturns(), stays)
	}
	now, its := h.facts(t), facts{}
	for f := range h.there {
		if slices.Contains(macs, f.mac) {
			its[f] = true
		}
	}
	if left := now.both(its); len(left) > 0 {
		t.Errorf("this is left of it: %s", left)
	}
	if lost := h.there.minus(its).minus(now); len(lost) > 0 {
		t.Errorf("this was somebody else's: %s", lost)
	}
	h.since = maps.Clone(h.since)
	for _, mac := range macs {
		h.since[mac] = h.at(h.minute)
	}
	for f := range its {
		if stays {
			h.gone[f] = true
		} else {
			h.maybe[f] = true
		}
	}
	h.deleted = append(h.deleted, goner{macs, h.ever})
	for _, id := range all {
		h.ids[id] = h.ids[id] || stays
	}
	h.there = now
}

// tables returns the tables that a backup has, and their columns that can be written.
func (h *history) tables(t *testing.T) map[string]string { return tablesOf(t, h.super) }

func tablesOf(t testing.TB, super *pgxpool.Pool) map[string]string {
	t.Helper()
	rows, _ := super.Query(t.Context(), `SELECT k.relname::text, string_agg(quote_ident(a.attname), ', ' ORDER BY a.attnum) FROM pg_class k JOIN pg_attribute a ON a.attrelid = k.oid AND a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated = ''
		WHERE k.relnamespace = 'public'::regnamespace AND k.relkind IN ('r', 'p') AND NOT k.relispartition AND k.relname <> 'goose_db_version' GROUP BY k.relname`)
	out := map[string]string{}
	var table, columns string
	if _, err := pgx.ForEachRow(rows, []any{&table, &columns}, func() error { out[table] = columns; return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

func (h *history) backsUp(t *testing.T) {
	t.Helper()
	b := backup{name: fmt.Sprintf("backup%d", len(h.backups)), has: h.there, ever: h.ever, since: h.since}
	if err := h.super.QueryRow(t.Context(), `SELECT date_trunc('second', clock_timestamp())`).Scan(&b.from); err != nil { // as backup.sh has it
		t.Fatal(err)
	}
	var sql strings.Builder
	sql.WriteString("CREATE SCHEMA " + b.name + ";\n")
	for table := range h.tables(t) {
		sql.WriteString("CREATE TABLE " + b.name + "." + table + " AS SELECT * FROM public." + table + ";\n")
	}
	h.root(t, sql.String()+"GRANT USAGE ON SCHEMA "+b.name+" TO PUBLIC; GRANT SELECT ON "+b.name+".device_macs TO PUBLIC")
	h.backups = append(h.backups, b)
	h.notes("backed up", "%s", b.name)
}

func (h *history) restores(t *testing.T) {
	t.Helper()
	if len(h.backups) == 0 {
		return
	}
	b := h.backups[max(h.r.IntN(len(h.backups)), h.r.IntN(len(h.backups)))] // mostly a newer one
	tables := h.tables(t)
	var sql strings.Builder
	sql.WriteString("BEGIN; SET LOCAL session_replication_role = replica; TRUNCATE " + strings.Join(slices.Sorted(maps.Keys(tables)), ", ") + ";\n")
	for table, columns := range tables {
		sql.WriteString("INSERT INTO public." + table + " (" + columns + ") OVERRIDING SYSTEM VALUE SELECT " + columns + " FROM " + b.name + "." + table + ";\n")
	}
	h.root(t, sql.String()+"COMMIT")
	h.log.Reset()
	// Don't admit another writer until the very same entry point used by
	// the maintenance command has recorded completion for this restore.
	replay := h.query(t, "SELECT gen_random_uuid()::text")[0]
	if err := Restore(t.Context(), h.super, h.dir, b.from, replay, time.Time{}, h.ingest.log); err != nil {
		t.Fatal(err)
	}
	h.want(t, "completed replay", `SELECT count(*) FROM restores WHERE replayed_at IS NOT NULL AND replay_id='`+replay+`'`, "1")
	h.starts(t)
	now := h.facts(t)
	h.notes("restored", "%s", b.name)
	// Replay can explicitly forget a deletion to protect another device.
	// Every ID still in the journal must have gone, even without a promise.
	if ids := h.journalIDs(t); len(ids) != 0 {
		for _, id := range h.query(t, "SELECT device_id FROM devices") {
			if ids[id] {
				t.Errorf("journaled device %s remains after restoring %s", id, b.name)
			}
		}
	}
	lost := b.has.minus(h.gone).minus(h.maybe).minus(now)
	for f := range lost {
		// The backup can be from another line of time, in which more was seen of a device before anybody deleted it here.
		if slices.ContainsFunc(h.deleted, func(d goner) bool { return slices.Contains(d.macs, f.mac) && !d.ever[f] }) {
			delete(lost, f)
		}
	}
	if len(lost) > 0 {
		t.Errorf("nobody has deleted this, and it's lost: %s", lost)
	}
	if more := now.minus(b.has); len(more) > 0 {
		t.Errorf("this isn't in the backup: %s", more)
	}
	// What's back is theirs again, and what isn't can't be brought back by anything that's late.
	// A restore can keep a deleted device because it was one with somebody
	// else. Its deletion no longer applies then. But the same sighting in a
	// different device's history says nothing about that deletion.
	if back := h.maybe.both(now); len(back) > 0 {
		kept := h.query(t, `SELECT mac::text FROM device_macs WHERE device_id = ANY($1)`, slices.Collect(maps.Keys(h.ids)))
		for f := range back {
			if slices.Contains(kept, f.mac) {
				delete(h.maybe, f)
			}
		}
	}
	h.there, h.ever = now, b.ever
	h.never(t)
	h.since = maps.Clone(b.since)
	for _, mac := range h.query(t, `SELECT mac::text AS a FROM `+b.name+`.device_macs WHERE device_id NOT IN (SELECT device_id FROM devices)`) {
		h.since[mac] = h.at(h.minute)
	}
}

func (h *history) again(t *testing.T) {
	t.Helper()
	if err := h.ingest.recordDeletions(context.WithoutCancel(t.Context()), "acme", time.Now()); err != nil {
		t.Fatal(err)
	}
	h.notes("looked after", "what a restore had brought back")
	h.unchanged(t)
}

// Seed 10205 restores the same sighting under two different device IDs.
// Backup 7 must keep its device. Backup 9 has the one deleted by hand.
func TestIntegrationDeletionAcrossTwoRestores(t *testing.T) {
	t.Parallel()
	h := newHistory(t, 10205)
	t.Cleanup(func() {
		if t.Failed() {
			t.Log(strings.Join(h.did, "\n"))
		}
	})
	const owner = `SELECT device_id FROM device_macs WHERE mac = '00:00:5e:00:53:13'`
	var first string
	for range 90 {
		before := len(h.did)
		h.step(t)
		if len(h.did) == before {
			continue
		}
		what := h.did[before]
		switch {
		case strings.HasSuffix(what, "restored: backup7"):
			first = strings.Join(h.query(t, owner), "")
			if _, deleted := h.ids[first]; first == "" || deleted {
				t.Fatalf("expected an unrelated device in backup 7, got %q", first)
			}
		case first != "" && strings.HasSuffix(what, "restored: backup9"):
			second := strings.Join(h.query(t, `SELECT device_id FROM backup9.device_macs WHERE mac = '00:00:5e:00:53:13'`), "")
			if _, deleted := h.ids[second]; !deleted || second == first {
				t.Fatalf("expected the deleted device in backup 9, got %q", second)
			}
			h.want(t, "the deleted device in backup 9", owner)
			h.want(t, "its sightings", `SELECT count(*) FROM sightings WHERE mac = '00:00:5e:00:53:13'`, "0")
			return
		}
	}
	t.Fatal("the two restores didn't happen")
}

// Seed 12667 restores a backup with A inside B after the merge was undone,
// B was deleted with C, and A was deleted with D.
// A bare dash in place of a peer digest must fail at deletion, before restore.
func TestIntegrationDeletionAfterUndoAndAnotherMerge(t *testing.T) {
	t.Parallel()
	h := newHistory(t, 12667)
	for range 90 {
		h.step(t)
		if len(h.did) > 0 && strings.HasSuffix(h.did[len(h.did)-1], "restored: backup2") {
			return
		}
	}
	t.Fatal("backup2 was never restored")
}

// Seed 12628 story: an unlisted host MAC answers at a polled switch's own address
// and is bound to the switch before a backup is taken. When that MAC later becomes
// (or already belongs to) a host device of its own, the switch and the host have
// parted without a device_macs move. PreviewDeletion must say returns=true (so the
// delete page warns "A restore can bring it back to protect another device's history")
// and DeleteDevice must say stays_deleted=false, because restoring the earlier backup
// brings the sighting back on the switch.
func TestIntegrationHostPartedFromPolledDevice(t *testing.T) {
	t.Parallel()
	const hostMAC = "00:00:5e:00:53:13"
	const switchIP = "192.0.2.20"
	const otherIP = "192.0.2.25"

	setupSwitch := func(t *testing.T, h *history) (*lan, string) {
		t.Helper()
		l := newLAN()
		core := l.add("core-1", 1)
		core.ip = switchIP
		l.registerAt(t, h.world, h.at(0), "core-1")
		h.deliver(t, h.ingest, l.read(t, h.world, h.at(5), "core-1")...)
		gearID := strings.Join(h.query(t, `SELECT device_id FROM infrastructure_devices WHERE org_id='acme' AND infrastructure_device_id='core-1'`), "")
		if gearID == "" {
			t.Fatal("core-1 was not enrolled")
		}
		return l, gearID
	}

	checkPartedAndDelete := func(t *testing.T, h *history, gearID string) {
		t.Helper()
		hostID := strings.Join(h.query(t, `SELECT device_id FROM device_macs WHERE org_id='acme' AND mac=$1`, hostMAC), "")
		if hostID == "" || hostID == gearID {
			t.Fatalf("expected host device for %s distinct from switch %s, got %q", hostMAC, gearID, hostID)
		}
		peers := h.query(t, `SELECT other_device_id FROM parted_devices WHERE org_id='acme' AND device_id=$1 ORDER BY 1`, hostID)
		if !slices.Contains(peers, gearID) {
			t.Errorf("parted_devices for host %s = %v, want %s", hostID, peers, gearID)
		}
		h.exec(t, `UPDATE sessions SET confirmed_at = now()`)
		p, err := h.devices.PreviewDeletion(t.Context(), connect.NewRequest(&apiv1.PreviewDeletionRequest{DeviceId: hostID}))
		if err != nil {
			t.Fatal(err)
		}
		if !p.Msg.GetReturns() {
			t.Errorf("PreviewDeletion.Returns = false, want true so the page warns that a restore can bring it back to protect another device's history")
		}
		resp, err := h.devices.DeleteDevice(t.Context(), connect.NewRequest(&apiv1.DeleteDeviceRequest{
			DeviceId:          hostID,
			PartIds:           p.Msg.GetPartIds(),
			OwnershipRevision: p.Msg.GetOwnershipRevision(),
		}))
		if err != nil {
			t.Fatal(err)
		}
		if resp.Msg.GetStaysDeleted() {
			t.Errorf("DeleteDevice.StaysDeleted = true, want false")
		}
	}

	t.Run("outOf", func(t *testing.T) {
		t.Parallel()
		h := newHistory(t, 12628)
		l, gearID := setupSwitch(t, h)
		// Host MAC is seen at core-1's IP before core-1's own listed MAC -> attributed to core-1 via atHome.
		h.deliver(t, h.ingest, h.arp(h.at(20), hostMAC, switchIP))
		h.there = h.facts(t)
		h.ever = maps.Clone(h.there)
		h.backsUp(t)
		// core-1's listed MAC is seen at switchIP slightly earlier (late) -> unmask calls intrude -> outOf,
		// stripping hostMAC from core-1's binding and creating a host device for hostMAC.
		h.deliver(t, h.ingest, h.arp(h.at(19), l.boxes["core-1"].mac(0), switchIP))
		h.root(t, `UPDATE test.clock SET at = $1`, h.at(30))
		checkPartedAndDelete(t, h, gearID)
		// Restoring backup0 keeps core-1 intact and brings the earlier sighting back as warned.
		h.restores(t)
		if got := h.query(t, `SELECT device_id FROM devices WHERE device_id = $1`, gearID); !slices.Equal(got, []string{gearID}) {
			t.Errorf("core-1 after restore = %v, want [%s]", got, gearID)
		}
	})

	t.Run("new_device_elsewhere", func(t *testing.T) {
		t.Parallel()
		h := newHistory(t, 12628)
		_, gearID := setupSwitch(t, h)
		// Host MAC is seen at core-1's IP -> bound to core-1 via atHome (not in device_macs).
		h.deliver(t, h.ingest, h.arp(h.at(20), hostMAC, switchIP))
		h.there = h.facts(t)
		h.ever = maps.Clone(h.there)
		h.backsUp(t)
		// Host MAC is later seen at another IP (never touching switchIP again, so outOf never runs).
		h.deliver(t, h.ingest, h.arp(h.at(30), hostMAC, otherIP))
		h.root(t, `UPDATE test.clock SET at = $1`, h.at(40))
		checkPartedAndDelete(t, h, gearID)
		h.restores(t)
		if got := h.query(t, `SELECT device_id FROM devices WHERE device_id = $1`, gearID); !slices.Equal(got, []string{gearID}) {
			t.Errorf("core-1 after restore = %v, want [%s]", got, gearID)
		}
	})

	t.Run("at_home_existing_host", func(t *testing.T) {
		t.Parallel()
		h := newHistory(t, 12628)
		l, gearID := setupSwitch(t, h)
		// Host already exists with hostMAC at another IP.
		h.deliver(t, h.ingest, h.arp(h.at(10), hostMAC, otherIP))
		// Host MAC is seen at core-1's IP, then core-1 answers SNMP after that, then host MAC is seen there again:
		// stillAnswers is true so atHome attributes the switchIP binding to core-1 while the host owns hostMAC.
		h.deliver(t, h.ingest, h.arp(h.at(20), hostMAC, switchIP))
		h.deliver(t, h.ingest, l.read(t, h.world, h.at(25), "core-1")...)
		h.deliver(t, h.ingest, h.arp(h.at(30), hostMAC, switchIP))
		h.root(t, `UPDATE test.clock SET at = $1`, h.at(40))
		checkPartedAndDelete(t, h, gearID)
	})
}

// A companion to the merge histories. The model here knows the owners
// before ingest does, including two owners of each MAC. Each reason occurs
// alone. Shuffle the order and which side of a keep-apart choice we try.
func TestIntegrationDeletionWorldsByAge(t *testing.T) {
	h := newHistory(t, 10205)
	h.exec(t, `UPDATE deletion_settings SET by_age=true,kept_days=180`)
	h.exec(t, `INSERT INTO deletion_state (org_id, announced_at) VALUES ('acme', now() - interval '8 days') ON CONFLICT (org_id) DO UPDATE SET announced_at = EXCLUDED.announced_at`)
	h.exec(t, `INSERT INTO tag_rules (org_id,rule_id,tag,query,normalized,enabled,meaning) VALUES ('acme','r','spare','printer','printer',true,1)`)
	h.exec(t, `INSERT INTO watched_days SELECT 'acme','hq',(now() AT TIME ZONE 'UTC')::date-n,63 FROM generate_series(1,181) n`)
	// One day only the annex was covered. The office has exactly 180
	// completed days, except for hosts skipped on its final sweep.
	h.exec(t, `INSERT INTO arp_sweeps(org_id,snapshot_id,range_id,address_space_id,cidr,started_at,finished_at,skipped)
 SELECT 'acme','day-'||n,r.range_id,'lan',r.cidr,now()-n*interval '1 day'-interval '1 minute',now()-n*interval '1 day',
 CASE WHEN n=1 THEN ARRAY['192.0.2.128/25'::cidr] ELSE '{}'::cidr[] END
 FROM generate_series(1,181) n JOIN ranges r ON r.range_id=CASE WHEN n=181 THEN 'annex' ELSE 'office' END`)
	for _, n := range h.r.Perm(12) {
		id, other := fmt.Sprintf("office-%d", n), fmt.Sprintf("lab-%d", n)
		mac := fmt.Sprintf("00:00:5e:00:53:%02x", n+32)
		ip := fmt.Sprintf("192.0.2.%d", n+20)
		protection := n % 6
		if protection == 1 {
			ip = fmt.Sprintf("192.0.2.%d", n+160)
		}
		for space, owner := range map[string]string{"lan": id, "lab": other} {
			h.exec(t, `INSERT INTO devices(org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen,site_id,site_at)
 SELECT 'acme',$1,1,'mac','retired',d,false,d,d,d,'hq',d FROM (SELECT now()-interval '200 days' d) x`, owner)
			h.exec(t, `INSERT INTO device_macs(org_id,device_id,address_space_id,mac) VALUES('acme',$1,$2,$3)`, owner, space, mac)
		}
		h.exec(t, `INSERT INTO bindings(org_id,binding_id,address_space_id,ip,device_id,generation,opened_at,closed_at,close_reason,last_observed,source_interval,relevant_until)
 SELECT org_id,device_id,'lan',$2,device_id,1,last_seen,last_seen,'absent',last_seen,'5 minutes',last_seen FROM devices WHERE device_id=$1`, id, ip)
		want := deletion.Kept
		switch protection {
		case 0:
			want = ""
		case 1:
			want = deletion.NotOld
		case 2:
			h.exec(t, `INSERT INTO device_tags(org_id,device_id,tag) VALUES('acme',$1,'spare')`, id)
		case 3:
			h.exec(t, `INSERT INTO tag_rule_exceptions VALUES('acme','r',$1,'boss',now())`, id)
		case 4:
			a, b := id, other
			if n >= 6 {
				a, b = b, a
			}
			h.exec(t, `INSERT INTO device_decisions(org_id,decision_id,kind,device_id,other_device_id,decided_by,decided_at) VALUES('acme',$1,'apart',$2,$3,'boss',now())`, id, a, b)
			want = "" // that it's another one than some other says nothing about its being needed
		case 5:
			h.exec(t, `INSERT INTO tag_rule_matches(org_id,rule_id,device_id,since) VALUES('acme','r',$1,now())`, id)
			want = ""
		}
		err := pgx.BeginFunc(t.Context(), h.pool, func(tx pgx.Tx) error {
			got, err := deletion.Delete(t.Context(), tx, deletion.Order{Org: "acme", Device: id, How: deletion.ByAge})
			if err == nil && got != want {
				return fmt.Errorf("%s: refusal %q, want %q", id, got, want)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		// Both observations predate the deletion. Only the deleted owner's
		// copy may be dropped, regardless of which space is checked first.
		err = pgx.BeginFunc(t.Context(), h.pool, func(tx pgx.Tx) error {
			now := time.Now()
			e := newEvidence("acme", now, &network{}, &Config{}, nil)
			if err := e.lookForDeletions(t.Context(), tx); err != nil {
				return err
			}
			at := now.Add(-7 * 24 * time.Hour)
			for _, i := range h.r.Perm(2) {
				space := []string{"lan", "lab"}[i]
				event := h.arp(at, mac, ip).GetPassive()
				event.Interface.AddressSpaceId = &space
				drop, err := e.aboutDeleted(t.Context(), tx, event, at)
				if err != nil {
					return err
				}
				if drop != (space == "lan" && want == "") {
					return fmt.Errorf("%s %s: dropped %v, age refusal %q", space, id, drop, want)
				}
			}
			return e.deletedSince(t.Context(), tx)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// Somebody deletes a device with its parts. If one of them stays after a restore, the journal has to forget all of them.
// Otherwise a later restore of an older backup, from before the device was split, deletes the others again, with what was seen of
// the one that stayed.
func TestIntegrationWhatWasDeletedTogetherStaysTogether(t *testing.T) {
	t.Parallel()
	restoreNamed := func(t *testing.T, h *history, all []backup, name string) string {
		t.Helper()
		idx := slices.IndexFunc(all, func(b backup) bool { return b.name == name })
		if idx < 0 {
			t.Fatalf("backup %s not found", name)
		}
		h.backups = []backup{all[idx]}
		h.restores(t)
		h.backups = all
		return h.log.String()
	}

	t.Run("in one backup after the other", func(t *testing.T) {
		t.Parallel()
		h := newHistory(t, 41)
		ctx := t.Context()
		const macA, macB = "00:00:5e:00:53:14", "00:00:5e:00:53:16"
		h.deliver(t, h.ingest, h.arp(h.at(10), macA, "192.0.2.21"), h.arp(h.at(12), macB, "192.0.2.22"))
		idA := h.query(t, `SELECT device_id FROM device_macs WHERE mac = $1`, macA)[0]
		idB := h.query(t, `SELECT device_id FROM device_macs WHERE mac = $1`, macB)[0]
		if _, err := h.same.MergeDevices(ctx, connect.NewRequest(&apiv1.MergeDevicesRequest{DeviceId: idB, OtherDeviceId: idA})); err != nil {
			t.Fatal(err)
		}
		h.there = h.facts(t)
		h.ever = maps.Clone(h.there)
		h.backsUp(t) // backup0: B (with part A) holds both macA and macB.

		// Split macB off B into C (parted_devices(B, C)), then take backup1.
		splitResp, err := h.same.SplitDevice(ctx, connect.NewRequest(&apiv1.SplitDeviceRequest{
			DeviceId: idB,
			Off:      &apiv1.SplitOff{Macs: []*apiv1.SplitOff_Mac{{Mac: macB}}},
		}))
		if err != nil {
			t.Fatal(err)
		}
		idC := splitResp.Msg.GetNewDeviceId()
		h.there = h.facts(t)
		h.ever = maps.Clone(h.there)
		h.backsUp(t) // backup1: B (with A) and C alive, parted.

		// On one branch, delete B (anonymizing B in parted_devices(C, '-'||md5(B))), then take backup2.
		h.minute = 40
		h.root(t, `UPDATE test.clock SET at = $1`, h.at(h.minute))
		h.exec(t, `UPDATE sessions SET confirmed_at = now()`)
		pB, err := h.devices.PreviewDeletion(ctx, connect.NewRequest(&apiv1.PreviewDeletionRequest{DeviceId: idB}))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.devices.DeleteDevice(ctx, connect.NewRequest(&apiv1.DeleteDeviceRequest{
			DeviceId: idB, PartIds: pB.Msg.GetPartIds(), OwnershipRevision: pB.Msg.GetOwnershipRevision(),
		})); err != nil {
			t.Fatal(err)
		}
		h.there = h.facts(t)
		h.ever = maps.Clone(h.there)
		h.backsUp(t) // backup2: C alive with macB and '-'||md5(B), no B.
		allBackups := slices.Clone(h.backups)

		// Restore backup1 (both B and C alive), merge B back into C, and delete [C, B, A].
		restoreNamed(t, h, allBackups, "backup1")
		if _, err := h.same.MergeDevices(ctx, connect.NewRequest(&apiv1.MergeDevicesRequest{DeviceId: idC, OtherDeviceId: idB})); err != nil {
			t.Fatal(err)
		}
		h.minute = 80
		h.root(t, `UPDATE test.clock SET at = $1`, h.at(h.minute))
		h.exec(t, `UPDATE sessions SET confirmed_at = now()`)
		pC, err := h.devices.PreviewDeletion(ctx, connect.NewRequest(&apiv1.PreviewDeletionRequest{DeviceId: idC}))
		if err != nil {
			t.Fatal(err)
		}
		if !pC.Msg.GetReturns() {
			t.Errorf("PreviewDeletion(C).Returns = false, want true so the page says a restore can bring it back")
		}
		delC, err := h.devices.DeleteDevice(ctx, connect.NewRequest(&apiv1.DeleteDeviceRequest{
			DeviceId: idC, PartIds: pC.Msg.GetPartIds(), OwnershipRevision: pC.Msg.GetOwnershipRevision(),
		}))
		if err != nil {
			t.Fatal(err)
		}
		if delC.Msg.GetStaysDeleted() {
			t.Errorf("DeleteDevice(C).StaysDeleted = true, want false")
		}
		for f := range h.there {
			h.maybe[f] = true
		}
		h.there = h.facts(t)
		noted := h.journalIDs(t)
		for _, id := range []string{idC, idB, idA} {
			if !noted[id] {
				t.Fatalf("expected %s in journal after deleting [C, B, A], got %v", id, noted)
			}
		}

		// Restore backup2 (C alive with '-'||md5(B)): C is kept alive and ALL of [C, B, A] must be forgotten.
		restoreLog := restoreNamed(t, h, allBackups, "backup2")
		if got := h.query(t, `SELECT device_id FROM devices WHERE device_id = $1`, idC); !slices.Equal(got, []string{idC}) {
			t.Fatalf("C after backup2 restore = %v, want [%s]", got, idC)
		}
		if !strings.Contains(restoreLog, idC) || !strings.Contains(restoreLog, idB) || !strings.Contains(restoreLog, idA) {
			t.Errorf("restore log should report C kept and siblings B, A forgotten, got:\n%s", restoreLog)
		}
		afterForget := h.journalIDs(t)
		for _, id := range []string{idC, idB, idA} {
			if afterForget[id] {
				t.Errorf("device %s remained in journal after C was kept alive in backup2", id)
			}
		}

		// Restore backup0 (pre-split B with part A holding macB): B, A, and macB's sighting must stay.
		restoreNamed(t, h, allBackups, "backup0")
		if got := h.query(t, `SELECT device_id FROM devices WHERE device_id IN ($1, $2) ORDER BY 1`, idA, idB); len(got) != 2 {
			t.Errorf("expected both A and B alive after restoring backup0, got %v", got)
		}
		if n := h.query(t, `SELECT count(*) FROM sightings WHERE mac = $1`, macB); len(n) != 1 || n[0] != "1" {
			t.Errorf("sighting for %s was lost on backup0 restore: count=%v", macB, n)
		}
		h.exec(t, `UPDATE sessions SET confirmed_at = now()`)
		pAfter, err := h.devices.PreviewDeletion(ctx, connect.NewRequest(&apiv1.PreviewDeletionRequest{DeviceId: idB}))
		if err != nil {
			t.Fatal(err)
		}
		if !pAfter.Msg.GetReturns() {
			t.Errorf("PreviewDeletion(B) after restore: Returns = false, want true")
		}
	})

	t.Run("in the same backup", func(t *testing.T) {
		t.Parallel()
		h := newHistory(t, 42)
		ctx := t.Context()
		const macA, macB, macX = "00:00:5e:00:53:14", "00:00:5e:00:53:15", "00:00:5e:00:53:16"
		h.deliver(t, h.ingest, h.arp(h.at(10), macA, "192.0.2.21"), h.arp(h.at(11), macB, "192.0.2.22"), h.arp(h.at(12), macX, "192.0.2.23"))
		idA := h.query(t, `SELECT device_id FROM device_macs WHERE mac = $1`, macA)[0]
		idB := h.query(t, `SELECT device_id FROM device_macs WHERE mac = $1`, macB)[0]
		idX := h.query(t, `SELECT device_id FROM device_macs WHERE mac = $1`, macX)[0]
		if _, err := h.same.MergeDevices(ctx, connect.NewRequest(&apiv1.MergeDevicesRequest{DeviceId: idX, OtherDeviceId: idA})); err != nil {
			t.Fatal(err)
		}
		h.there = h.facts(t)
		h.ever = maps.Clone(h.there)
		h.backsUp(t) // backup0: X holds part A; B is standalone.
		allBackups := slices.Clone(h.backups)

		// Undo A->X, merge A into B, and delete [B, A].
		decID := h.query(t, `SELECT decision_id FROM device_decisions WHERE kind = 'merge' AND undone_at IS NULL`)[0]
		if _, err := h.same.UndoDecision(ctx, connect.NewRequest(&apiv1.UndoDecisionRequest{DecisionId: decID})); err != nil {
			t.Fatal(err)
		}
		if _, err := h.same.MergeDevices(ctx, connect.NewRequest(&apiv1.MergeDevicesRequest{DeviceId: idB, OtherDeviceId: idA})); err != nil {
			t.Fatal(err)
		}
		h.minute = 50
		h.root(t, `UPDATE test.clock SET at = $1`, h.at(h.minute))
		h.exec(t, `UPDATE sessions SET confirmed_at = now()`)
		pB, err := h.devices.PreviewDeletion(ctx, connect.NewRequest(&apiv1.PreviewDeletionRequest{DeviceId: idB}))
		if err != nil {
			t.Fatal(err)
		}
		if !pB.Msg.GetReturns() {
			t.Errorf("PreviewDeletion(B).Returns = false, want true")
		}
		delB, err := h.devices.DeleteDevice(ctx, connect.NewRequest(&apiv1.DeleteDeviceRequest{
			DeviceId: idB, PartIds: pB.Msg.GetPartIds(), OwnershipRevision: pB.Msg.GetOwnershipRevision(),
		}))
		if err != nil {
			t.Fatal(err)
		}
		if delB.Msg.GetStaysDeleted() {
			t.Errorf("DeleteDevice(B).StaysDeleted = true, want false")
		}
		for f := range h.there {
			if f.mac == macA || f.mac == macB {
				h.maybe[f] = true
			}
		}
		h.there = h.facts(t)

		// Restore backup0: A is a part of X (which stays), so B (deleted together with A) must also stay.
		restoreLog := restoreNamed(t, h, allBackups, "backup0")
		if got := h.query(t, `SELECT device_id FROM devices WHERE device_id IN ($1, $2, $3) ORDER BY 1`, idA, idB, idX); len(got) != 3 {
			t.Errorf("expected A, B, and X all alive after restoring backup0, got %v", got)
		}
		if !strings.Contains(restoreLog, "deleted together with "+idA) {
			t.Errorf("restore log should state that B stays because it was deleted together with A, got:\n%s", restoreLog)
		}
		if ids := h.journalIDs(t); ids[idA] || ids[idB] {
			t.Errorf("neither A nor B may remain in journal, got %v", ids)
		}
	})
}
