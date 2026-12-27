//go:build integration

package leases

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/nps"
)

const key = "dhcp_made-up"

type world struct {
	*testing.T
	app, seen *pgxpool.Pool
	owner     *pgxpool.Pool // may delete devices and make triggers
}

func newWorld(t *testing.T) *world {
	t.Helper()
	d := dbtest.NewBeside(t, dbtest.Usual)
	w := &world{t, d.App, d.Seen, d.Owner(t)}
	w.exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	w.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN'), ('acme', 'lab', 'Lab')`)
	w.exec(`INSERT INTO lease_servers (org_id, server_id, name, address_space_id, key_hash) VALUES ('acme', 'one', 'DHCP 1', 'lan', $1)`, nps.Hash(key))
	w.device("a", macA, "", "lan")
	w.device("b", macB, "", "lan")
	return w
}

func (w *world) exec(sql string, args ...any) {
	w.Helper()
	if _, err := w.seen.Exec(w.Context(), sql, args...); err != nil {
		w.Fatalf("%s: %v", sql, err)
	}
}

func (w *world) device(id, hw, space, seenIn string) {
	w.Helper()
	w.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', $1, 1, 'mac', 'active', $2, false, $2, $2, $2)`, id, at(-1000))
	w.exec(`INSERT INTO device_macs (org_id, mac, device_id, address_space_id, presence) VALUES ('acme', $1::text::macaddr, $2, $3, jsonb_build_array(jsonb_build_object('space', $4::text)))`, hw, id, space, seenIn)
}

func (w *world) want(what, sql string, want ...string) {
	w.Helper()
	rows, _ := w.seen.Query(w.Context(), sql)
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		w.Fatal(err)
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		w.Errorf("%s: got\n%s\nwant\n%s", what, strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func (w *world) post(minute int, p Post) error {
	p.Form = 1
	if p.SentAt.IsZero() {
		p.SentAt = at(minute)
	}
	if p.Snapshot == "" {
		p.Snapshot, p.Part, p.Parts = fmt.Sprint("list ", minute), 1, 1
	}
	return Import(w.Context(), w.app, nps.Hash(key), p, at(minute))
}

func (w *world) sent(minute int, list ...Lease) {
	w.Helper()
	if err := w.post(minute, Post{Leases: list}); err != nil {
		w.Fatal(err)
	}
}

func says(ip, hw, name string) Lease {
	t := at(480)
	return Lease{IP: ip, MAC: hw, Name: name, Until: &t}
}

const kept = `SELECT host(ip) || ' ' || mac || ' ' || name FROM dhcp_leases ORDER BY ip`

func TestIntegrationOnlyLeasesOfKnownDevicesAreKept(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for n, change := range map[string]string{
		"visitor": `UPDATE devices SET visitor_since = first_seen WHERE device_id = $1`, "unsure": `UPDATE devices SET untold = true WHERE device_id = $1`,
		"unplaced": `UPDATE devices SET unplaced = true WHERE device_id = $1`,
	} {
		w.device(n, fmt.Sprintf("00:00:5e:00:54:%02x", len(n)), "", "lan")
		w.exec(change, n)
	}
	w.device("elsewhere", "00:00:5e:00:54:01", "", "lab")
	w.device("clone", "00:00:5e:00:54:02", "", "lan")
	w.device("twin", "00:00:5e:00:54:02", "lan", "lan")
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`)
	w.exec(`INSERT INTO visitor_networks (org_id, visitor_network_id, address_space_id, cidr, marked_at) VALUES ('acme', 'guests', 'lan', '198.51.100.0/24', $1)`, at(-1000))
	w.sent(0, says("192.0.2.5", macA, "pc1"), says("192.0.2.6", "00:00:5e:00:53:77", "somebody"), says("198.51.100.5", macB, "anna's phone"),
		says("192.0.2.7", "00:00:5e:00:54:07", "a visitor"), says("192.0.2.8", "00:00:5e:00:54:06", "unsure"), says("192.0.2.9", "00:00:5e:00:54:08", "unplaced"),
		says("192.0.2.10", "00:00:5e:00:54:01", "elsewhere"), says("192.0.2.11", "00:00:5e:00:54:02", "one of two"), Lease{IP: "192.0.2.12", MAC: "ff-00-01"})
	w.want("leases", kept, "192.0.2.5 "+macA+" pc1")
	w.want("the server", `SELECT leases || ' ' || known || ' ' || refused FROM lease_servers`, `9 1 {"no_mac": 1, "visitors": 1}`)
	w.want("names", `SELECT name FROM lease_names`, "pc1")

	w.sent(15, says("192.0.2.6", macA, "pc1"))
	w.want("what isn't in the list has ended", kept, "192.0.2.6 "+macA+" pc1")
}

func TestIntegrationAListInParts(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	part := func(minute, sent int, snapshot string, n, of int, list ...Lease) error {
		return w.post(minute, Post{Snapshot: snapshot, Part: n, Parts: of, SentAt: at(sent), Leases: list})
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	w.sent(0, says("192.0.2.4", macA, "old"))
	must(part(10, 10, "x", 2, 2, says("192.0.2.6", macB, "pc2"), says("192.0.2.9", "00:00:5e:00:53:77", "somebody")))
	must(part(10, 10, "x", 2, 2, says("192.0.2.6", macB, "pc2"), says("192.0.2.9", "00:00:5e:00:53:77", "somebody"))) // it comes twice
	w.want("nothing changes before all of it is there", kept, "192.0.2.4 "+macA+" old")
	w.want("nothing is kept of strangers meanwhile", `SELECT known::text FROM lease_parts WHERE known::text ~ 'somebody|53:77'`)
	must(part(11, 10, "x", 1, 2, says("192.0.2.5", macA, "pc1")))
	w.want("the whole list", kept, "192.0.2.5 "+macA+" pc1", "192.0.2.6 "+macB+" pc2")
	w.want("how many", `SELECT leases || ' ' || known FROM lease_servers`, "3 2")
	w.want("parts that are left", `SELECT count(*)::text FROM lease_parts`, "0")

	// A newer list takes over from one that never got complete, and an older one is refused.
	must(part(20, 20, "lost", 1, 2, says("192.0.2.7", macA, "lost")))
	must(part(30, 30, "y", 1, 2, says("192.0.2.8", macA, "pc1")))
	if err := part(31, 20, "lost", 2, 2); !errors.Is(err, errOlder) {
		t.Errorf("a part of an older list: %v", err)
	}
	must(part(32, 30, "y", 2, 2))
	w.want("the newer list", kept, "192.0.2.8 "+macA+" pc1")
	if err := part(40, 5, "older", 1, 1, says("192.0.2.5", macA, "pc1")); !errors.Is(err, errOlder) {
		t.Errorf("an older list: %v", err)
	}
	must(part(50, 50, "z", 1, 2, says("192.0.2.5", macA, "pc1")))
	if err := part(51, 51, "z", 2, 2); !errors.Is(err, errOlder) {
		t.Errorf("a part of another list with the same name: %v", err)
	}
	must(part(32+24*60, 5, "the clock was set back", 1, 1, says("192.0.2.5", macA, "pc1")))
}

// A list comes in two parts, and what's in the first one changes before the second one is there.
func TestIntegrationWhatChangesBetweenTwoParts(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]string{
		"a visitor":              `UPDATE devices SET visitor_since = first_seen WHERE device_id = 'a'`,
		"a network for visitors": `INSERT INTO visitor_networks (org_id, visitor_network_id, address_space_id, cidr, marked_at) VALUES ('acme', 'guests', 'lan', '192.0.2.5/32', now())`,
		"a second device":        `UPDATE device_macs SET mac = '` + macA + `', address_space_id = 'lab' WHERE device_id = 'c'`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.device("c", "00:00:5e:00:54:09", "", "lab")
			nets := []string{"198.51.100.0/24"}
			if err := w.post(10, Post{Snapshot: "x", Part: 1, Parts: 2, SentAt: at(10), Unread: nets, Leases: []Lease{says("192.0.2.5", macA, "pc1")}}); err != nil {
				t.Fatal(err)
			}
			w.exec(change)
			if err := w.post(11, Post{Snapshot: "x", Part: 2, Parts: 2, SentAt: at(10), Unread: nets, Leases: []Lease{says("192.0.2.6", macB, "pc2")}}); err != nil {
				t.Fatal(err)
			}
			w.want("leases", kept, "192.0.2.6 "+macB+" pc2")
			w.want("names", `SELECT name FROM lease_names`, "pc2")
			w.want("each network that couldn't be read once", `SELECT unread::text FROM lease_servers`, "{198.51.100.0/24}")
		})
	}
}

// What the first part couldn't read stays, also if the last one doesn't say so.
func TestIntegrationUnreadNetworksOfAnEarlierPart(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.sent(0, says("192.0.2.5", macA, "pc1"), says("192.0.2.6", macB, "pc2"))
	for n, p := range []Post{{Unread: []string{"192.0.2.5/32"}}, {Leases: []Lease{says("192.0.2.9", macB, "pc2")}}} {
		p.Snapshot, p.Part, p.Parts, p.SentAt = "x", n+1, 2, at(10)
		if err := w.post(10+n, p); err != nil {
			t.Fatal(err)
		}
	}
	w.want("leases", kept, "192.0.2.5 "+macA+" pc1", "192.0.2.9 "+macB+" pc2")
}

func TestIntegrationNobodyFillsTheDatabase(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	var many []string
	for i := range unreadMost/2 + 1 {
		many = append(many, fmt.Sprintf("10.0.%d.%d/32", i/256, i%256))
	}
	first := Post{Snapshot: "x", Part: 1, Parts: 2, SentAt: at(10), Unread: many}
	if err := w.post(10, first); err != nil {
		t.Fatal(err)
	}
	w.want("what counts", `SELECT hour_taken::text FROM lease_servers`, fmt.Sprint(len(many)+1))
	if err := w.post(11, Post{Snapshot: "x", Part: 2, Parts: 2, SentAt: at(10), Unread: many}); !errors.Is(err, errPost) {
		t.Errorf("too many networks in two parts: %v", err)
	}
	w.exec(`UPDATE lease_servers SET hour_taken = $1`, anHour-len(many))
	if err := w.post(12, first); !errors.Is(err, errBusy) {
		t.Errorf("too much in an hour: %v", err)
	}
	if err := w.post(70, Post{Leases: []Lease{says("192.0.2.5", macA, "pc1")}}); err != nil {
		t.Errorf("an hour later: %v", err)
	}
}

// The device still has its old name when a full list comes in with a new one. Once the device
// has the new name, even the end of the lease mustn't lose the server that gave it.
func TestIntegrationLeaseNamesAtTheLimit(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.sent(0, says("192.0.2.5", macA, "first"))
	w.exec(`INSERT INTO device_names (org_id, device_id, source, mac, address_space_id, name, reporter, first_seen, last_seen)
		VALUES ('acme', 'a', 'lease', $1, 'lan', 'first', 'lease', now(), now())`, macA)
	ip := netip.MustParseAddr("192.0.2.5")
	replace := func(gone []netip.Addr, put []row) {
		t.Helper()
		if err := pgx.BeginFunc(t.Context(), w.app, func(tx pgx.Tx) error {
			return replaceLeases(t.Context(), tx, "acme", "one", gone, put, nil, at(0), 1)
		}); err != nil {
			t.Fatal(err)
		}
	}
	replace(nil, []row{{IP: ip, HW: macA, Name: "second", State: active}})
	w.want("at the limit", `SELECT name FROM lease_names`, "first")
	w.want("the new name", kept, "192.0.2.5 "+macA+" second")
	w.exec(`UPDATE device_names SET name = 'second' WHERE source = 'lease'`)
	replace([]netip.Addr{ip}, nil)
	w.want("after the lease ends", `SELECT name FROM lease_names`, "second")
}

// Somebody deletes a device while a part of a list comes, and goes through the tables in the order of device_stores. The
// post waits for that, whatever is in the tables. The device doesn't come back, and neither of the two has to give up.
func TestIntegrationADeviceIsDeletedDuringAPost(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		had, first bool
	}{"the last part": {}, "the last part, with a lease that changes": {had: true}, "the first part": {first: true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			if tt.had {
				w.sent(0, says("192.0.2.5", macA, "before"), says("192.0.2.6", macB, "pc2"))
			}
			part := func(n int) error {
				return w.post(10, Post{Snapshot: "x", Part: n, Parts: 2, SentAt: at(10), Leases: []Lease{[]Lease{says("192.0.2.5", macA, "pc1"), says("192.0.2.6", macB, "pc2")}[n-1]}})
			}
			during := 1
			if !tt.first {
				if err := part(1); err != nil {
					t.Fatal(err)
				}
				during = 2
			}
			tx, err := w.owner.Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(t.Context()) //nolint:errcheck // it's committed by then
			deletes := func(all ...string) {
				t.Helper()
				for _, sql := range all {
					if _, err := tx.Exec(t.Context(), sql); err != nil {
						t.Fatalf("%s: %v", sql, err)
					}
				}
			}
			deletes(`SELECT 1 FROM devices WHERE org_id = 'acme' AND device_id = 'a' FOR UPDATE`)
			done := make(chan error, 1)
			go func() { done <- part(during) }()
			for waits := false; !waits; {
				select {
				case err := <-done:
					t.Fatalf("it doesn't wait for the deletion: %v", err)
				case <-time.After(10 * time.Millisecond):
					if err := w.owner.QueryRow(t.Context(), `SELECT EXISTS (SELECT FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, int32(tx.Conn().PgConn().PID())).Scan(&waits); err != nil {
						t.Fatal(err)
					}
				}
			}
			const its = ` WHERE org_id = 'acme' AND mac = '` + macA + `'`
			deletes(`DELETE FROM dhcp_leases`+its, `DELETE FROM lease_names`+its, `DELETE FROM lease_parts WHERE org_id = 'acme' AND position('`+macA+`' IN known::text) > 0`,
				`DELETE FROM device_macs`+its, `DELETE FROM devices WHERE org_id = 'acme' AND device_id = 'a'`)
			if err := tx.Commit(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Error(err)
			}
			if tt.first {
				w.want("the part", `SELECT known::text FROM lease_parts`, "[]")
				return
			}
			w.want("leases", kept, "192.0.2.6 "+macB+" pc2")
			w.want("names", `SELECT name FROM lease_names`, "pc2")
		})
	}
}

func TestIntegrationAPostIsTriedAgainAfterADeadlock(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	if _, err := w.owner.Exec(t.Context(), `CREATE SEQUENCE public.first_time;
		CREATE FUNCTION public.first_time() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN
			IF nextval('public.first_time') = 1 THEN RAISE EXCEPTION 'a deadlock' USING ERRCODE = '40P01'; END IF; RETURN NEW; END $$;
		CREATE TRIGGER first_time BEFORE INSERT ON public.dhcp_leases FOR EACH ROW EXECUTE FUNCTION public.first_time()`); err != nil {
		t.Fatal(err)
	}
	w.sent(0, says("192.0.2.5", macA, "pc1"), Lease{IP: "192.0.2.12", MAC: "ff-00-01"})
	w.want("leases", kept, "192.0.2.5 "+macA+" pc1")
	w.want("nothing is counted twice", `SELECT refused::text FROM lease_servers`, `{"no_mac": 1}`)
}

func TestIntegrationOneListAtATime(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.sent(0, says("192.0.2.5", macA, "pc1"))
	if err := Import(t.Context(), w.app, nps.Hash(key), Post{Form: 1, Snapshot: "x", Part: 1, Parts: 1, SentAt: at(1), Leases: []Lease{says("192.0.2.6", macA, "pc1")}}, at(0).Add(30*time.Second)); !errors.Is(err, errBusy) {
		t.Errorf("another list half a minute later: %v", err)
	}
	tx, err := w.seen.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context()) //nolint:errcheck // it's only for the lock
	if _, err := tx.Exec(t.Context(), `SELECT 1 FROM lease_servers FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	if err := w.post(15, Post{Leases: []Lease{says("192.0.2.6", macA, "pc1")}}); !errors.Is(err, errBusy) {
		t.Errorf("another post while one is worked in: %v", err)
	}
}

// 2,000 leases, twice in a row. The second time confirms them without changing their names.
func TestIntegrationTheSameLeasesAgain(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'd' || i, 1, 'mac', 'active', $1, false, $1, $1, $1 FROM generate_series(1, 2000) i`, at(-1000))
	w.exec(`INSERT INTO device_macs (org_id, mac, device_id, presence) SELECT 'acme', ('02:00:5e:00:' || lpad(to_hex(i / 256), 2, '0') || ':' || lpad(to_hex(i % 256), 2, '0'))::macaddr, 'd' || i, '[{"space": "lan"}]' FROM generate_series(1, 2000) i`)
	var list []Lease
	for i := 1; i <= 2000; i++ {
		list = append(list, says(fmt.Sprintf("198.18.%d.%d", i/256, i%256), fmt.Sprintf("02:00:5e:00:%02x:%02x", i/256, i%256), fmt.Sprintf("pc%d.example.org", i)))
	}
	const written = `SELECT coalesce(max(xmin::text::bigint), 0)::text || ' ' || count(*) FROM public.lease_names WHERE org_id = 'acme'`
	began := time.Now()
	w.sent(0, list...)
	first := time.Since(began)
	var was string
	if err := w.seen.QueryRow(t.Context(), written).Scan(&was); err != nil {
		t.Fatal(err)
	}
	began = time.Now()
	w.sent(15, list...)
	second := time.Since(began)
	w.want("whether a name was written again", written, was)
	var confirmed int
	if err := w.seen.QueryRow(t.Context(), `SELECT count(*) FROM dhcp_leases WHERE confirmed_at = $1 AND changed_at IS NULL`, at(15)).Scan(&confirmed); err != nil || confirmed != len(list) {
		t.Fatalf("%d leases confirmed: %v", confirmed, err)
	}
	body, err := json.Marshal(Post{Form: 1, Snapshot: "x", Part: 1, Parts: 1, SentAt: at(0), Leases: list})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("the first time takes %v, the second %v; it's %d bytes, and %d packed", first, second, len(body), packed(t, body).Len())
}

func packed(t *testing.T, body []byte) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if _, err := z.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return &b
}

func TestIntegrationPostsOfLeases(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	var results []error
	check := func(string, string) func(error) { return func(err error) { results = append(results, err) } }
	minute := 0
	h := Handler(w.app, check, nil, func() time.Time { return at(minute) })
	good := func() []byte {
		return []byte(`{"form":1,"snapshot":"` + fmt.Sprint(minute) + `","part":1,"parts":1,"sent_at":"` + at(minute).Format(time.RFC3339) + `","leases":[{"ip":"192.0.2.5","mac":"` + macA + `","name":"pc1","state":"active","until":null}]}`)
	}
	post := func(token string, body *bytes.Buffer, encoding string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/dhcp-leases", body)
		r.Header.Set("Authorization", "Bearer "+token)
		if encoding != "" {
			r.Header.Set("Content-Encoding", encoding)
		}
		out := httptest.NewRecorder()
		h(out, r)
		return out
	}
	for name, tt := range map[string]struct {
		token, encoding string
		body            *bytes.Buffer
		want            int
	}{
		"nobody's key":               {"dhcp_wrong", "", bytes.NewBuffer(good()), 401},
		"a key for something else":   {"nps_" + key, "", bytes.NewBuffer(good()), 401},
		"no JSON":                    {key, "", bytes.NewBufferString("leases"), 400},
		"not packed, though it says": {key, "gzip", bytes.NewBuffer(good()), 400},
		"too much inside":            {key, "gzip", packed(t, bytes.Repeat([]byte(" "), unpackedMost+1)), 413},
		"too much":                   {key, "", bytes.NewBuffer(bytes.Repeat([]byte(" "), packedMost+1)), 413},
	} {
		if got := post(tt.token, tt.body, tt.encoding); got.Code != tt.want {
			t.Errorf("%s: answered %d, want %d", name, got.Code, tt.want)
		}
	}
	probe := []byte(`{"form":1,"check":true}`)
	for _, body := range []string{`{"form":2,"check":true}`, `{"form":1,"check":true,"leases":[]}`, `{"form":1,"check":true,"scopes":[]}`, `{"form":1,"check":true,"unread":["192.0.2.0/24"]}`, strings.Replace(string(good()), "{", `{"check":true,`, 1)} {
		if got := post(key, bytes.NewBufferString(body), ""); got.Code != http.StatusBadRequest {
			t.Errorf("mixed check and list: answered %d", got.Code)
		}
	}
	if got := post(key, packed(t, probe), "gzip"); got.Code != http.StatusOK || strings.TrimSpace(got.Body.String()) != `{"accepted":true}` {
		t.Errorf("checking the key: answered %d, %s", got.Code, got.Body)
	}
	w.want("the check is not a first list", `SELECT count(*)::text FROM lease_servers WHERE heard_at IS NOT NULL OR sent_at IS NOT NULL OR hour_taken > 0`, "0")
	w.want("nothing is kept", kept)
	if got := post(key, bytes.NewBuffer(good()), ""); got.Code != 200 || strings.TrimSpace(got.Body.String()) != `{"accepted":true}` {
		t.Errorf("answered %d, %s", got.Code, got.Body)
	}
	if got := post(key, bytes.NewBuffer(good()), ""); got.Code != 409 || strings.TrimSpace(got.Body.String()) != `{"accepted":false}` {
		t.Errorf("the same list again: answered %d, %s", got.Code, got.Body)
	}
	minute = 15
	if got := post(key, packed(t, good()), "gzip"); got.Code != 200 {
		t.Errorf("packed: answered %d, %s", got.Code, got.Body)
	}
	w.want("a lease without an end", `SELECT host(ip) || ' ' || (until_at IS NULL) FROM dhcp_leases`, "192.0.2.5 true")

	minute = 30
	if err := w.post(minute, Post{Snapshot: "in-progress", Part: 1, Parts: 2, SentAt: at(minute), Leases: []Lease{says("192.0.2.6", macA, "pc2")}}); err != nil {
		t.Fatal(err)
	}
	if got := post(key, bytes.NewBuffer(probe), ""); got.Code != http.StatusOK {
		t.Errorf("checking while a list arrives: answered %d", got.Code)
	}
	w.want("the list can still finish", `SELECT snapshot_id FROM lease_parts`, "in-progress")
	w.exec(`UPDATE lease_servers SET key_hash = NULL`)
	if got := post(key, bytes.NewBuffer(probe), ""); got.Code != http.StatusUnauthorized {
		t.Errorf("checking a revoked key: answered %d", got.Code)
	}
	results = nil
	if got := post(key, bytes.NewBuffer(good()), ""); got.Code != 401 || len(results) != 1 || !errors.Is(results[0], pgx.ErrNoRows) {
		t.Errorf("a revoked key: answered %d, and reported %v", got.Code, results)
	}
	if err := w.post(45, Post{Leases: []Lease{says("192.0.2.6", macA, "pc1")}}); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("a key that's revoked while it posts: %v", err)
	}
	w.want("what there was stays", kept, "192.0.2.5 "+macA+" pc1")
}

// losePart lets hourly cleanup discard a part after the count and before the read.
type losePart struct {
	pgx.Tx
	w *world
}

func (tx losePart) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	tx.w.exec(`DELETE FROM lease_parts`)
	return tx.Tx.Query(ctx, sql, args...)
}

func TestIntegrationAPartGoesAfterTheCount(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.sent(0, says("192.0.2.5", macA, "before"))
	p := Post{Snapshot: "next", SentAt: at(15), Part: 1, Parts: 2, Leases: []Lease{says("192.0.2.5", macA, "after")}}
	if err := w.post(15, p); err != nil {
		t.Fatal(err)
	}
	p.Part = 2
	err := pgx.BeginFunc(t.Context(), w.app, func(tx pgx.Tx) error {
		last, err := part(t.Context(), losePart{tx, w}, "acme", "one", "lan", p, &whole{all: 1}, at(16), new(time.Time))
		if last {
			t.Error("the last part would replace the whole list")
		}
		return err
	})
	if !errors.Is(err, errPost) {
		t.Fatalf("missing part: %v", err)
	}
	w.want("the previous list stays", kept, "192.0.2.5 "+macA+" before")
}

// A name that only another server remembers must survive this server's cleanup.
func TestIntegrationForgetNamesOfOneServer(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(`INSERT INTO lease_servers (org_id, server_id, name, address_space_id) VALUES ('acme', 'two', 'DHCP 2', 'lan')`)
	w.exec(`INSERT INTO lease_names (org_id, server_id, mac, name) VALUES ('acme', 'one', $1, 'old'), ('acme', 'two', $1, 'old')`, macA)
	if err := pgx.BeginFunc(t.Context(), w.app, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), `SELECT 1 FROM lease_servers WHERE org_id = 'acme' AND server_id = 'one' FOR UPDATE`); err != nil {
			return err
		}
		return ForgetNames(t.Context(), tx, "acme", "one")
	}); err != nil {
		t.Fatal(err)
	}
	w.want("the other server's name", `SELECT server_id || ' ' || name FROM lease_names`, "two old")
}

// Where a list comes from is kept once the list is taken, and since when that's so. Whoever has no key changes nothing.
func TestIntegrationWhereAListComesFrom(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	minute := 0
	h := Handler(w.app, func(string, string) func(error) { return func(error) {} }, nil, func() time.Time { return at(minute) })
	send := func(m int, token, from string, status int, parts ...int) {
		t.Helper()
		minute = m
		part, of := 1, 1
		if len(parts) > 0 {
			part, of = parts[0], parts[1]
		}
		body := fmt.Sprintf(`{"form":1,"snapshot":"list %d of %d","part":%d,"parts":%d,"sent_at":%q,"leases":[{"ip":"192.0.2.%d","mac":%q}]}`, m/15, of, part, of, at(m/15*15).Format(time.RFC3339), part, macA)
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.RemoteAddr = from
		res := httptest.NewRecorder()
		if h(res, r); res.Code != status {
			t.Fatalf("at %d: got %d, want %d", m, res.Code, status)
		}
	}
	since := func(what, want string) {
		t.Helper()
		w.want(what, `SELECT coalesce(host(sent_from) || ' ' || to_char(sent_from_since AT TIME ZONE 'UTC', 'HH24:MI'), '-') FROM lease_servers`, want)
	}
	since("at first", "-")
	send(0, KeyPrefix+"wrong", "192.0.2.99:5", http.StatusUnauthorized)
	since("a wrong key", "-")
	send(0, key, "192.0.2.53:5", http.StatusOK)
	since("a list", "192.0.2.53 "+at(0).Format("15:04"))
	send(15, key, "[::ffff:192.0.2.53]:6", http.StatusOK)
	since("the next one", "192.0.2.53 "+at(0).Format("15:04"))
	send(30, key, "192.0.2.54:5", http.StatusOK, 1, 2)
	since("only half of a list", "192.0.2.53 "+at(0).Format("15:04"))
	send(31, key, "192.0.2.54:5", http.StatusOK, 2, 2)
	since("the other half, from another address", "192.0.2.54 "+at(31).Format("15:04"))
	send(45, key, "[2001:db8::53]:5", http.StatusOK)
	since("over IPv6", "2001:db8::53 "+at(45).Format("15:04"))
	w.sent(60, says("192.0.2.4", macA, "pc"))
	since("nobody knows from where", "2001:db8::53 "+at(45).Format("15:04"))
}
