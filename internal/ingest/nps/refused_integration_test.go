//go:build integration

package nps

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // only to look for what somebody might have made of a name
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
)

// refusing makes records of people who are refused.
type refusing struct {
	*testing.T
	pool   *pgxpool.Pool
	im     *Importer
	now    time.Time
	number int64
}

// secretly has the same numbers in each run of the tests.
func secretly(pool *pgxpool.Pool) *Importer {
	im := NewImporter(pool)
	im.secret = []byte("a secret of the tests")
	return im
}

// refusingOn begins at noon, so that what happens in the hours before is all on one day in UTC, by which refusals are counted. Otherwise it depends
// on when the test runs.
func refusingOn(t *testing.T) *refusing { return refusingAt(t, 12*time.Hour) }

// refusingAt begins when it was last that late, in UTC.
func refusingAt(t *testing.T, clock time.Duration) *refusing {
	now := time.Now().UTC().Truncate(day).Add(clock)
	if now.After(time.Now()) {
		now = now.Add(-day)
	}
	return &refusing{T: t, pool: setup(t), im: secretly(nil), now: now, number: 1000}
}

func (y *refusing) record(typed, mac string, reason int, ago time.Duration) Record {
	y.number++
	return Record{Event: 6273, Number: y.number, At: y.now.Add(-ago), MAC: mac, Port: "Wi-Fi", NAS: "ap-lobby", NASAddress: "192.0.2.1", CalledStationID: "02-00-5E-00-53-10:Staff",
		Name: typed, Account: `EXAMPLE\` + typed, SID: "S-1-0-0", Provider: "Windows", Reason: reason}
}

func (y *refusing) send(records ...Record) {
	y.Helper()
	im := secretly(y.pool) // nobody remembers a name from the post before
	for some := range slices.Chunk(records, 100) {
		p := post(y.T, some...)
		p.Oldest = y.now.Add(-day)
		if a, err := im.Import(y.Context(), "one", p, y.now); err != nil || a.Accepted != len(some) {
			y.Fatalf("%+v %v", a, err)
		}
	}
}

func (y *refusing) exec(sql string, args ...any) {
	y.Helper()
	if _, err := y.pool.Exec(y.Context(), sql, args...); err != nil {
		y.Fatal(err)
	}
}

func (y *refusing) want(what, sql string, want ...string) {
	y.Helper()
	rows, _ := y.pool.Query(y.Context(), sql)
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || !slices.Equal(got, want) {
		y.Errorf("%s: %q, want %q (%v)", what, got, want, err)
	}
}

const refusalRows = `SELECT concat_ws(' ', mac, kind, nullif(account, ''), reason, nullif(code, 0), nas, wifi, total) FROM signin_refusals ORDER BY 1`

func TestIntegrationRefusedSignIns(t *testing.T) {
	y := refusingOn(t)
	in := sample(y.now.Add(-time.Hour))
	if _, err := Import(t.Context(), y.pool, "one", post(t, in), y.now); err != nil {
		t.Fatal(err)
	}
	const stranger = "02:00:5e:00:53:77"
	again := y.record("sam", testMAC, 16, time.Minute)
	resolved := y.record("kim", stranger, 33, time.Minute)
	resolved.SID = "S-1-5-21-1-2-3-9"
	laptop := y.record("", testMAC, 48, time.Minute)
	laptop.Host, laptop.Account = "host/PC-042.example.net", ""
	odd := y.record("Correct-Horse-7", stranger, 23, time.Minute)
	records := []Record{y.record("sam", testMAC, 16, 2*time.Minute), again, resolved, laptop, odd, y.record("Correct-Horse-7", stranger, 16, time.Minute)}
	y.send(records...)
	y.send(records...) // the server didn't hear the answer
	want := []string{
		testMAC + ` computer PC-042 no policy fits ap-lobby Staff 1`, testMAC + ` person EXAMPLE\sam wrong password ap-lobby Staff 2`,
		stranger + ` person EXAMPLE\kim password expired ap-lobby Staff 1`, stranger + ` unknown other 23 ap-lobby Staff 1`, stranger + ` unknown wrong password ap-lobby Staff 1`,
	}
	y.want("what's stored", refusalRows, want...)
	// That a computer gives a name is still a hint. Nothing else of this says who has a device, and nothing waits for one.
	y.want("the hint", `SELECT concat_ws(' ', kind, account, total) FROM signin_days ORDER BY 1`, "hint PC-042 1", `person EXAMPLE\sam 1`)
	y.want("what waits", `SELECT record::text FROM signin_waiting`)

	// Somebody who gets in now doesn't become whoever it was before.
	later := sample(y.now)
	later.Number, later.Account, later.SID, later.MAC = 5, `EXAMPLE\lee`, "S-1-5-21-1-2-3-5", stranger
	y.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1, 'b')`, stranger)
	y.send(later)
	y.want("after they got in", refusalRows, want...)

	// The search index looks at a device when there's something new, and not each time.
	index := `SELECT count(*)::text FROM outbox WHERE subject LIKE 'idx.%.a'`
	y.want("in the index", index, "1")
	y.send(y.record("sam", testMAC, 16, 0)) // at noon, and the ones before were in the hour before that
	y.want("the same in the next hour", index, "2")
	y.send(y.record("sam", testMAC, 16, 0))
	y.want("the same again", index, "2")
	y.send(y.record("sam", testMAC, 36, 0))
	var n int
	if err := y.pool.QueryRow(t.Context(), `SELECT version FROM devices WHERE device_id = 'a'`).Scan(&n); err != nil || n < 3 {
		t.Errorf("another reason leaves the device at version %d: %v", n, err)
	}

	// After 90 days it goes, and the index hears of it.
	y.exec(`UPDATE signin_refusals SET day = day - 91; DELETE FROM outbox`)
	if err := Maintain(t.Context(), y.pool, y.now); err != nil {
		t.Fatal(err)
	}
	y.want("after 91 days", refusalRows)
	y.want("the index after that", `SELECT subject FROM outbox ORDER BY 1`, "idx.acme.a", "idx.acme.b")
	y.send(y.record("sam", testMAC, 16, 0))
	y.exec(`DELETE FROM signin_servers`)
	y.want("without the server", refusalRows)
}

// What somebody typed can be their password. So it's looked for everywhere: in each table, as it is and as what one could make of it, in the log and in
// the answer.
func TestIntegrationNobodyKeepsWhatWasTyped(t *testing.T) {
	database := dbtest.New(t)
	ctx, pool := t.Context(), database.App
	now := time.Now().UTC()
	if _, err := pool.Exec(ctx, `INSERT INTO organizations (org_id, name) VALUES ('acme', 'Example');
		INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'one', 'One', '`+Hash("nps_example")+`');
		INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'a', 1, 'mac', 'active', now(), false, now(), now(), now());
		INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '`+testMAC+`', 'a')`); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	handler := Handler(NewImporter(pool), func(string, string) func(error) { return func(error) {} }, slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})))
	send := func(records ...any) string {
		t.Helper()
		body, err := json.Marshal(map[string]any{"Oldest": now.Add(-time.Hour), "Records": records})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequestWithContext(ctx, "POST", "/", bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer nps_example")
		w := httptest.NewRecorder()
		handler(w, r)
		return w.Body.String()
	}
	// Sam is known. What only begins like their name is somebody else's, or a password.
	send(map[string]any{"Event": 6272, "Number": 400, "At": now, "MAC": testMAC, "Port": "Wi-Fi", "Account": `EXAMPLE\sam`, "SID": "S-1-5-21-1-2-3-4", "Provider": "Windows"})
	// Twelve on one device, so that somebody is told, on a device that's known, on one that isn't, and in each field and form where a server could have them.
	var typed []string
	var answers strings.Builder
	for i := range 12 {
		word := fmt.Sprintf("Correct-Horse-%d-Battery", i)
		typed = append(typed, word)
		mac := testMAC
		if i%3 == 2 {
			mac = "02:00:5e:00:53:88"
		}
		name, account := word, `EXAMPLE\`+word
		if i%4 == 1 {
			name, account = word+"@example.net", word+"@example.net"
		}
		record := map[string]any{"Event": 6273, "Number": i + 1, "At": now, "MAC": mac, "Port": "Wi-Fi", "NAS": "ap-lobby", "NASAddress": "192.0.2.1", "Name": name, "Account": account, "SID": "S-1-0-0", "Reason": 16}
		broken := map[string]any{"Event": 6273, "Number": 100 + i, "At": now, "MAC": "nothing", "Port": "Wi-Fi", "Name": name, "Account": account}
		answers.WriteString(send(record, broken))
	}
	// The same on one device within the hour, for the alert.
	for i := range 40 {
		word := fmt.Sprintf("Battery-Staple-%d", i)
		typed = append(typed, word)
		answers.WriteString(send(map[string]any{"Event": 6273, "Number": 200 + i, "At": now, "MAC": testMAC, "Port": "Wi-Fi", "Name": word, "Account": `EXAMPLE\` + word, "Reason": 8}))
	}
	for i, one := range []struct {
		word   string
		reason int
	}{{"sam@mail.example", 8}, {"Sam@2026!", 16}} {
		typed = append(typed, one.word)
		answers.WriteString(send(map[string]any{"Event": 6273, "Number": 410 + i, "At": now, "MAC": testMAC, "Port": "Wi-Fi", "Name": one.word, "Account": `EXAMPLE\` + one.word, "SID": "S-1-0-0", "Reason": one.reason}))
	}
	// These wait for their device as whole records. No script sends a name with them, but nothing here may count on that.
	for i, record := range []map[string]any{
		{"Event": 6273, "Host": "host/PC-042.example.net", "Reason": 48},
		{"Event": 6272, "Account": `EXAMPLE\sam`, "SID": "S-1-5-21-1-2-3-4", "Provider": "Windows"},
	} {
		word := fmt.Sprintf("Staple-Correct-%d", i)
		typed = append(typed, word)
		maps.Copy(record, map[string]any{"Number": 300 + i, "At": now, "MAC": "02:00:5e:00:53:99", "Port": "Wi-Fi", "Name": word})
		answers.WriteString(send(record))
	}
	var waiting int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM signin_waiting`).Scan(&waiting); err != nil || waiting != 2 {
		t.Fatalf("%d records wait for a device: %v", waiting, err)
	}
	if err := Maintain(ctx, pool, now); err != nil {
		t.Fatal(err)
	}
	var stored, told int
	if err := pool.QueryRow(ctx, `SELECT (SELECT sum(total) FROM signin_refusals), (SELECT count(*) FROM events WHERE type = 'signin.guessing')`).Scan(&stored, &told); err != nil || stored != 55 || told != 1 {
		t.Fatalf("%d refusals, and people were told %d times: %v", stored, told, err)
	}
	var sams int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM signin_refusals WHERE kind = 'person'`).Scan(&sams); err != nil || sams != 0 {
		t.Errorf("%d refusals are somebody's who has nothing to do with them: %v", sams, err)
	}
	pool.Close()
	answers.WriteString(send(map[string]any{"Event": 6273, "Number": 900, "At": now, "MAC": testMAC, "Port": "Wi-Fi", "Name": typed[0], "Reason": 16})) // the database is gone

	var forms []string
	for _, word := range typed {
		for _, w := range []string{word, strings.ToLower(word)} {
			sum, short := sha256.Sum256([]byte(w)), md5.Sum([]byte(w)) //nolint:gosec // see above
			forms = append(forms, w, hex.EncodeToString([]byte(w)), base64.StdEncoding.EncodeToString([]byte(w)), hex.EncodeToString(sum[:]), hex.EncodeToString(short[:]))
		}
	}
	for _, form := range forms {
		if strings.Contains(log.String(), form) || strings.Contains(answers.String(), form) {
			t.Errorf("the log or an answer has %q", form)
		}
	}
	owner := database.Owner(t)
	rows, _ := owner.Query(ctx, `SELECT relname::text FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p') AND NOT relispartition ORDER BY 1`)
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(tables) < 50 {
		t.Fatalf("%d tables: %v", len(tables), err)
	}
	for _, table := range tables {
		var n int
		if err := owner.QueryRow(ctx, `SELECT count(*) FROM `+pgx.Identifier{table}.Sanitize()+` t WHERE EXISTS (SELECT 1 FROM unnest($1::text[]) f WHERE position(f IN t::text) > 0)`, forms).Scan(&n); err != nil {
			t.Fatal(table, err)
		}
		if n > 0 {
			t.Errorf("%d rows of %s have what somebody typed", n, table)
		}
	}
	// It would be found if it were there.
	if _, err := owner.Exec(ctx, `UPDATE signin_refusals SET nas = $1`, typed[3]); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM signin_refusals t WHERE position($1 IN t::text) > 0`, typed[3]).Scan(&n); err != nil || n == 0 {
		t.Errorf("a name in a table isn't found: %v", err)
	}
}

func (y *refusing) told() (all []*eventsv1.SigninGuessing) {
	y.Helper()
	rows, _ := y.pool.Query(y.Context(), `SELECT event FROM events WHERE type = 'signin.guessing' ORDER BY event_id`)
	raws, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		y.Fatal(err)
	}
	for _, raw := range raws {
		ev := &eventsv1.Event{}
		if err := proto.Unmarshal(raw, ev); err != nil {
			y.Fatal(err)
		}
		all = append(all, ev.GetSigninGuessing())
	}
	return all
}

func macOf(i int) string { return fmt.Sprintf("02:00:5e:01:%02x:%02x", i/256, i%256) }

// tablets have been let in with one account three days ago, or only one of them, and it's a known name. Nobody knows ten of them, ten are visitors',
// and ten have an address that another device has too: nothing else is stored of their sign-ins.
func (y *refusing) tablets(all bool) {
	y.Helper()
	y.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen, visitor_since)
		SELECT 'acme', 'tablet' || n, 1, 'mac', 'active', now(), false, now(), now(), now(), CASE WHEN n < 20 THEN now() END FROM generate_series(10, 49) n`)
	for i := 10; i < 20; i++ {
		y.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1, $2)`, macOf(i), fmt.Sprintf("tablet%d", i))
	}
	for i := 20; i < 30; i++ {
		y.exec(`INSERT INTO device_macs (org_id, mac, device_id, address_space_id) VALUES ('acme', $1, $2, 'lan'), ('acme', $1, $3, 'lab')`, macOf(i), fmt.Sprintf("tablet%d", i), fmt.Sprintf("tablet%d", i+20))
	}
	today := y.now
	y.now = today.Add(-3 * day)
	var in []Record
	for i := range 30 {
		r := y.record("", macOf(i), 0, time.Minute)
		if r.Event, r.Account, r.SID = 6272, `EXAMPLE\classroom`, "S-1-5-21-1-2-3-50"; !all {
			r.MAC = testMAC
		}
		in = append(in, r)
	}
	y.send(in...)
	y.now = today
	if err := Maintain(y.Context(), y.pool, y.now); err != nil {
		y.Fatal(err)
	}
	y.want("what still waits", `SELECT mac::text FROM signin_waiting`)
}

func (y *refusing) refuseTablets(n int) {
	y.Helper()
	var all []Record
	for i := range n {
		all = append(all, y.record("classroom", macOf(i), 16, time.Minute))
	}
	y.send(all...)
	y.want("whose name it is", `SELECT concat_ws(' ', kind, account, count(*)) FROM signin_refusals GROUP BY kind, account`, fmt.Sprintf(`person EXAMPLE\classroom %d`, n))
}

// Nobody is told of what happens every day, and somebody who guesses is told of once.
func TestIntegrationSomebodyGuesses(t *testing.T) {
	for _, c := range []struct {
		what string
		do   func(y *refusing)
		want string
	}{
		{"a laptop at its login screen, all day", func(y *refusing) {
			var all []Record
			for i := range 200 {
				r := y.record("", testMAC, 16, time.Duration(i)*2*time.Minute)
				r.Host = "host/PC-042.example.net"
				all = append(all, r)
			}
			y.send(all...)
		}, ""},
		{"a phone with an old password, all night", func(y *refusing) {
			var all []Record
			for i := range 600 {
				all = append(all, y.record([]string{"sam", `EXAMPLE\sam`, "sam@example.net"}[i%3], testMAC, 16, time.Duration(i)*time.Minute))
			}
			y.send(all...)
		}, ""},
		{"a class after its passwords were changed", func(y *refusing) {
			var all []Record
			for i := range 30 {
				for n := range 10 {
					all = append(all, y.record(fmt.Sprintf("student%d", i), macOf(i), 16, time.Duration(n)*time.Minute))
				}
			}
			y.send(all...)
		}, ""},
		{"thirty tablets with one account whose password was changed", func(y *refusing) { y.tablets(true); y.refuseTablets(30) }, ""},
		{"new tablets with an account that isn't a person's", func(y *refusing) {
			y.tablets(false)
			y.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'admin', 'admin', 'admin', '$argon2id$')`)
			y.exec(`INSERT INTO signin_accounts (org_id, identity_key, account, person, set_by, set_at) VALUES ('acme', 'S-1-5-21-1-2-3-50', 'EXAMPLE\classroom', false, 'admin', now())`)
			y.refuseTablets(30)
		}, ""},
		{"new tablets with an account that nobody has said anything about", func(y *refusing) { y.tablets(false); y.refuseTablets(12) }, `person EXAMPLE\classroom 12`},
		{"exactly ten names", func(y *refusing) {
			var all []Record
			for i := range 10 {
				all = append(all, y.record(fmt.Sprintf("word%d", i), testMAC, 16, time.Duration(i)*5*time.Minute))
			}
			y.send(all...)
		}, "device 10"},
		{"two servers whose records don't come in order", func(y *refusing) {
			for _, c := range []struct {
				server string
				ago    time.Duration
			}{{"one", 10 * time.Minute}, {"two", 40 * time.Minute}} {
				var all []Record
				for i := range 5 {
					all = append(all, y.record(fmt.Sprintf("%s%d", c.server, i), testMAC, 16, c.ago))
				}
				if _, err := y.im.importOn(y.Context(), y.pool, c.server, post(y.T, all...), y.now); err != nil {
					y.Fatal(err)
				}
			}
		}, "device 10"},
		{"a domain controller that's gone", func(y *refusing) {
			var all []Record
			for i := range 40 {
				all = append(all, y.record(fmt.Sprintf("student%d", i), testMAC, 5, time.Minute))
			}
			y.send(all...)
		}, ""},
		{"many names in a whole day", func(y *refusing) {
			var all []Record
			for i := range 60 {
				all = append(all, y.record(fmt.Sprintf("student%d", i), testMAC, 16, time.Duration(i)*15*time.Minute))
			}
			y.send(all...)
		}, ""},
		{"many names on one device, by two servers", func(y *refusing) {
			for i := range 25 {
				r := y.record(fmt.Sprintf("word%d", i), testMAC, []int{16, 8}[i%2], time.Duration(25-i)*time.Minute)
				if _, err := y.im.importOn(y.Context(), y.pool, []string{"one", "two"}[i%2], post(y.T, r), y.now); err != nil {
					y.Fatal(err)
				}
			}
			y.send(y.record("another", testMAC, 16, 0)) // and goes on
		}, "device 10"},
		{"one name on many devices", func(y *refusing) {
			y.exec(`INSERT INTO signin_seen (org_id, server_id, mac, kind, identity_key, account, first_at, last_at, whole, policies)
				VALUES ('acme', 'one', $1, 'person', 'S-1-5-21-1-2-3-4', 'EXAMPLE\sam', now(), now(), true, '{}')`, testMAC)
			y.send(y.record("sam", testMAC, 16, time.Minute)) // their own
			for i := range 9 {
				y.send(y.record("sam", macOf(i), 16, time.Minute))
			}
			if told := y.told(); len(told) != 0 {
				y.Errorf("told after nine: %v", told)
			}
			y.send(y.record("sam", macOf(9), 36, 0), y.record("sam", macOf(10), 16, 0))
		}, `person EXAMPLE\sam 11`},
	} {
		t.Run(c.what, func(t *testing.T) {
			y := refusingOn(t)
			c.do(y)
			var got []string
			for _, g := range y.told() {
				if g.GetAccount() != "" {
					got = append(got, fmt.Sprintf("person %s %d", g.GetAccount(), g.GetDevices()))
				} else {
					got = append(got, fmt.Sprintf("device %d", g.GetNames()))
				}
			}
			if strings.Join(got, ", ") != c.want {
				t.Errorf("told %q, want %q", got, c.want)
			}
		})
	}
}

// Somebody who makes up names, and addresses as well, fills nothing.
func TestIntegrationManyMadeUpNames(t *testing.T) {
	y := refusingOn(t)
	y.exec(`INSERT INTO signin_refused_days VALUES ('acme', 'one', $1, 'unknown', 1998, 0)`, y.now.Format(time.DateOnly))
	var all []Record
	for i := range 100 {
		all = append(all, y.record(fmt.Sprintf("word%d", i), macOf(i), 7, 0))
	}
	y.send(all...)
	budget := `SELECT concat_ws(' ', kind, rows, counted) FROM signin_refused_days ORDER BY 1`
	y.want("rows", `SELECT count(*)::text FROM signin_refusals`, "2")
	y.want("receipts, which take room as well", `SELECT count(*)::text FROM signin_receipts`, "2")
	y.want("the budget", budget, "unknown 2000 98")
	// People still have room, and so has a row that's there.
	y.exec(`INSERT INTO signin_seen (org_id, server_id, mac, kind, identity_key, account, first_at, last_at, whole, policies)
		VALUES ('acme', 'one', $1, 'person', 'S-1-5-21-1-2-3-4', 'EXAMPLE\sam', now(), now(), true, '{}')`, testMAC)
	y.send(y.record("sam", testMAC, 16, 0), y.record("word", macOf(0), 7, 0))
	y.want("the budget with a person", budget, "person 1 0", "unknown 2000 98")

	// One device doesn't use up what the others need, whatever it does.
	all = nil
	for i := range 250 {
		r := y.record("", macOf(500), 48, 0)
		r.SID, r.Account = fmt.Sprintf("S-1-5-21-1-2-3-%d", 1000+i), fmt.Sprintf(`EXAMPLE\student%d`, i)
		all = append(all, r)
	}
	y.send(all...)
	y.want("the budget after one device with many people", budget, "person 201 50", "unknown 2000 98")

	// What comes too fast is counted as well, so that the page can say it.
	y.exec(`INSERT INTO signin_posts VALUES ('acme', 'one', $1, 1, 5000)`, y.now.Add(time.Millisecond))
	if a, err := secretly(y.pool).Import(t.Context(), "one", post(t, y.record("word", macOf(0), 7, 0), y.record("sam", testMAC, 16, 0)), y.now); err != nil || a.Refused != 2 {
		t.Errorf("more than 5,000 a minute: %+v %v", a, err)
	}
	y.want("the budget after that", budget, "person 201 51", "unknown 2000 99")
	y.want("no sign-in is missing because of any of them", `SELECT server_id FROM signin_servers WHERE limited_at IS NOT NULL`)
	y.exec(`DELETE FROM signin_posts`)

	// A phone that's carried around all day is at five places, and then elsewhere.
	all = nil
	for i := range 12 {
		r := y.record("sam", testMAC, 33, 0)
		r.NAS = fmt.Sprintf("ap-%02d", i)
		all = append(all, r)
	}
	y.send(all...)
	y.want("places", `SELECT concat_ws(' ', nullif(nas, ''), total) FROM signin_refusals WHERE reason = 'password expired' ORDER BY nas <> '' DESC, 1`, "ap-00 1", "ap-01 1", "ap-02 1", "ap-03 1", "ap-04 1", "7")
}

// Some phones with old passwords try all day, sixty thousand times. Whoever comes after them still gets through, and so does an attack, also from one
// of these phones.
func TestIntegrationSomebodyNewAfterManyRepeats(t *testing.T) {
	y := refusingOn(t)
	const phones, minutes, aMinute = 40, 12, 5000
	for range minutes {
		var all []Record
		for i := range aMinute {
			all = append(all, y.record(fmt.Sprintf("old%d", i%phones), macOf(i%phones), 16, 0))
		}
		y.send(all...)
		y.now = y.now.Add(time.Minute)
	}
	y.want("each repeat counts", `SELECT sum(total)::text FROM signin_refusals`, fmt.Sprint(minutes*aMinute))
	y.want("nothing was too much", `SELECT concat_ws(' ', kind, counted) FROM signin_refused_days GROUP BY kind, counted`, "unknown 0")
	y.want("no limit was reached", `SELECT server_id FROM signin_servers WHERE limited_at IS NOT NULL`)
	var receipts int
	if err := y.pool.QueryRow(t.Context(), `SELECT count(*) FROM signin_receipts`).Scan(&receipts); err != nil || receipts > phones*(2*oneByOne+100) { // it can be midnight in between
		t.Errorf("%d receipts: %v", receipts, err)
	}
	if told := y.told(); len(told) != 0 {
		t.Errorf("people were told %v", told)
	}

	kim := y.record("kim", macOf(100), 33, 0)
	kim.SID = "S-1-5-21-1-2-3-9"
	y.send(kim)
	y.want("somebody new", `SELECT account FROM signin_refusals WHERE kind = 'person'`, `EXAMPLE\kim`)
	guess := func(mac string) {
		var all []Record
		for i := range 12 {
			all = append(all, y.record(fmt.Sprintf("word%d", i), mac, 16, 0))
		}
		y.send(all...)
	}
	guess(macOf(101))
	guess(macOf(0)) // one of the phones
	// There's no row left for people, and that somebody tries Kim's name on many devices still shows.
	y.exec(`UPDATE signin_refused_days SET rows = 5000 WHERE kind = 'person'`)
	y.exec(`INSERT INTO signin_refused_days VALUES ('acme', 'one', $1, 'person', 5000, 0) ON CONFLICT DO NOTHING`, y.now.Format(time.DateOnly))
	var all []Record
	for i := range 12 {
		r := y.record("kim", macOf(200+i), 16, 0)
		r.SID = "S-1-5-21-1-2-3-9"
		all = append(all, r)
	}
	y.send(all...)
	var got []string
	for _, g := range y.told() {
		got = append(got, fmt.Sprintf("%s %x %d %d", g.GetAccount(), g.GetMac(), g.GetNames(), g.GetDevices()))
	}
	slices.Sort(got)
	if len(got) != 3 || !strings.HasPrefix(got[0], " 02005e010000 1") || got[1] != " 02005e010065 12 0" || got[2] != `EXAMPLE\kim  0 12` {
		t.Errorf("people were told %q", got)
	}
}

// An ordinary day at an organization whose laptops nobody lets in as computers: each tries all day, wherever it's carried, always for the same reason.
func TestIntegrationLaptopsRefusedAllDay(t *testing.T) {
	y := refusingOn(t)
	const laptops, times = 90, 27
	var all []Record
	for i := range laptops {
		y.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1, 'b')`, macOf(i))
	}
	for n := range times {
		for i := range laptops {
			r := y.record("", macOf(i), []int{48, 65}[i%2], time.Duration(n)*50*time.Minute)
			r.Host, r.Account, r.SID, r.NAS = fmt.Sprintf("host/PC-%03d.example.net", i), "", "", fmt.Sprintf("ap-%02d", (i+n)%12)
			all = append(all, r)
		}
	}
	y.send(all...)
	y.want("counted up", `SELECT concat_ws(' ', count(DISTINCT mac), sum(total), max(places)) FROM (SELECT mac, total, count(*) OVER (PARTITION BY day, mac) AS places FROM signin_refusals) x`,
		fmt.Sprintf("%d %d %d", laptops, laptops*times, placesADay+1))
	y.want("nothing was too much", `SELECT concat_ws(' ', kind, counted) FROM signin_refused_days`, "computer 0")
	y.want("no limit was reached", `SELECT server_id FROM signin_servers WHERE limited_at IS NOT NULL`)
	y.want("the index has nothing to do", `SELECT subject FROM outbox`)
	if told := y.told(); len(told) != 0 {
		t.Errorf("people were told %v", told)
	}
}

// Which policy it was helps whoever has to put it right. It's the last one's, also if an older record arrives later.
func TestIntegrationRefusedByAPolicy(t *testing.T) {
	y := refusingOn(t)
	try := func(policy string, ago time.Duration) Record {
		r := y.record("", testMAC, 65, ago)
		r.Host, r.Account, r.SID, r.Policy = "host/PC-042.example.net", "", "", policy
		return r
	}
	const stored = `SELECT concat_ws(' ', total, '"' || policy || '"') FROM signin_refusals WHERE kind = 'computer'`
	y.send(try("Staff on Wi-Fi", 9*time.Minute))
	y.want("by a policy", stored, `1 "Staff on Wi-Fi"`)
	y.send(try("Everybody else", 5*time.Minute), try("Staff on Wi-Fi", 7*time.Minute))
	y.want("by another one since", stored, `3 "Everybody else"`)
	y.send(try("Staff on Wi-Fi", 8*time.Minute))
	y.want("a late record", stored, `4 "Everybody else"`)
	y.send(try("-", 4*time.Minute))
	y.want("none fits", stored, `5 ""`)
	y.send(try(strings.Repeat("a", 200), 3*time.Minute))
	y.want("a very long name", stored, `6 "(other)"`)

	person := y.record("kim", testMAC, 66, time.Minute)
	person.SID, person.Policy = "S-1-5-21-1-2-3-9", "Staff on Wi-Fi"
	y.send(person)
	y.want("a person", `SELECT policy FROM signin_refusals WHERE kind = 'person'`, "Staff on Wi-Fi")
	unknown := try("Staff on Wi-Fi", time.Minute)
	unknown.MAC = macOf(7)
	y.send(unknown)
	y.want("what waits says nothing of it", `SELECT DISTINCT record->>'Policy' FROM signin_waiting`, "")
}

// Many laptops that nobody knows are refused all day. Each waits once, with the last name that it gave, and nobody hears of a limit: the list has all of
// them, whether they wait or not. People's sign-ins wait beside them as before.
func TestIntegrationSignInsOfLaptopsThatNobodyKnows(t *testing.T) {
	const laptops, times = mostUnknown + 100, 3
	for name, tt := range map[string]struct {
		clock time.Duration
		days  []string // how many laptops the list has on each, and how many tries
	}{
		"at noon": {12 * time.Hour, []string{fmt.Sprintf("%d %d", laptops, laptops*times)}},
		// They have tried for 55 minutes. A day has its own line for each, and no try is in two of them.
		"ten minutes after midnight": {10 * time.Minute, []string{fmt.Sprintf("%d %d", laptops, laptops*times-600), "600 600"}},
	} {
		t.Run(name, func(t *testing.T) { laptopsThatNobodyKnows(t, tt.clock, laptops, times, tt.days) })
	}
}

func laptopsThatNobodyKnows(t *testing.T, clock time.Duration, laptops, times int, days []string) {
	y := refusingAt(t, clock)
	in := y.record("", macOf(0), 0, time.Hour)
	in.Event, in.Account, in.SID = 6272, `EXAMPLE\sam`, "S-1-5-21-1-2-3-4"
	y.send(in)
	try := func(i int, name string, ago time.Duration) Record {
		r := y.record("", macOf(i), 48, ago)
		r.Host, r.Account, r.SID = "host/"+name+".example.net", "", ""
		return r
	}
	var all []Record
	for n := range times {
		for i := range laptops {
			all = append(all, try(i, fmt.Sprintf("PC-%04d-%d", i, n), time.Duration((times-n)*laptops-i)*time.Second))
		}
	}
	y.send(all...)
	y.want("each waits once, the last ones", `SELECT concat_ws(' ', count(*), count(DISTINCT mac), min(record->>'Account'), max(record->>'Account')) FROM signin_waiting WHERE record->>'Event' = '6273'`,
		fmt.Sprintf("%d %d PC-0100-2 PC-%04d-2", mostUnknown, mostUnknown, laptops-1))
	y.want("and so does somebody", `SELECT record->>'Account' FROM signin_waiting WHERE record->>'Event' = '6272'`, `EXAMPLE\sam`)
	y.want("no limit was reached", `SELECT server_id FROM signin_servers WHERE limited_at IS NOT NULL`)
	y.want("nothing was turned down", `SELECT refused::text FROM signin_servers WHERE server_id = 'one'`, "0")
	y.want("the list has them all", `SELECT concat_ws(' ', count(*), sum(total)) FROM signin_refusals GROUP BY day ORDER BY day`, days...)

	// One that arrives late doesn't take the place of a newer one, and once a device is known, it has the name.
	y.send(try(500, "PC-OLD", 5*time.Hour))
	y.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1, 'b')`, macOf(500))
	if err := Maintain(t.Context(), y.pool, y.now); err != nil {
		t.Fatal(err)
	}
	y.want("the name of one that's known now", `SELECT account FROM signin_days WHERE kind = 'hint'`, "PC-0500-2")
}

// NPS writes one account in two ways, by the reason. It's one person all the same.
func TestIntegrationOnePersonInTwoForms(t *testing.T) {
	y := refusingOn(t)
	kim := func(reason int, account string, ago time.Duration) Record {
		r := y.record("kim", testMAC, reason, ago)
		r.SID, r.Account = "S-1-5-21-1-2-3-9", account
		return r
	}
	names := `SELECT DISTINCT identity_key || ' ' || account FROM signin_refusals`
	y.send(kim(48, `EXAMPLE\kim`, 3*time.Minute))
	y.send(kim(65, "example.net/People/Kim Example", 2*time.Minute))
	y.want("refused in both forms", names, `S-1-5-21-1-2-3-9 EXAMPLE\kim`)
}

// A deleted device leaves nothing, also of what arrives only after that.
func TestIntegrationRefusalsOfDeletedDevices(t *testing.T) {
	y := refusingOn(t)
	y.exec(`INSERT INTO deletion_settings (org_id, by_hand, set_at) VALUES ('acme', true, now())`)
	y.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'admin', 'admin', 'admin', '$argon2id$')`)
	remove := func(id string) {
		t.Helper()
		if err := pgx.BeginFunc(t.Context(), y.pool, func(tx pgx.Tx) error {
			if why, err := deletion.Delete(t.Context(), tx, deletion.Order{Org: "acme", Device: id, How: deletion.ByHand, By: "admin"}); err != nil || why != "" {
				return fmt.Errorf("%q %w", why, err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	y.send(y.record("word", testMAC, 16, time.Hour))
	remove("a")
	y.want("deleted", refusalRows)
	y.now = time.Now().UTC().Add(time.Minute)
	y.send(y.record("word", testMAC, 16, 2*time.Hour))
	y.want("one from before", refusalRows)
	y.send(y.record("word", testMAC, 16, 0))
	y.want("one from after", refusalRows, testMAC+" unknown wrong password ap-lobby Staff 1")
	// The same address is a device's again. What it did before is still nobody's business.
	y.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'again', 1, 'mac', 'active', now(), false, now(), now(), now())`)
	y.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1, 'again')`, testMAC)
	in := y.record("", testMAC, 0, 3*time.Hour)
	in.Event, in.Account, in.SID = 6272, `EXAMPLE\sam`, "S-1-5-21-1-2-3-4"
	y.send(y.record("word", testMAC, 16, 2*time.Hour), in)
	y.want("one from before, found again", refusalRows, testMAC+" unknown wrong password ap-lobby Staff 1")
	y.want("a sign-in from before", `SELECT account FROM signin_let_in`)

	// Somebody guessed on a device that nobody knew. If it's known one day, and deleted, the event forgets its address.
	const stranger = "02:00:5e:00:53:77"
	var all []Record
	for i := range 30 {
		all = append(all, y.record(fmt.Sprintf("word%d", i), stranger, 8, 0))
	}
	y.send(all...)
	about := `SELECT encode(event, 'hex') LIKE '%02005e005377%' FROM events WHERE type = 'signin.guessing'`
	var there bool
	if err := y.pool.QueryRow(t.Context(), about).Scan(&there); err != nil || !there {
		t.Fatalf("the event has the address: %v, %v", there, err)
	}
	y.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1, 'b')`, stranger)
	remove("b")
	if err := y.pool.QueryRow(t.Context(), about).Scan(&there); err != nil || there {
		t.Errorf("after deleting it, the event still has the address: %v, %v", there, err)
	}
	if told := y.told(); len(told) != 1 || told[0].GetNames() < guessedNames {
		t.Errorf("the event says %v", told)
	}
}

// importOn is Import with another pool, for an Importer that has none.
func (n *Importer) importOn(ctx context.Context, pool *pgxpool.Pool, hash string, p Post, now time.Time) (Answer, error) {
	return secretly(pool).Import(ctx, hash, p, now)
}
