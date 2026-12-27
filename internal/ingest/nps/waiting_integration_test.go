//go:build integration

package nps

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// waits is a database with a server, and a clock that stands at noon.
type waits struct {
	*testing.T
	pool   *pgxpool.Pool
	now    time.Time
	number int64
}

func newWaits(t *testing.T) *waits {
	now := time.Now().UTC().Truncate(day).Add(12 * time.Hour)
	if now.After(time.Now()) {
		now = now.Add(-day)
	}
	return &waits{T: t, pool: setup(t), now: now}
}

func (w *waits) want(what, sql string, want ...string) {
	w.Helper()
	rows, _ := w.pool.Query(w.Context(), sql)
	if got, err := pgx.CollectRows(rows, pgx.RowTo[string]); err != nil || !slices.Equal(got, want) {
		w.Errorf("%s: got\n%q, want\n%q, %v", what, got, want, err)
	}
}

func (w *waits) exec(sql string, args ...any) {
	w.Helper()
	if _, err := w.pool.Exec(w.Context(), sql, args...); err != nil {
		w.Fatal(err)
	}
}

// on is a sign-in some minutes ago.
func (w *waits) on(mac string, ago int, change func(*Record)) Record {
	w.number++
	r := sample(w.now.Add(-time.Duration(ago) * time.Minute))
	r.Number, r.MAC, r.Policy, r.CalledStationID = w.number, mac, "Staff", "02-00-5E-00-53-10:Office"
	if change != nil {
		change(&r)
	}
	return r
}

func (w *waits) send(records ...Record) {
	w.Helper()
	if a, err := Import(w.Context(), w.pool, "one", post(w.T, records...), w.now); err != nil || a.Accepted != len(records) {
		w.Fatalf("%+v %v", a, err)
	}
}

// known has a device with a MAC address, and what has waited for it is stored.
func (w *waits) known(mac string) {
	w.Helper()
	w.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, 'a')`, mac)
	if err := Maintain(w.Context(), w.pool, w.now); err != nil {
		w.Fatal(err)
	}
}

const (
	whatWaits = `SELECT concat_ws(' ', to_char((record->>'At')::timestamptz AT TIME ZONE 'UTC', 'HH24:MI'), record->>'Account', record->>'Policy', record->>'Times', to_char((record->>'First')::timestamptz AT TIME ZONE 'UTC', 'HH24:MI'))
		FROM signin_waiting ORDER BY ticks, number`
	// An older version finds a row by the number and the time in its record.
	asBefore = `SELECT count(*)::text FROM signin_waiting WHERE (record->>'Number')::bigint = number AND round(extract(epoch FROM (record->>'At')::timestamptz) * 10000000) = ticks AND record->>'Event' = '6272'`
)

// A phone that nobody knows signs in all day. That's one row, and nothing of it is missing once the phone is known.
func TestIntegrationWaitingSignInsAddUp(t *testing.T) {
	const phone = "00:00:5e:00:53:71"
	w := newWaits(t)
	w.send(w.on(phone, 180, nil), w.on(phone, 120, nil))
	w.send(w.on(phone, 60, nil))
	w.want("three", whatWaits, `11:00 EXAMPLE\sam Staff 3 09:00`)

	// Two rows of a version from before this, which had one for each.
	for _, r := range []Record{w.on(phone, 240, nil), w.on(phone, 90, nil)} {
		w.exec(`INSERT INTO signin_waiting VALUES ('acme', 'one', $1, $2, $3, $4, $5)`, phone, w.now.Add(20*time.Hour), r.Number, ticks(r.At), r)
	}
	w.want("and two that wait by themselves", whatWaits, `08:00 EXAMPLE\sam Staff`, `10:30 EXAMPLE\sam Staff`, `11:00 EXAMPLE\sam Staff 3 09:00`)
	w.send(w.on(phone, 30, nil))
	w.want("all six", whatWaits, `11:30 EXAMPLE\sam Staff 6 08:00`)

	// Whoever says something else has a row of their own.
	lee := func(r *Record) { r.Account, r.SID = `EXAMPLE\lee`, r.SID+"5" }
	w.send(w.on(phone, 25, lee), w.on(phone, 20, func(r *Record) { r.Policy = "Students" }), w.on(phone, 13*60, nil))
	w.want("another account, another policy and the day before", whatWaits, `23:00 EXAMPLE\sam Staff`, `11:30 EXAMPLE\sam Staff 6 08:00`, `11:35 EXAMPLE\lee Staff`, `11:40 EXAMPLE\sam Students`)
	w.want("rows that a version from before this finds", asBefore, "4")

	w.known(phone)
	w.want("nothing waits", whatWaits)
	w.want("who signed in", `SELECT concat_ws(' ', to_char(first_at AT TIME ZONE 'UTC', 'HH24:MI'), to_char(last_at AT TIME ZONE 'UTC', 'HH24:MI'), account, policy, total) FROM signin_days ORDER BY last_at`,
		`23:00 23:00 EXAMPLE\sam Staff 1`, `08:00 11:30 EXAMPLE\sam Staff 6`, `11:35 11:35 EXAMPLE\lee Staff 1`, `11:40 11:40 EXAMPLE\sam Students 1`)
	w.want("the Wi-Fi", `SELECT name || ' ' || to_char(last_at AT TIME ZONE 'UTC', 'HH24:MI') FROM signin_wifi`, "Office 11:40")
	w.want("the server's count", `SELECT concat_ws(' ', stored, refused, limited_at IS NULL) FROM signin_servers WHERE server_id = 'one'`, "9 0 t")
}

// Going back to a version from before this, each row is read as one sign-in, the newest. That's all it loses.
func TestIntegrationWaitingSignInsAfterGoingBack(t *testing.T) {
	const phone = "00:00:5e:00:53:71"
	w := newWaits(t)
	w.send(w.on(phone, 180, nil), w.on(phone, 120, nil), w.on(phone, 60, nil))
	var raw []byte
	if err := w.pool.QueryRow(t.Context(), `SELECT record FROM signin_waiting`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var r Record // which is all that it knows of
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if want := w.now.Add(-time.Hour); !r.At.Equal(want) || r.Number != 3 || r.MAC != phone || r.Account != `EXAMPLE\sam` || r.total() != 1 {
		t.Errorf("it reads %+v", r)
	}
	w.want("and finds the row", asBefore, "1")
}

// If there's no room left, those that wait already are still added up, and only a new device has no place.
func TestIntegrationNoRoomToWait(t *testing.T) {
	w := newWaits(t)
	first, second := "00:00:5e:00:53:71", "00:00:5e:00:53:72"
	w.send(w.on(first, 60, nil))
	w.exec(`INSERT INTO signin_waiting SELECT 'acme', 'one', '02:00:5e:00:53:03', $1::timestamptz + interval '1 day', n, n, '{"Event": 6272}' FROM generate_series(1, $2::integer) n`, w.now, mostWaiting-1)
	w.send(w.on(first, 30, nil))
	w.want("no limit is reached", `SELECT server_id FROM signin_servers WHERE limited_at IS NOT NULL`)
	w.send(w.on(second, 20, nil), w.on(first, 10, nil))
	w.want("who waits", `SELECT concat_ws(' ', mac, record->>'Times') FROM signin_waiting WHERE mac <> '02:00:5e:00:53:03'`, first+" 3")
	w.want("a limit is reached", `SELECT server_id FROM signin_servers WHERE limited_at IS NOT NULL`, "one")
}

// Whether a device is known at once or only later, what's stored about it is the same.
func TestIntegrationWaitingLosesNothing(t *testing.T) {
	for seed := range uint64(4) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			const known, later = testMAC, "00:00:5e:00:53:71"
			w, r := newWaits(t), rand.New(rand.NewPCG(seed, 3)) //nolint:gosec // the same story each time
			for range 12 {
				var list []Record
				for range 1 + r.IntN(8) {
					ago, who, policy, wifi := r.IntN(40*60), r.IntN(3), []string{"Staff", "Students"}[r.IntN(2)], []string{"Office", "Lab"}[r.IntN(2)]
					for _, mac := range []string{known, later} {
						list = append(list, w.on(mac, ago, func(r *Record) {
							r.SID, r.Policy, r.CalledStationID = fmt.Sprintf("S-1-5-21-1-2-3-%d", 10+who), policy, "02-00-5E-00-53-10:"+wifi
							r.Account = []string{`EXAMPLE\sam`, `EXAMPLE\lee`, `EXAMPLE\PC-042$`}[who]
							r.NAS = fmt.Sprint("ap-", ago) // so that it matters which one was the last
						}))
					}
				}
				w.send(list...)
			}
			w.known(later)
			var days [2][]string
			for i, mac := range []string{known, later} {
				rows, _ := w.pool.Query(t.Context(), `SELECT concat_ws(' ', day, kind, account, policy, first_at, last_at, total, nas) FROM signin_days WHERE mac = $1::text::macaddr ORDER BY 1`, mac)
				var err error
				if days[i], err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
					t.Fatal(err)
				}
			}
			if len(days[0]) < 6 || !slices.Equal(days[0], days[1]) {
				t.Errorf("known at once:\n%q\nand later:\n%q", days[0], days[1])
			}
		})
	}
}
