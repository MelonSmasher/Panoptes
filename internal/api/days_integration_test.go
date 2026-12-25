//go:build integration

package api

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/trends"
)

// days writes out the last days of a device, oldest first: S for seen, n for not, and ? for nobody knows.
func (b *browser) days(id string, last int) string {
	b.f.t.Helper()
	got := call(b.f.t, b.devices().GetDeviceDays, &apiv1.GetDeviceDaysRequest{DeviceId: id})
	if want := (trends.DayOf(b.f.clock.now()) - deviceDays + 1).String(); got.GetFrom() != want || len(got.GetDays()) != deviceDays {
		b.f.t.Errorf("there are %d days from %s, want %d from %s", len(got.GetDays()), got.GetFrom(), deviceDays, want)
	}
	var out strings.Builder
	for _, d := range got.GetDays()[max(0, len(got.GetDays())-last):] {
		out.WriteString(map[apiv1.DayState]string{apiv1.DayState_DAY_STATE_SEEN: "S", apiv1.DayState_DAY_STATE_NOT_SEEN: "n", apiv1.DayState_DAY_STATE_UNKNOWN: "?"}[d])
	}
	return out.String()
}

// watches has an eye enrolled since a day, and heard until now.
func (f *fixture) watches(eye string, ago int) {
	f.t.Helper()
	f.exec(`INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at) VALUES ('acme', $1, 'U' || rpad(upper($1), 55, 'A'), 'X' || rpad(upper($1), 55, 'A'), $2)`, eye, noon.AddDate(0, 0, -ago))
	f.exec(`INSERT INTO eye_reception (org_id, eye_id, last_received, heard_since, heard_until) VALUES ('acme', $1, $2, $2, $2)`, eye, noon)
}

func (f *fixture) seenOn(id string, ago ...int) {
	f.t.Helper()
	for _, n := range ago {
		f.exec(`INSERT INTO device_days (org_id, day, device_id) VALUES ('acme', $1::date, $2) ON CONFLICT DO NOTHING`, noon.AddDate(0, 0, -n), id)
	}
}

func TestIntegrationDeviceDays(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	f := newFixtureOn(t, d.App)
	f.networks()
	// Only a migration can change this.
	since := func(ago int) {
		t.Helper()
		if _, err := d.Owner(t).Exec(t.Context(), `UPDATE organizations SET days_known_since = $1::date`, noon.AddDate(0, 0, -ago)); err != nil {
			t.Fatal(err)
		}
	}
	since(200)
	f.device("acme", "d1", "active")
	b := f.as("acme-member")
	want := func(what, days string) {
		t.Helper()
		if got := b.days("d1", len(days)); got != days {
			t.Errorf("%s: got  %s\nwant %s", what, got, days)
		}
	}
	f.exec(`UPDATE devices SET first_seen = $1`, noon.AddDate(0, 0, -100))
	f.seenOn("d1", 0, 2, 3)
	want("without an eye", "????????SS?S")
	f.watches("east", 9)
	want("with an eye", "???nnnnnSSnS")

	f.exec(`UPDATE devices SET first_seen = $1`, noon.AddDate(0, 0, -5))
	want("a new one", "??????nnSSnS")
	since(4)
	want("before it was written down", "???????nSSnS")
	since(200)
	f.exec(`UPDATE devices SET first_seen = $1`, noon.AddDate(0, 0, -100))

	// Offline for long, and lost for long. A few minutes don't matter, unless they add up.
	at := func(ago int, minutes int) time.Time {
		return trends.DayOf(noon.AddDate(0, 0, -ago)).Start().Add(time.Duration(minutes) * time.Minute)
	}
	outage := func(eye string, from, until time.Time) {
		f.exec(`INSERT INTO eye_outages (org_id, eye_id, last_heard_at, declared_at, ended_at) VALUES ('acme', $1, $2, $2, $3)`, eye, from, until)
	}
	outage("east", at(8, 600), at(8, 700))
	outage("east", at(7, 600), at(7, 640))
	outage("east", at(6, 600), at(6, 640))
	f.exec(`INSERT INTO collection_gaps (org_id, eye_id, message_id, reason, lost_from, lost_to, losses, received_at) VALUES ('acme', 'east', 'm', 'x', $1, $2, '[]', $2)`, at(6, 700), at(6, 730))
	want("with outages", "????n?nnSSnS")
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) SELECT org_id, 'second', site_id, 'Second', routed_address_space_id FROM eyes WHERE org_id = 'acme' AND eye_id = 'east'`)
	f.watches("second", 7)
	want("with a second eye", "????nnnnSSnS") // from the day after it was enrolled
	f.exec(`UPDATE eye_keys SET revoked_at = $1 WHERE eye_id = 'east'`, at(4, 60))
	f.exec(`UPDATE eye_reception SET heard_until = $1 WHERE eye_id = 'second'`, at(1, 60))
	want("while the second one is behind, and without the first", "????nnnnSS?S")

	// The site that it's at now is what counts.
	f.exec(`UPDATE devices SET site_id = NULL`)
	want("nowhere", "????????SS?S")

	// What was merged into it was there too, and the older days are kept elsewhere.
	f.merged("acme", "old", "d1")
	f.seenOn("old", 1, 5)
	f.exec(`INSERT INTO device_older_days (org_id, device_id, days) VALUES ('acme', 'old', $1::date[]), ('acme', 'd1', $2::date[])`, []time.Time{noon.AddDate(0, 0, -300), noon.AddDate(0, 0, -11)}, []time.Time{noon.AddDate(0, 0, -10)})
	want("with another one", "SS????S?SSSS")
	if got := f.as("acme-member").days("old", 12); got != "SS????S?SSSS" {
		t.Errorf("by its old ID, it's %s", got)
	}
	refused(t, "somebody else's", f.as("other-member").devices().GetDeviceDays, &apiv1.GetDeviceDaysRequest{DeviceId: "d1"}, connect.CodeNotFound, "no device")
}

// Whatever happened when: no day says that a device wasn't seen if it was, or if nobody was looking.
func TestIntegrationPropertyDeviceDays(t *testing.T) {
	t.Parallel()
	property(t, 5, func(t *testing.T, r *rand.Rand) {
		d := dbtest.New(t)
		f := newFixtureOn(t, d.App)
		f.networks()
		today := trends.DayOf(noon)
		since := today - trends.Day(r.IntN(100)) //nolint:gosec // it's small
		if _, err := d.Owner(t).Exec(t.Context(), `UPDATE organizations SET days_known_since = $1::date`, since.Start()); err != nil {
			t.Fatal(err)
		}
		f.device("acme", "d", "active")
		first := noon.Add(-time.Duration(r.IntN(100*24*60)) * time.Minute)
		f.exec(`UPDATE devices SET first_seen = $1`, first)
		seen := map[trends.Day]bool{}
		for range r.IntN(60) {
			ago := r.IntN(95)
			seen[today-trends.Day(ago)] = true //nolint:gosec // it's small
			if ago < 14 {
				f.seenOn("d", ago)
			} else {
				f.exec(`INSERT INTO device_older_days AS o (org_id, device_id, days) VALUES ('acme', 'd', ARRAY[$1::date]) ON CONFLICT (org_id, device_id) DO UPDATE SET days = o.days || EXCLUDED.days`, noon.AddDate(0, 0, -ago))
			}
		}
		type stretch struct{ from, until time.Time }
		away, enrolled, heard := map[string][]stretch{}, map[string]time.Time{}, map[string]time.Time{}
		for i := range r.IntN(3) {
			eye := "eye" + string(rune('a'+i))
			f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) SELECT org_id, $1, site_id, $1, routed_address_space_id FROM eyes WHERE org_id = 'acme' AND eye_id = 'east'`, eye)
			ago := r.IntN(110)
			f.watches(eye, ago)
			enrolled[eye], heard[eye] = noon.AddDate(0, 0, -ago), noon.Add(-time.Duration(r.IntN(3*24*60))*time.Minute)
			f.exec(`UPDATE eye_reception SET heard_until = $2 WHERE eye_id = $1`, eye, heard[eye])
			at := noon.AddDate(0, 0, -95)
			for n := range r.IntN(12) {
				at = at.Add(time.Duration(1+r.IntN(20*24*60)) * time.Minute)
				until := at.Add(time.Duration(1+r.IntN(1+r.IntN(4000))) * time.Minute)
				if until.After(noon) {
					break
				}
				away[eye] = append(away[eye], stretch{at, until})
				if r.IntN(2) == 0 {
					f.exec(`INSERT INTO eye_outages (org_id, eye_id, last_heard_at, declared_at, ended_at) VALUES ('acme', $1, $2, $2, $3)`, eye, at, until)
				} else {
					f.exec(`INSERT INTO collection_gaps (org_id, eye_id, message_id, reason, lost_from, lost_to, losses, received_at) VALUES ('acme', $1, $2, 'x', $3, $4, '[]', $4)`, eye, fmt.Sprint(n), at, until)
				}
				at = until
			}
		}
		var want strings.Builder
		for day := today - deviceDays + 1; day <= today; day++ {
			from, until := day.Start(), (day + 1).Start()
			watched := false
			for eye := range enrolled {
				var missed time.Duration
				for _, s := range away[eye] {
					a, b := s.from, s.until
					if a.Before(from) {
						a = from
					}
					if b.After(until) {
						b = until
					}
					missed += max(0, b.Sub(a))
				}
				watched = watched || !enrolled[eye].After(from) && !heard[eye].Before(until) && missed <= mayMiss
			}
			switch {
			case seen[day]:
				want.WriteString("S")
			case watched && day < today && day >= since && until.After(first):
				want.WriteString("n")
			default:
				want.WriteString("?")
			}
		}
		if got := f.as("acme-member").days("d", deviceDays); got != want.String() {
			t.Errorf("got  %s\nwant %s", got, want.String())
		}
	})
}
