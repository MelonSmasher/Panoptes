//go:build integration

package api

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/api/directory"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/ingest/nps"
	"github.com/melonsmasher/panoptes/internal/ingest/whose"
)

// TestIntegrationManyNewPeople measures what it takes if 20,000 people sign in for the first time on one day, a fifth of them on two devices:
// from the server's posts to the pages. The trains leave it out:
//
//	PANOPTES_MEASURE=1 go test -tags integration -run '^TestIntegrationManyNewPeople$' -v ./internal/api
func TestIntegrationManyNewPeople(t *testing.T) {
	if os.Getenv("PANOPTES_MEASURE") == "" {
		t.Skip("PANOPTES_MEASURE isn't set")
	}
	const people, devices, apiece = 20000, 24000, 100
	base := dbtest.New(t)
	f := newFixtureOn(t, base.App)
	f.networks()
	ctx, now := t.Context(), time.Now().UTC().Truncate(time.Second).Add(-10*time.Minute)
	f.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'east', 'East', 'east')`)
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) SELECT 'acme', 'd' || n, 1, 'mac', 'active', $1, false, $1, $1, $1 FROM generate_series(1, $2::integer) n`, now, devices)
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) SELECT 'acme', (CASE WHEN n % 3 = 0 THEN '02005e' ELSE '00005e' END || lpad(to_hex(n), 6, '0'))::macaddr, 'd' || n FROM generate_series(1, $1::integer) n`, devices)
	f.exec(`INSERT INTO directory_computer_sources (org_id, source_id, name, config, secret, enabled, last_read_at, last_good_at, domain_sid) VALUES ('acme', 'ad', 'Office AD', '{}', '\x00', true, $1, $1, 'S-1-5-21-100-200-300')`, now)
	count := func(what, sql string) (n int) {
		t.Helper()
		if err := f.pool.QueryRow(ctx, sql).Scan(&n); err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: %d", what, n)
		return n
	}
	timed := func(what string, do func() error) {
		t.Helper()
		start := time.Now()
		if err := do(); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		t.Logf("%s: %v", what, time.Since(start).Round(time.Millisecond))
	}

	importer, at := nps.NewImporter(f.pool), now
	var took []time.Duration
	for first := 1; first <= devices; first += apiece {
		p := nps.Post{Oldest: now.Add(-time.Hour)}
		for n := first; n < first+apiece; n++ {
			who := uint32((n-1)%people + 1)
			raw, err := json.Marshal(nps.Record{Event: 6272, Number: int64(n), At: at.Add(-time.Minute), MAC: loadMAC(int64(n)), Port: "Wi-Fi", CalledStationID: "02-00-5E-00-53-10:Fernwood", Policy: "Staff", Account: fmt.Sprintf(`EXAMPLE\user%05d`, who), SID: inDomain(who)})
			if err != nil {
				t.Fatal(err)
			}
			p.Records = append(p.Records, raw)
		}
		start := time.Now()
		if a, err := importer.Import(ctx, "east", p, at); err != nil || a.Accepted != apiece {
			t.Fatalf("%+v, %v", a, err)
		}
		took, at = append(took, time.Since(start)), at.Add(2*time.Second)
	}
	var sum time.Duration
	for _, d := range took {
		sum += d
	}
	slices.Sort(took)
	t.Logf("%d posts of %d: %v in all, half within %v, at most %v", len(took), apiece, sum.Round(time.Millisecond), took[len(took)/2].Round(time.Millisecond), took[len(took)-1].Round(time.Millisecond))
	if n := count("people stored", `SELECT count(DISTINCT identity_key)::int FROM signin_days`); n != people {
		t.Errorf("%d of %d people are stored", n, people)
	}
	count("rows of the day's limit", `SELECT day_rows FROM signin_servers`)
	if n := count("servers at a limit", `SELECT count(*)::int FROM signin_servers WHERE limited_at IS NOT NULL`); n > 0 {
		t.Error("a limit was reached")
	}

	now = time.Now().UTC()
	probes := others(t, base, 0, devices)
	t.Logf("the hourly run, for the first time:\n%s", probes.during(ctx, devices, now, func() error {
		c, err := whose.Run(ctx, f.pool, "acme", now)
		t.Logf("%+v", c)
		return err
	}))
	t.Logf("the hourly run after that:\n%s", probes.during(ctx, devices, now, func() error {
		c, err := whose.Run(ctx, f.pool, "acme", now.Add(time.Hour))
		t.Logf("%+v", c)
		return err
	}))
	t.Logf("the first one of the next day, which throws away what's too old:\n%s", probes.during(ctx, devices, now, func() error {
		c, err := whose.Run(ctx, f.pool, "acme", now.Add(21*time.Hour))
		t.Logf("%+v", c)
		return err
	}))

	// A name that was refused has whoever is known read again.
	refused, err := json.Marshal(nps.Record{Event: 6273, Number: 90_000_000, At: at, MAC: loadMAC(1), Port: "Wi-Fi", Name: `EXAMPLE\user00001`, Reason: 16})
	if err != nil {
		t.Fatal(err)
	}
	timed("a post with somebody who was refused", func() error {
		_, err := nps.NewImporter(f.pool).Import(ctx, "east", nps.Post{Oldest: now.Add(-time.Hour), Records: []json.RawMessage{refused}}, at)
		return err
	})

	var answer peopleAnswer
	for n := uint32(1); n <= people; n++ {
		answer.asked = append(answer.asked, inDomain(n))
		answer.found = append(answer.found, directory.KnownPerson{SID: inDomain(n), FullName: fmt.Sprintf("Person Number%05d", n), Department: "Library"})
	}
	timed("storing what the directory says", func() error { return f.srv.storePeople(ctx, f.computerSource("ad"), now, answer) })
	count("people whose devices have to be indexed", `SELECT count(*)::int FROM directory_people_changed`)
	timed("having their devices indexed", func() error { return f.srv.indexChangedPeople(ctx) })

	keys := make([]indexer.Key, 500)
	for i := range keys {
		keys[i] = indexer.Key{OrgID: "acme", DeviceID: fmt.Sprintf("d%d", i*40+1)}
	}
	timed("500 devices for the search", func() error { _, err := indexer.NewPostgres(f.pool).Devices(ctx, keys); return err })

	admin := f.as("acme-admin")
	for what, do := range map[string]func(){
		"the page of a person":                  func() { call(t, admin.whose().GetPerson, &apiv1.GetPersonRequest{Name: `EXAMPLE\user00001`}) },
		"people with an e":                      func() { call(t, admin.whose().ListPeople, &apiv1.ListPeopleRequest{Search: "e"}) },
		"one person by the full name":           func() { call(t, admin.whose().ListPeople, &apiv1.ListPeopleRequest{Search: "number12345"}) },
		"accounts with an e":                    func() { call(t, admin.whose().FindAccounts, &apiv1.FindAccountsRequest{Search: "e"}) },
		"the settings of whose the devices are": func() { call(t, admin.whose().GetWhoseSettings, &apiv1.GetWhoseSettingsRequest{}) },
		"the sign-in servers":                   func() { call(t, admin.networkSignIns().ListSignInServers, &apiv1.ListSignInServersRequest{}) },
		"whose a device is":                     func() { call(t, admin.whose().GetDeviceWhose, &apiv1.GetDeviceWhoseRequest{DeviceId: "d1"}) },
	} {
		timed(what, func() error { do(); return nil })
	}
}
