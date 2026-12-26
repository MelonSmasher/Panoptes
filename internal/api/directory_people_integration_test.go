//go:build integration

package api

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/api/directory"
)

// inDomain is the permanent ID of an account of the made-up directory.
func inDomain(rid uint32) string { return fmt.Sprintf("S-1-5-21-100-200-300-%d", rid) }

// seenPerson writes down that somebody has signed in to the network on a device, which is made if it isn't there.
func (f *fixture) seenPerson(device string, n int, sid, account string) {
	f.t.Helper()
	mac := fmt.Sprintf("02:00:5e:00:57:%02x", n)
	f.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'east', 'East', 'east') ON CONFLICT DO NOTHING`)
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', $1, 1, 'mac', 'active', $2, false, 'hq', $2, $2, $2, $2) ON CONFLICT DO NOTHING`, device, noon)
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, $2) ON CONFLICT DO NOTHING`, mac, device)
	f.exec(`INSERT INTO signin_seen (org_id, server_id, mac, kind, identity_key, account, first_at, last_at, whole, policies) VALUES ('acme', 'east', $1::text::macaddr, 'person', $2, $3, $4, $4, true, '{}')`, mac, sid, account, f.clock.now())
}

// mainlyUses says that somebody mainly uses a device, as the hourly run would.
func (f *fixture) mainlyUses(device, sid, account string) {
	f.t.Helper()
	f.exec(`INSERT INTO device_whose (org_id, device_id, ownership, use, person, account, at_least, points, days, computer, computers, maybe_anew, policies, barred, unsure, changed_at)
		VALUES ('acme', $1, 'company', 'main', $2, $3, false, 6, 6, '', 0, false, '[]', false, false, now())`, device, sid, account)
}

func (f *fixture) versions() map[string]int64 {
	f.t.Helper()
	out := map[string]int64{}
	rows, _ := f.pool.Query(f.t.Context(), `SELECT device_id, version FROM devices WHERE org_id = 'acme'`)
	var id string
	var v int64
	if _, err := pgx.ForEachRow(rows, []any{&id, &v}, func() error { out[id] = v; return nil }); err != nil {
		f.t.Fatal(err)
	}
	return out
}

// askedOf returns of whom the directory was asked since the last time.
func (m *pagedMockAD) askedOf() []uint32 {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := slices.Sorted(slices.Values(m.asked))
	m.asked = nil
	return out
}

func (m *pagedMockAD) has(people map[uint32][2]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.people = people
}

// startWithPeople has a directory that's off under Signing in, whose login reads computers.
func startWithPeople(t *testing.T) (*pagedMockAD, *fixture, func(time.Duration), string) {
	t.Helper()
	ad := startPagedMockAD(t, "good-secret", []mockADComputer{{guid: 1, rid: 1101, cn: "PC-01", os: "Windows 11 Pro", osVer: "10.0 (26100)"}})
	f, later := withTime(t)
	ad.forPeople(t, f, "")
	call(t, f.as("acme-admin").signInSettings().TurnOffDirectory, &apiv1.TurnOffDirectoryRequest{DirectoryId: "ad-signin"})
	made := call(t, f.as("acme-admin").directoryComputers().CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Settings: &apiv1.DirectoryComputerSourceSettings{Name: "Office AD", SignInDirectoryId: "ad-signin", ReuseLogin: true},
	})
	if !made.GetPassed() {
		t.Fatalf("the shared login doesn't work: %v", made)
	}
	return ad, f, later, made.GetSource().GetSourceId()
}

// The names come with the computers, through the login that Signing in shares, also while that's off, and nobody has to press anything. Only
// those are asked about who have signed in to the network, and who are in that domain.
func TestIntegrationDirectoryPeople(t *testing.T) {
	t.Parallel()
	ad, f, later, id := startWithPeople(t)
	f.seenPerson("laptop", 1, inDomain(2001), `EXAMPLE\jane`)
	f.seenPerson("tablet", 2, inDomain(2002), `EXAMPLE\omar`)
	f.seenPerson("guest", 3, "S-1-5-21-9-9-9-2003", `OTHER\kim`)
	f.seenPerson("kiosk", 4, inDomain(2004), `EXAMPLE\kiosk`)
	f.mainlyUses("laptop", inDomain(2001), `EXAMPLE\jane`)
	f.mainlyUses("tablet", inDomain(2002), `EXAMPLE\omar`)
	jane, omar, stranger := [2]string{"Jane Doe", "Library"}, [2]string{"Omar <b>Haddad</b>", "Registrar"}, [2]string{"A Stranger", "Kitchen"}
	ad.has(map[uint32][2]string{2001: jane, 2002: omar, 2003: stranger, 2999: stranger})
	if n := ad.readDue(t, f); n != 1 {
		t.Fatalf("the first read sent %d passwords", n)
	}
	if got := ad.askedOf(); !slices.Equal(got, []uint32{2001, 2002, 2004}) {
		t.Errorf("it was asked of %v", got)
	}
	person := func(account string) *apiv1.GetPersonResponse {
		t.Helper()
		return call(t, f.as("acme-admin").whose().GetPerson, &apiv1.GetPersonRequest{Name: account})
	}
	if p := person(`EXAMPLE\jane`); p.GetFullName() != "Jane Doe" || p.GetDepartment() != "Library" || p.GetGoneAt() != nil || p.GetName() != `EXAMPLE\jane` {
		t.Errorf("Jane's page: %v", p)
	}
	for _, account := range []string{`EXAMPLE\kiosk`, `OTHER\kim`} { // whom it doesn't have, and whom nobody asked it about
		if p := person(account); p.GetFullName() != "" || p.GetDepartment() != "" || p.GetGoneAt() != nil {
			t.Errorf("the page of %s: %v", account, p)
		}
	}
	admin := f.as("acme-admin")
	if w := call(t, admin.whose().GetDeviceWhose, &apiv1.GetDeviceWhoseRequest{DeviceId: "laptop"}); w.GetPerson() != `EXAMPLE\jane` || w.GetPersonFullName() != "Jane Doe" {
		t.Errorf("Jane's laptop: %v", w)
	}
	for search, want := range map[string]string{"doe": `EXAMPLE\jane Jane Doe`, "JANE": `EXAMPLE\jane Jane Doe`, "kiosk": `EXAMPLE\kiosk `, "stranger": ""} {
		p := call(t, admin.whose().ListPeople, &apiv1.ListPeopleRequest{Search: search})
		if got := strings.Join(p.GetAccounts(), ",") + " " + strings.Join(p.GetFullNames(), ","); strings.TrimLeft(got, " ") != want {
			t.Errorf("looking for %s: %q, want %q", search, got, want)
		}
	}
	if a := call(t, admin.whose().FindAccounts, &apiv1.FindAccountsRequest{Search: "haddad"}).GetAccounts(); len(a) != 1 || a[0].GetAccount() != `EXAMPLE\omar` || a[0].GetFullName() != omar[0] {
		t.Errorf("an account by its full name: %v", a)
	}

	// So it is with whoever was refused.
	f.exec(`INSERT INTO signin_refusals (org_id, server_id, day, mac, kind, identity_key, account, reason, code, nas, nas_address, port, wifi, nas_port, first_at, last_at, total) VALUES
		('acme', 'east', ($2::timestamptz AT TIME ZONE 'UTC')::date, '02:00:5e:00:57:01', 'person', $1, 'EXAMPLE\jane', 'password expired', 0, '', '', 'Wi-Fi', '', 0, $2, $2, 1),
		('acme', 'east', ($2::timestamptz AT TIME ZONE 'UTC')::date, '02:00:5e:00:57:04', 'person', $3, 'EXAMPLE\kiosk', 'password expired', 0, '', '', 'Wi-Fi', '', 0, $2, $2, 1)`, inDomain(2001), f.clock.now(), inDomain(2004))
	for who, want := range map[string]string{"doe": "Jane Doe", "kiosk": ""} {
		if r := call(t, admin.networkSignIns().ListRefusals, &apiv1.ListRefusalsRequest{Who: who}).GetRefusals(); len(r) != 1 || r[0].GetFullName() != want {
			t.Errorf("who was refused, by %s: %v", who, r)
		}
	}

	// And beside who has signed in with a device. A computer has no full name.
	for kind, account := range map[string]string{"person": `EXAMPLE\jane`, "computer": `EXAMPLE\WS-ELM$`} {
		f.exec(`INSERT INTO signin_days (org_id, server_id, mac, kind, identity_key, policy, day, first_at, last_at, total, number, ticks, account, nas, nas_address, port, authentication, provider)
			VALUES ('acme', 'east', '02:00:5e:00:57:01', $1, $2, '', (now() AT TIME ZONE 'UTC')::date, now(), now(), 1, 1, 1, $3, '', '', '', '', '')`, kind, inDomain(2001), account)
	}
	signIns := call(t, admin.networkSignIns().ListDeviceSignIns, &apiv1.ListDeviceSignInsRequest{DeviceId: "laptop"}).GetEntries()
	if len(signIns) != 2 {
		t.Errorf("who has signed in with Jane's laptop: %v", signIns)
	}
	for _, s := range signIns {
		if want := map[string]string{"person": "Jane Doe"}[s.GetKind()]; s.GetFullName() != want {
			t.Errorf("the full name of the %s %s is %q, want %q", s.GetKind(), s.GetAccount(), s.GetFullName(), want)
		}
	}

	// Their devices are indexed again, and nobody else's. The same names a day later change nothing.
	was := f.versions()
	index := func(want ...string) {
		t.Helper()
		if err := f.srv.indexChangedPeople(t.Context()); err != nil {
			t.Fatal(err)
		}
		is := f.versions()
		for id, v := range is {
			if changed := v != was[id]; changed != slices.Contains(want, id) {
				t.Errorf("%s went from version %d to %d, want %v to be indexed", id, was[id], v, want)
			}
		}
		was = is
	}
	index("laptop", "tablet")
	later(25 * time.Hour)
	if n := ad.readDue(t, f); n != 1 {
		t.Fatalf("on the next day, %d passwords went out", n)
	}
	index()
	// The department gets another name.
	ad.has(map[uint32][2]string{2001: {"Jane Doe", "Library and Archives"}, 2002: omar})
	later(25 * time.Hour)
	ad.readDue(t, f)
	index("laptop")

	// Jane leaves. She's gone after two reads without her, and keeps what was said last.
	ad.has(map[uint32][2]string{2002: omar})
	later(25 * time.Hour)
	ad.readDue(t, f)
	if p := person(`EXAMPLE\jane`); p.GetGoneAt() != nil {
		t.Errorf("after one read without her, she's gone since %v", p.GetGoneAt())
	}
	later(19 * time.Hour)
	call(t, f.as("acme-admin").directoryComputers().ReadDirectoryComputersNow, &apiv1.ReadDirectoryComputersNowRequest{SourceId: id})
	if n := ad.readDue(t, f); n != 1 || person(`EXAMPLE\jane`).GetGoneAt() != nil {
		t.Errorf("after a second read on the same day, which sent %d passwords, she's gone", n)
	}
	later(25 * time.Hour)
	ad.readDue(t, f)
	if p := person(`EXAMPLE\jane`); p.GetGoneAt() == nil || p.GetFullName() != "Jane Doe" || p.GetDepartment() != "Library and Archives" {
		t.Errorf("after two reads without her: %v", p)
	}
	index()
	// A login that may not read people any more sees nobody. That says nothing about Omar.
	ad.has(nil)
	for range 3 {
		later(25 * time.Hour)
		ad.readDue(t, f)
	}
	if p := person(`EXAMPLE\omar`); p.GetGoneAt() != nil || p.GetFullName() == "" {
		t.Errorf("after reads that found nobody: %v", p)
	}
	ad.has(map[uint32][2]string{2001: jane, 2002: omar})
	later(25 * time.Hour)
	ad.readDue(t, f)
	if p := person(`EXAMPLE\jane`); p.GetGoneAt() != nil || p.GetDepartment() != "Library" {
		t.Errorf("once she's back: %v", p)
	}
	index("laptop")
}

// Whoever signs in for the first time doesn't wait for the next day. That's one more password, at most each ten minutes, and none for a day
// after a refusal.
func TestIntegrationDirectoryPeopleWhoAreNew(t *testing.T) {
	t.Parallel()
	ad, f, later, id := startWithPeople(t)
	ad.has(map[uint32][2]string{2001: {"Jane Doe", "Library"}, 2002: {"Omar Haddad", ""}, 2003: {"Kim Vale", ""}, 2004: {"Noor Amin", ""}})
	newcomers := func() int32 {
		t.Helper()
		before := ad.binds.Load()
		if err := f.srv.askForNewcomers(t.Context()); err != nil {
			t.Fatal(err)
		}
		return ad.binds.Load() - before
	}
	f.seenPerson("laptop", 1, inDomain(2001), `EXAMPLE\jane`)
	if n := newcomers(); n != 0 {
		t.Errorf("before any computers were read, %d passwords went out", n)
	}
	ad.readDue(t, f)
	ad.askedOf()
	if n := newcomers(); n != 0 {
		t.Errorf("without anybody new, %d passwords went out", n)
	}
	f.seenPerson("tablet", 2, inDomain(2002), `EXAMPLE\omar`)
	f.seenPerson("guest", 3, "S-1-5-21-9-9-9-7", `OTHER\kim`)
	if n, asked := newcomers(), ad.askedOf(); n != 1 || !slices.Equal(asked, []uint32{2002}) {
		t.Errorf("for somebody new, %d passwords went out, and it was asked of %v", n, asked)
	}
	if n := newcomers(); n != 0 {
		t.Errorf("somebody of another domain is asked about again and again: %d", n)
	}
	f.seenPerson("phone", 4, inDomain(2003), `EXAMPLE\kim`)
	if n := newcomers(); n != 0 {
		t.Errorf("a moment later, %d passwords went out", n)
	}
	later(11 * time.Minute)
	if n, asked := newcomers(), ad.askedOf(); n != 1 || !slices.Equal(asked, []uint32{2003}) {
		t.Errorf("ten minutes later, %d passwords went out, and it was asked of %v", n, asked)
	}
	// The password changes.
	ad.mu.Lock()
	ad.password = "another-secret"
	ad.mu.Unlock()
	f.seenPerson("watch", 5, inDomain(2004), `EXAMPLE\noor`)
	later(11 * time.Minute)
	if n := newcomers(); n != 1 {
		t.Fatalf("with an old password, %d went out", n)
	}
	for range 5 {
		later(4 * time.Hour)
		if n := newcomers(); n != 0 {
			t.Errorf("on the same day, %d more went out", n)
		}
	}
	// As after an update: the computers were read before there was any of this.
	ad.mu.Lock()
	ad.password = "good-secret"
	ad.mu.Unlock()
	f.exec(`DELETE FROM sign_on_tries`)
	f.exec(`DELETE FROM directory_people`)
	f.exec(`UPDATE directory_computer_sources SET people_next_at = NULL`)
	if n, asked := newcomers(), ad.askedOf(); n != 1 || !slices.Equal(asked, []uint32{2001, 2002, 2003, 2004}) {
		t.Errorf("after an update, %d passwords went out, and it was asked of %v", n, asked)
	}
	// Turned off, nobody is asked about.
	f.seenPerson("speaker", 6, inDomain(2005), `EXAMPLE\ada`)
	later(time.Hour)
	call(t, f.as("acme-admin").directoryComputers().TurnOffDirectoryComputerSource, &apiv1.TurnOffDirectoryComputerSourceRequest{SourceId: id})
	if n := newcomers(); n != 0 {
		t.Errorf("while it's off, %d passwords went out", n)
	}
}

// Whoever deletes somebody's sign-ins deletes their name, too, and an answer that was on its way doesn't bring it back.
func TestIntegrationDirectoryPeopleGoWithTheirSignIns(t *testing.T) {
	t.Parallel()
	ad, f, _, id := startWithPeople(t)
	ad.has(map[uint32][2]string{2001: {"Jane Doe", "Library"}, 2002: {"Omar Haddad", "Registrar"}})
	f.seenPerson("laptop", 1, inDomain(2001), `EXAMPLE\jane`)
	f.seenPerson("desk", 2, inDomain(2001), `EXAMPLE\jane`)
	f.seenPerson("tablet", 3, inDomain(2002), `EXAMPLE\omar`)
	f.mainlyUses("laptop", inDomain(2001), `EXAMPLE\jane`)
	ad.readDue(t, f)
	names := func() string {
		t.Helper()
		var all string
		if err := f.pool.QueryRow(t.Context(), `SELECT coalesce(string_agg(full_name, ', ' ORDER BY full_name), '') FROM directory_people`).Scan(&all); err != nil {
			t.Fatal(err)
		}
		return all
	}
	if got := names(); got != "Jane Doe, Omar Haddad" {
		t.Fatalf("at the beginning: %s", got)
	}
	f.exec(`DELETE FROM signin_seen WHERE mac = '02:00:5e:00:57:01'`)
	if got := names(); got != "Jane Doe, Omar Haddad" {
		t.Errorf("with one sign-in left: %s", got)
	}
	f.exec(`DELETE FROM signin_seen WHERE mac = '02:00:5e:00:57:02'`)
	if got := names(); got != "Omar Haddad" {
		t.Errorf("after her last sign-in went: %s", got)
	}
	// The directory was asked before that, and answers now.
	row := f.computerSource(id)
	late := peopleAnswer{asked: []string{inDomain(2001), inDomain(2002)}, found: []directory.KnownPerson{{SID: inDomain(2001), FullName: "Jane Doe"}, {SID: inDomain(2002), FullName: "Omar Haddad", Department: "Registrar"}}}
	by := map[string]directory.KnownPerson{inDomain(2001): late.found[0], inDomain(2002): late.found[1]}
	if err := pgx.BeginFunc(t.Context(), f.pool, func(tx pgx.Tx) error { return storeSomePeople(t.Context(), tx, row, f.clock.now(), late.asked, by) }); err != nil {
		t.Fatal(err)
	}
	if got := names(); got != "Omar Haddad" {
		t.Errorf("after an answer that was on its way: %s", got)
	}
	// If two at once delete her last two sign-ins, each still sees the other's. That's cleared up, also if nobody reads the directory any more.
	f.exec(`UPDATE directory_computer_sources SET enabled = false`)
	f.exec(`INSERT INTO directory_people (org_id, identity_key, source_id, full_name, asked_at, found_at) VALUES ('acme', $1, $2, 'Left Behind', now(), now())`, inDomain(2009), id)
	if err := f.srv.forgetPeople(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := names(); got != "Omar Haddad" {
		t.Errorf("somebody without a sign-in is left: %s", got)
	}
	f.exec(`UPDATE directory_computer_sources SET enabled = true`)
	// Her devices lose the name in the index as well.
	was := f.versions()["laptop"]
	if err := f.srv.indexChangedPeople(t.Context()); err != nil {
		t.Fatal(err)
	}
	if is := f.versions()["laptop"]; is == was {
		t.Error("her laptop isn't indexed again")
	}
	// With the server that reported them, all of them go.
	f.exec(`DELETE FROM signin_servers`)
	if got := names(); got != "" {
		t.Errorf("without the sign-in server: %s", got)
	}
	// And with the directory itself.
	f.seenPerson("desk", 2, inDomain(2002), `EXAMPLE\omar`)
	if err := f.srv.storePeople(t.Context(), f.computerSource(id), f.clock.now(), late); err != nil || names() != "Omar Haddad" {
		t.Fatalf("once he's there again: %s, %v", names(), err)
	}
	call(t, f.as("acme-admin").directoryComputers().DeleteDirectoryComputerSource, &apiv1.DeleteDirectoryComputerSourceRequest{SourceId: id})
	if got := names(); got != "" {
		t.Errorf("without the directory: %s", got)
	}
}

// A name that hundreds of devices have in the index changes them in portions. If the server ends in between, the next one goes on from there.
func TestIntegrationDirectoryPeopleAreIndexedInPortions(t *testing.T) {
	t.Parallel()
	_, f, _, id := startWithPeople(t)
	const devices = 2*peopleIndexed + 50
	f.seenPerson("first", 1, inDomain(2001), `EXAMPLE\jane`)
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) SELECT 'acme', 'd' || lpad(n::text, 3, '0'), 1, 'mac', 'active', $1, false, $1, $1, $1 FROM generate_series(1, $2::integer) n`, noon, devices)
	f.exec(`INSERT INTO device_whose (org_id, device_id, ownership, use, person, account, at_least, points, days, computer, computers, maybe_anew, policies, barred, unsure, changed_at)
		SELECT 'acme', device_id, 'company', 'main', $1, 'EXAMPLE\jane', false, 6, 6, '', 0, false, '[]', false, false, now() FROM devices WHERE device_id LIKE 'd%'`, inDomain(2001))
	if err := f.srv.storePeople(t.Context(), f.computerSource(id), f.clock.now(), peopleAnswer{asked: []string{inDomain(2001)}, found: []directory.KnownPerson{{SID: inDomain(2001), FullName: "Jane Doe", Department: "Library"}}}); err != nil {
		t.Fatal(err)
	}
	indexed := func() (n int) {
		for id, v := range f.versions() {
			if strings.HasPrefix(id, "d") {
				if v > 2 {
					t.Errorf("%s was indexed %d times", id, v-1)
				}
				n += int(v - 1)
			}
		}
		return n
	}
	for step, want := range []int{peopleIndexed, 2 * peopleIndexed, devices} {
		tx, err := f.pool.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if more, err := indexSomeOfThem(t.Context(), tx); err != nil || !more {
			t.Fatalf("step %d: %v, %v", step+1, more, err)
		}
		if err := tx.Commit(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := indexed(); got != want {
			t.Errorf("after step %d, %d devices are indexed, want %d", step+1, got, want)
		}
	}
	if err := f.srv.indexChangedPeople(t.Context()); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM directory_people_changed`).Scan(&left); err != nil || left != 0 || indexed() != devices {
		t.Errorf("at the end, %d changes are left, and %d devices are indexed, %v", left, indexed(), err)
	}
}

// Somebody deletes a person's last sign-in at the very moment in which the directory answers about them. Whoever comes first, the name goes.
func TestIntegrationDirectoryPeopleDeletedAtTheSameMoment(t *testing.T) {
	t.Parallel()
	for name, deletedFirst := range map[string]bool{"deleted first": true, "answered first": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, f, _, id := startWithPeople(t)
			f.seenPerson("laptop", 1, inDomain(2001), `EXAMPLE\jane`)
			row, jane := f.computerSource(id), directory.KnownPerson{SID: inDomain(2001), FullName: "Jane Doe", Department: "Library"}
			store := func(tx pgx.Tx) error {
				return storeSomePeople(t.Context(), tx, row, f.clock.now(), []string{jane.SID}, map[string]directory.KnownPerson{jane.SID: jane})
			}
			forget := func(tx pgx.Tx) error {
				_, err := tx.Exec(t.Context(), `DELETE FROM signin_seen WHERE identity_key = $1`, jane.SID)
				return err
			}
			first, second := forget, store
			if !deletedFirst {
				first, second = store, forget
			}
			if deletedFirst { // she was there before
				if err := pgx.BeginFunc(t.Context(), f.pool, store); err != nil {
					t.Fatal(err)
				}
			}
			tx, err := f.pool.Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
			if err := first(tx); err != nil {
				t.Fatal(err)
			}
			over := make(chan error, 1)
			go func() { over <- pgx.BeginFunc(t.Context(), f.pool, second) }()
			// The second one is through, or it waits for the first.
			var ended bool
			for until := time.Now().Add(10 * time.Second); !ended; time.Sleep(20 * time.Millisecond) {
				select {
				case err = <-over:
					ended = true
				default:
				}
				var waits bool
				if err := f.pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, int32(tx.Conn().PgConn().PID())).Scan(&waits); err != nil {
					t.Fatal(err)
				}
				if waits {
					break
				}
				if time.Now().After(until) {
					t.Fatal("the second one neither ends nor waits")
				}
			}
			if commit := tx.Commit(t.Context()); commit != nil {
				t.Fatal(commit)
			}
			if !ended {
				err = <-over
			}
			if err != nil {
				t.Fatal(err)
			}
			var left int
			if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM directory_people`).Scan(&left); err != nil || left != 0 {
				t.Errorf("%d names are left, %v", left, err)
			}
		})
	}
}

// A login that may not read names any more sees people without one. That takes away nothing, and neither does a second directory for the same
// domain whose login sees less.
func TestIntegrationDirectoryPeopleWithoutAText(t *testing.T) {
	t.Parallel()
	ad, f, later, id := startWithPeople(t)
	f.seenPerson("laptop", 1, inDomain(2001), `EXAMPLE\jane`)
	f.seenPerson("tablet", 2, inDomain(2002), `EXAMPLE\omar`)
	want := func(when, jane, omar string) {
		t.Helper()
		for sid, want := range map[string]string{inDomain(2001): jane, inDomain(2002): omar} {
			var got string
			if err := f.pool.QueryRow(t.Context(), `SELECT full_name || ', ' || department FROM directory_people WHERE identity_key = $1`, sid).Scan(&got); err != nil || got != want {
				t.Errorf("%s: %q, %v; want %q", when, got, err, want)
			}
		}
	}
	read := func(jane, omar [2]string) {
		t.Helper()
		ad.has(map[uint32][2]string{2001: jane, 2002: omar})
		later(25 * time.Hour)
		if n := ad.readDue(t, f); n != 1 {
			t.Fatalf("a read sent %d passwords", n)
		}
	}
	read([2]string{"Jane Doe", "Library"}, [2]string{"Omar Haddad", "Registrar"})
	want("at the beginning", "Jane Doe, Library", "Omar Haddad, Registrar")
	read([2]string{}, [2]string{})
	want("once nobody has a name", "Jane Doe, Library", "Omar Haddad, Registrar")
	read([2]string{"Jane Doe", "Library"}, [2]string{"Omar Haddad", ""})
	want("without a department", "Jane Doe, Library", "Omar Haddad, ")

	other := call(t, f.as("acme-admin").directoryComputers().CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Secret:   "good-secret",
		Settings: &apiv1.DirectoryComputerSourceSettings{Name: "The same AD", Servers: []string{ad.server}, Ca: ad.ca, ServiceAccount: "CN=another,DC=example,DC=test"},
	}).GetSource().GetSourceId()
	says := func(source string, jane, omar directory.KnownPerson) {
		t.Helper()
		jane.SID, omar.SID = inDomain(2001), inDomain(2002)
		if err := f.srv.storePeople(t.Context(), f.computerSource(source), f.clock.now(), peopleAnswer{asked: []string{jane.SID, omar.SID}, found: []directory.KnownPerson{jane, omar}}); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		says(other, directory.KnownPerson{FullName: "Jane Doe"}, directory.KnownPerson{FullName: "Omar Haddad", Department: "Archives"})
		want("after another directory that says less of Jane", "Jane Doe, Library", "Omar Haddad, Archives")
	}
	// Her own directory can still take it away.
	says(id, directory.KnownPerson{FullName: "Jane Roe"}, directory.KnownPerson{FullName: "Omar Haddad", Department: "Archives"})
	want("after her own", "Jane Roe, ", "Omar Haddad, Archives")
	// An answer to settings that somebody has changed meanwhile isn't one.
	row := f.computerSource(id)
	f.exec(`UPDATE directory_computer_sources SET revision = revision + 1 WHERE source_id = $1`, id)
	if err := f.srv.storePeople(t.Context(), row, f.clock.now(), peopleAnswer{asked: []string{inDomain(2001)}, found: []directory.KnownPerson{{SID: inDomain(2001), FullName: "Too Late"}}}); err != nil {
		t.Fatal(err)
	}
	want("after an answer to something else", "Jane Roe, ", "Omar Haddad, Archives")
}

// An account can get a new owner. Whoever looks for it gets the name of the one who has it now, or none until the directory was asked.
func TestIntegrationDirectoryPeopleAnAccountOfSomebodyElse(t *testing.T) {
	t.Parallel()
	ad, f, later, _ := startWithPeople(t)
	ad.has(map[uint32][2]string{2001: {"Jane Doe", "Library"}, 2002: {"John Doe", "Registrar"}})
	f.seenPerson("laptop", 1, inDomain(2001), `EXAMPLE\jdoe`)
	ad.readDue(t, f)
	finds := func(search string) string {
		t.Helper()
		p := call(t, f.as("acme-admin").whose().ListPeople, &apiv1.ListPeopleRequest{Search: search})
		return strings.Join(p.GetAccounts(), ",") + "|" + strings.Join(p.GetFullNames(), ",")
	}
	if got := finds("jane"); got != `EXAMPLE\jdoe|Jane Doe` {
		t.Fatalf("at the beginning, it's %s", got)
	}
	later(time.Hour)
	f.seenPerson("tablet", 2, inDomain(2002), `EXAMPLE\jdoe`)
	for search, want := range map[string]string{"jdoe": `EXAMPLE\jdoe|`, "jane": "|"} {
		if got := finds(search); got != want {
			t.Errorf("before anybody has asked about John, %s finds %s, want %s", search, got, want)
		}
	}
	if err := f.srv.askForNewcomers(t.Context()); err != nil {
		t.Fatal(err)
	}
	for search, want := range map[string]string{"jdoe": `EXAMPLE\jdoe|John Doe`, "john": `EXAMPLE\jdoe|John Doe`, "jane": "|"} {
		if got := finds(search); got != want {
			t.Errorf("after that, %s finds %s, want %s", search, got, want)
		}
	}
}

// If the directory doesn't answer about people, it's asked again an hour later. An ID that isn't one is nobody's, and holds up nobody. And once a
// read was good, whoever is new doesn't wait for something that was wrong before.
func TestIntegrationDirectoryPeopleWhoCantBeAskedAbout(t *testing.T) {
	t.Parallel()
	ad, f, later, id := startWithPeople(t)
	newcomers := func() int32 {
		t.Helper()
		before := ad.binds.Load()
		if err := f.srv.askForNewcomers(t.Context()); err != nil {
			t.Fatal(err)
		}
		return ad.binds.Load() - before
	}
	answers := func(yes bool) {
		ad.mu.Lock()
		defer ad.mu.Unlock()
		ad.noPeople = !yes
	}
	ad.readDue(t, f)
	answers(false)
	f.seenPerson("laptop", 1, inDomain(2001), `EXAMPLE\jane`)
	if n := newcomers(); n != 1 {
		t.Fatalf("for somebody new, %d passwords went out", n)
	}
	for _, step := range []struct {
		after time.Duration
		want  int32
	}{{11 * time.Minute, 0}, {40 * time.Minute, 0}, {10 * time.Minute, 1}} {
		later(step.after)
		if n := newcomers(); n != step.want {
			t.Errorf("without an answer, %s later, %d passwords went out, want %d", step.after, n, step.want)
		}
	}
	answers(true)
	later(time.Hour)
	ad.askedOf()
	f.seenPerson("tablet", 2, "S-1-5-21-100-200-300-4294967296", `EXAMPLE\nobody`)
	if n, asked := newcomers(), ad.askedOf(); n != 1 || !slices.Equal(asked, []uint32{2001}) {
		t.Errorf("beside an ID that isn't one, %d passwords went out, and it was asked of %v", n, asked)
	}
	later(11 * time.Minute)
	if n := newcomers(); n != 0 {
		t.Errorf("an ID that isn't one is new for ever: %d passwords", n)
	}
	f.seenPerson("watch", 3, "S-1-5-21-100-200-300-9999999999", `EXAMPLE\nobody2`)
	if n := newcomers(); n != 1 {
		t.Errorf("for another one, %d passwords went out", n)
	}
	f.seenPerson("phone", 4, inDomain(2002), `EXAMPLE\omar`)
	later(11 * time.Minute)
	if n := newcomers(); n != 1 {
		t.Errorf("after an ID that isn't one, somebody new waits: %d passwords", n)
	}

	// The password is changed there, and later here as well.
	ad.mu.Lock()
	ad.password = "another-secret"
	ad.mu.Unlock()
	f.seenPerson("speaker", 5, inDomain(2003), `EXAMPLE\kim`)
	later(11 * time.Minute)
	if n := newcomers(); n != 1 {
		t.Fatalf("with an old password, %d went out", n)
	}
	sealed, err := f.srv.directoryBox().Seal([]byte("another-secret"), "acme", "ad-signin")
	if err != nil {
		t.Fatal(err)
	}
	later(time.Hour)
	f.exec(`UPDATE sign_on_providers SET secret = $1, revision = revision + 1, waits_until = NULL`, sealed) // as TurnOnDirectory does it
	if err := pgx.BeginFunc(t.Context(), f.pool, func(tx pgx.Tx) error {
		return sharedLoginTaken(t.Context(), tx, "acme", "ad-signin", f.clock.now(), f.clock.now())
	}); err != nil {
		t.Fatal(err)
	}
	call(t, f.as("acme-admin").directoryComputers().ReadDirectoryComputersNow, &apiv1.ReadDirectoryComputersNowRequest{SourceId: id})
	if n := ad.readDue(t, f); n != 1 {
		t.Fatalf("the new password went out %d times", n)
	}
	f.seenPerson("camera", 6, inDomain(2004), `EXAMPLE\noor`)
	if n := newcomers(); n != 1 {
		t.Errorf("after a good read, somebody new still waits: %d passwords", n)
	}
}
