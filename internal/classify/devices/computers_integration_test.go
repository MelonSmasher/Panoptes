//go:build integration

package devices

import (
	"testing"
	"time"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/ingest/whose"
)

// Active Directory says which server it is once all three hold: the device says the full name and the build itself, DNS leads there, and the
// computer is enabled. Each of them alone is taken away, and put back.
func TestIntegrationWhatADirectorySays(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("files", 1, "")
	w.device("other", 2, "")
	smb := func(name, version string) {
		t.Helper()
		w.service("files", 1, &enrichv1.Service{Port: 445, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "smb", Os: "Windows " + version, Data: "SMB 3.1.1\ncomputer: FILES\ndns name: " + name + "\nversion: " + version})
	}
	is := func(what, version, clue string) {
		t.Helper()
		w.now = w.now.Add(cooldown) // or else it's a noisy device
		w.work()
		var got, from string
		if err := w.pool.QueryRow(w.ctx, `SELECT version, clue FROM device_facts WHERE device_id = 'files' AND fact = 'os' AND value = 'windows' AND NOT probably`).Scan(&got, &from); err != nil || got != version || from != clue {
			t.Errorf("%s: %q from %q (%v), want %q from %q", what, got, from, err, version, clue)
		}
	}
	const either, server = "10 1607 or Server 2016", "Server 2016 Standard"
	smb("files.example.test", "10.0.14393")
	is("no directory", either, "port")

	w.exec(`INSERT INTO directory_computer_sources (org_id, source_id, name, config, secret, enabled, last_read_at) VALUES ('acme', 'ad', 'Office AD', '{}', '\x00', true, $1)`, w.now)
	w.exec(`INSERT INTO directory_computers (org_id, source_id, object_id, dn, dns_host_name, cn, os, os_version, release, is_windows, disabled, first_read_at, last_read_at)
		VALUES ('acme', 'ad', 'c1', 'CN=FILES,DC=example,DC=test', 'FILES.example.test', 'FILES', 'Windows Server 2016 Standard', '10.0 (14393)', 'Windows Server 2016', true, false, $1, $1)`, w.now)
	is("nobody has found it yet", either, "port")
	place := func(computer string, n int, at time.Time) {
		t.Helper()
		w.exec(`INSERT INTO directory_computer_places (org_id, object_id, mac, first_at, last_at) VALUES ('acme', $1, $2::text::macaddr, $3, $3)
			ON CONFLICT (org_id, object_id, mac) DO UPDATE SET last_at = EXCLUDED.last_at, ended_at = NULL`, computer, macOf(n).String(), at)
	}
	place("c1", 1, w.now)
	w.queued("files")
	is("all three", server, classify.ClueDirectory)
	place("c1", 1, w.now.Add(time.Hour))
	w.queued() // that it's still there is nothing new

	for what, change := range map[string][2]string{
		"disabled":            {`UPDATE directory_computers SET disabled = true`, `UPDATE directory_computers SET disabled = false`},
		"nobody may read it":  {`UPDATE directory_computers SET disabled = NULL`, `UPDATE directory_computers SET disabled = false`},
		"gone":                {`UPDATE directory_computers SET gone_at = now()`, `UPDATE directory_computers SET gone_at = NULL`},
		"another build there": {`UPDATE directory_computers SET os_version = '10.0 (17763)'`, `UPDATE directory_computers SET os_version = '10.0 (14393.1234)'`},
		"no version there":    {`UPDATE directory_computers SET os_version = ''`, `UPDATE directory_computers SET os_version = '10.0 (14393)'`},
		"another name there":  {`UPDATE directory_computers SET dns_host_name = 'print.example.test'`, `UPDATE directory_computers SET dns_host_name = 'files.example.test'`},
		"DNS leads elsewhere": {`UPDATE directory_computer_places SET ended_at = now()`, `UPDATE directory_computer_places SET ended_at = NULL`},
	} {
		w.exec(change[0])
		w.queued("files")
		is(what, either, "port")
		w.exec(change[1])
		w.queued("files")
		is(what+" no more", server, classify.ClueDirectory)
	}
	again := func(what, name, version, want, clue string) {
		t.Helper()
		smb(name, version)
		w.exec(`INSERT INTO classify_queue (org_id, device_id, baseline) VALUES ('acme', 'files', true) ON CONFLICT DO NOTHING`)
		is(what, want, clue)
	}
	again("it only says a short name", "files", "10.0.14393", either, "port")
	again("it says another domain", "files.example.com", "10.0.14393", either, "port")
	again("it has been upgraded, and the directory lags", "files.example.test", "10.0.17763", "10 1809 or Server 2019", "port")
	again("the same again", "files.example.test", "10.0.14393", server, classify.ClueDirectory)
	w.service("files", 1, &enrichv1.Service{Port: 3389, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "rdp", Os: "Windows 10.0.14393", Data: "dns name: jump.example.test"})
	again("one of its ports is another machine's", "files.example.test", "10.0.14393", either, "port")
	w.exec(`DELETE FROM active_services WHERE port = 3389`)
	again("and closed", "files.example.test", "10.0.14393", server, classify.ClueDirectory)

	// Another computer was at the same adapter, as at a dock, or this one had another name before. What it says now decides.
	w.exec(`INSERT INTO directory_computers (org_id, source_id, object_id, dn, dns_host_name, cn, os, os_version, release, is_windows, disabled, first_read_at, last_read_at)
		VALUES ('acme', 'ad', 'c2', 'CN=TWO,DC=example,DC=test', 'two.example.test', 'TWO', 'Windows 11 Pro', '10.0 (26100)', 'Windows 11 24H2', true, false, $1, $1)`, w.now)
	place("c2", 1, w.now.Add(time.Minute))
	is("two computers at one adapter", server, classify.ClueDirectory)
	again("the other one is there", "two.example.test", "10.0.26100", "11 24H2 Pro", classify.ClueDirectory)
	// It gets the next release. That's only switched on, so it goes on saying the build below, and only the directory hears of the new one.
	w.exec(`UPDATE directory_computers SET os_version = '10.0 (26200)' WHERE object_id = 'c2'`)
	w.queued("files")
	is("the next release", "11 25H2 Pro", classify.ClueDirectory)
	w.exec(`UPDATE directory_computers SET disabled = true WHERE object_id = 'c2'`)
	is("nobody knows which", "11 24H2, 11 25H2, 11 26H2 or Server 2025", "port")
	w.exec(`UPDATE directory_computers SET disabled = false, os_version = '10.0 (26100)' WHERE object_id = 'c2'`)
	is("and back", "11 24H2 Pro", classify.ClueDirectory)
	again("and gone", "files.example.test", "10.0.14393", server, classify.ClueDirectory)
	w.exec(`DELETE FROM directory_computer_places WHERE object_id = 'c2'`)
	w.queued("files")
	is("the other one is forgotten", server, classify.ClueDirectory)

	// This computer is switched off, and another one has its adapter. DNS still leads here, and nobody has found the other one yet.
	again("another one with the same build", "new.example.test", "10.0.14393", either, "port")
	w.exec(`DELETE FROM active_services WHERE device_id = 'files'`)
	w.exec(`INSERT INTO classify_queue (org_id, device_id, baseline) VALUES ('acme', 'files', true) ON CONFLICT DO NOTHING`)
	w.now = w.now.Add(cooldown)
	w.work()
	if n := w.count(`SELECT count(*) FROM device_facts WHERE device_id = 'files' AND (clue = $1 OR version <> '')`, classify.ClueDirectory); n != 0 {
		t.Errorf("another one that says nothing has %d facts of the one that's off", n)
	}
	again("the first one is on again", "files.example.test", "10.0.14393", server, classify.ClueDirectory)

	// Somebody turns the directory off, and on again.
	w.exec(`UPDATE directory_computer_sources SET enabled = false`)
	w.queued("files")
	is("turned off", either, "port")
	w.exec(`UPDATE directory_computer_sources SET enabled = true`)
	w.queued("files")
	is("turned on", server, classify.ClueDirectory)
	w.exec(`UPDATE directory_computer_sources SET last_good_at = now()`)
	w.queued() // that it has been read is nothing new

	// The computer moves on to another device. What it is there, that one has to say itself.
	w.exec(`UPDATE directory_computer_places SET ended_at = $1 WHERE object_id = 'c1'`, w.now)
	place("c1", 2, w.now.Add(2*time.Hour))
	is("it's another device now", either, "port")
	if n := w.count(`SELECT count(*) FROM device_facts WHERE device_id = 'other'`); n != 0 {
		t.Errorf("the other device has %d facts from a name alone", n)
	}
	w.exec(`DELETE FROM directory_computer_places WHERE mac = $1::text::macaddr`, macOf(2).String())
	w.exec(`UPDATE directory_computer_places SET ended_at = NULL`)
	is("back", server, classify.ClueDirectory)

	// Two servers swap their names, as when one takes over from the other. Both are looked at in one go.
	w.exec(`INSERT INTO directory_computer_places (org_id, object_id, mac, first_at, last_at) SELECT 'acme', 'c2', $1::text::macaddr, $2, $2`, macOf(2).String(), w.now)
	w.work()
	w.exec(`UPDATE directory_computer_places SET ended_at = $1`, w.now)
	w.queued("files", "other")
	w.exec(`INSERT INTO directory_computer_places (org_id, object_id, mac, first_at, last_at) VALUES ('acme', 'c1', $1::text::macaddr, $3, $3), ('acme', 'c2', $2::text::macaddr, $3, $3)
		ON CONFLICT (org_id, object_id, mac) DO UPDATE SET last_at = EXCLUDED.last_at, ended_at = NULL`, macOf(2).String(), macOf(1).String(), w.now.Add(3*time.Hour))
	again("the new name", "two.example.test", "10.0.26100", "11 24H2 Pro", classify.ClueDirectory)
	w.exec(`DELETE FROM directory_computer_places WHERE object_id = 'c2' OR ended_at IS NOT NULL`)
	w.exec(`UPDATE directory_computer_places SET mac = $1::text::macaddr`, macOf(1).String())
	again("and back", "files.example.test", "10.0.14393", server, classify.ClueDirectory)

	// Somebody deletes the directory from Panoptes.
	w.exec(`DELETE FROM directory_computer_sources`)
	w.queued("files")
	is("no directory any more", either, "port")
}

// A laptop on which nothing answers signs in to the network with its own account. Then it's the computer that the directory has under the same
// ID, and runs what that one does. Each thing that this takes is taken away, and put back. Nobody puts a device into the queue here: whatever
// changes has to do that itself, for all devices that it's about.
func TestIntegrationAComputerThatSignsIn(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	const account, another = "S-1-5-21-1-2-3-1104", "S-1-5-21-1-2-3-1105"
	w.device("laptop", 1, "")
	w.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'east', 'East', 'east')`)
	// signs is a sign-in as package nps stores it, and then the hourly run.
	signs := func(n int, account, how string, at time.Time) {
		t.Helper()
		if at.After(w.now) {
			w.now = at
		}
		w.exec(`INSERT INTO signin_days AS d (org_id, server_id, mac, kind, identity_key, policy, day, first_at, last_at, total, number, ticks, account, nas, nas_address, port, authentication, provider, proven_at)
			VALUES ('acme', 'east', $1::text::macaddr, 'computer', $2, '', ($3::timestamptz AT TIME ZONE 'UTC')::date, $3, $3, 1, 1, 1, $2, '', '', 'Wi-Fi', $4, 'Windows', CASE WHEN $4 IN ('EAP', 'PEAP') THEN $3::timestamptz END)
			ON CONFLICT (org_id, server_id, mac, kind, identity_key, policy, day) DO UPDATE SET last_at = EXCLUDED.last_at, authentication = EXCLUDED.authentication, proven_at = greatest(d.proven_at, EXCLUDED.proven_at)`,
			macOf(n).String(), account, at, how)
		var id string
		if err := w.pool.QueryRow(w.ctx, `SELECT device_id FROM device_macs WHERE mac = $1::text::macaddr`, macOf(n).String()).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if err := whose.One(w.ctx, w.pool, "acme", w.now, id); err != nil {
			t.Fatal(err)
		}
	}
	runs := func(what string, want map[string]string) {
		t.Helper()
		w.now = w.now.Add(cooldown)
		w.work()
		for id, want := range want {
			got := ""
			if err := w.pool.QueryRow(w.ctx, `SELECT coalesce(max(concat_ws(' ', value, version, clue, rule, CASE WHEN probably THEN '?' END)), '') FROM device_facts WHERE device_id = $1 AND fact = 'os'`, id).Scan(&got); err != nil || got != want {
				t.Errorf("%s: %s runs %q (%v), want %q", what, id, got, err, want)
			}
		}
	}
	const by = " directory " + classify.BySignIn
	const eleven, server, nothing = "windows 11 24H2 Enterprise" + by, "windows Server 2016 Standard" + by, ""
	laptop := func(runs string) map[string]string { return map[string]string{"laptop": runs} }
	w.work()

	// Until somebody has checked it, an account is only a name.
	first := w.now
	signs(1, account, "Unauthenticated", first)
	w.queued("laptop")
	runs("no directory", laptop(nothing))
	w.exec(`INSERT INTO directory_computer_sources (org_id, source_id, name, config, secret, enabled) VALUES ('acme', 'ad', 'Office AD', '{}', '\x00', true), ('acme', 'copy', 'Its copy', '{}', '\x00', true)`)
	w.exec(`INSERT INTO directory_computers (org_id, source_id, object_id, object_sid, dn, dns_host_name, os, os_version, release, is_windows, disabled, first_read_at, last_read_at)
		VALUES ('acme', 'ad', 'c1', $1, 'CN=PC-1,DC=example,DC=test', 'pc-1.example.test', 'Windows 11 Enterprise', '10.0 (26100)', 'Windows 11 24H2', true, false, $2, $2),
			('acme', 'ad', 'c2', '', 'CN=PC-2,DC=example,DC=test', 'pc-2.example.test', 'Windows 11 Enterprise', '10.0 (26100)', 'Windows 11 24H2', true, false, $2, $2)`, account, w.now)
	w.queued("laptop")
	runs("nobody has checked it", laptop(nothing))
	signs(1, account, "Extension", first.Add(time.Hour))
	w.queued() // that's nothing new on this day
	signs(1, account, "PEAP", first.Add(2*time.Hour))
	w.queued("laptop")
	runs("the first proof, later that day", laptop(eleven))
	signs(1, account, "Unauthenticated", first.Add(3*time.Hour))
	w.queued()
	w.exec(`UPDATE directory_computers SET dns_host_name = 'pc-01.example.test' WHERE object_id = 'c1'`)
	w.queued("laptop")
	runs("another one without a proof takes nothing away", laptop(eleven))

	for what, change := range map[string][2]string{
		"disabled":           {`UPDATE directory_computers SET disabled = true WHERE object_id = 'c1'`, `UPDATE directory_computers SET disabled = false WHERE object_id = 'c1'`},
		"nobody may read it": {`UPDATE directory_computers SET disabled = NULL WHERE object_id = 'c1'`, `UPDATE directory_computers SET disabled = false WHERE object_id = 'c1'`},
		"gone":               {`UPDATE directory_computers SET gone_at = now() WHERE object_id = 'c1'`, `UPDATE directory_computers SET gone_at = NULL WHERE object_id = 'c1'`},
		"an unknown build":   {`UPDATE directory_computers SET os_version = '10.0 (99999)' WHERE object_id = 'c1'`, `UPDATE directory_computers SET os_version = '10.0 (26100)' WHERE object_id = 'c1'`},
		"turned off":         {`UPDATE directory_computer_sources SET enabled = false WHERE source_id = 'ad'`, `UPDATE directory_computer_sources SET enabled = true WHERE source_id = 'ad'`},
		"it has another ID":  {`UPDATE directory_computers SET object_sid = 'S-1-5-21-9-9-9-1104' WHERE object_id = 'c1'`, `UPDATE directory_computers SET object_sid = 'S-1-5-21-1-2-3-1104' WHERE object_id = 'c1'`},
		"it has none":        {`UPDATE directory_computers SET object_sid = '' WHERE object_id = 'c1'`, `UPDATE directory_computers SET object_sid = 'S-1-5-21-1-2-3-1104' WHERE object_id = 'c1'`},
		"two computers with one ID": {`INSERT INTO directory_computers (org_id, source_id, object_id, object_sid, dn, os, os_version, is_windows, disabled, first_read_at, last_read_at)
			VALUES ('acme', 'copy', 'c9', 'S-1-5-21-1-2-3-1104', 'CN=PC-1,DC=copy,DC=test', 'Windows 10 Pro', '10.0 (19045)', true, false, now(), now())`, `DELETE FROM directory_computers WHERE object_id = 'c9'`},
	} {
		w.exec(change[0])
		w.queued("laptop")
		runs(what, laptop(nothing))
		w.exec(change[1])
		w.queued("laptop")
		runs(what+" no more", laptop(eleven))
	}

	// It's installed anew as a server, and its date of support counts.
	w.exec(`UPDATE directory_computers SET os = 'Windows Server 2016 Standard', os_version = '10.0 (14393)' WHERE object_id = 'c1'`)
	w.queued("laptop")
	runs("installed anew", laptop(server))
	if n := w.count(`SELECT count(*) FROM device_support WHERE device_id = 'laptop' AND ends IS NOT NULL AND NOT probable`); n != 1 {
		t.Errorf("%d dates of support, want 1", n)
	}
	w.exec(`UPDATE directory_computers SET os = 'Windows 11 Enterprise', os_version = '10.0 (26100)' WHERE object_id = 'c1'`)
	runs("and back", laptop(eleven))

	// The same laptop on a cable is another device, and both are right. The same goes for a third one. With a fourth one, somebody has copied it.
	for n, id := range map[int]string{2: "cable", 3: "third", 4: "fourth"} {
		w.device(id, n, "")
	}
	w.work()
	signs(2, account, "PEAP", w.now)
	w.queued("cable", "laptop")
	signs(3, account, "PEAP", w.now)
	w.queued("cable", "laptop", "third")
	runs("on three devices", map[string]string{"laptop": eleven, "cable": eleven, "third": eleven})
	signs(4, account, "PEAP", w.now)
	w.queued("cable", "fourth", "laptop", "third")
	runs("on four devices", map[string]string{"laptop": nothing, "cable": nothing, "third": nothing, "fourth": nothing})
	// The third one turns out to be the laptop, too, and then it's another device again.
	w.exec(`UPDATE device_macs SET device_id = 'laptop' WHERE device_id = 'third'`)
	w.queued("cable", "fourth", "laptop", "third")
	runs("two of them are one", map[string]string{"laptop": eleven, "cable": eleven, "fourth": eleven, "third": nothing})
	w.exec(`UPDATE device_macs SET device_id = 'third' WHERE mac = $1::text::macaddr`, macOf(3).String())
	w.queued("cable", "fourth", "laptop", "third")
	runs("four again", map[string]string{"laptop": nothing, "cable": nothing, "third": nothing, "fourth": nothing})
	// Another computer signs in on the fourth one: that's a dock, which says nothing about how many the account is on.
	signs(4, another, "PEAP", w.now)
	w.queued("cable", "fourth", "laptop", "third")
	runs("the fourth one is a dock", map[string]string{"laptop": eleven, "cable": eleven, "third": eleven, "fourth": nothing})
	w.exec(`DELETE FROM device_macs WHERE mac = $1::text::macaddr`, macOf(4).String())
	w.queued("cable", "fourth", "laptop", "third")
	w.work()

	// Another computer is on the laptop's own adapter, and two weeks later it has long been away.
	at := w.now.Add(time.Hour)
	signs(1, another, "Unauthenticated", at)
	w.queued("cable", "laptop", "third")
	runs("another one is there", map[string]string{"laptop": nothing, "cable": eleven})
	w.now = at.Add(15 * 24 * time.Hour)
	signs(1, account, "EAP", w.now)
	w.queued("cable", "laptop", "third")
	runs("another one 15 days before, and with a certificate", laptop(eleven))

	// It stays as long as the device is off. If it's there for a month without signing in, it goes by itself.
	last := w.now
	w.exec(`DELETE FROM signin_days`) // they only stay for 90 days, and what they proved stays longer
	w.now = last.Add(100 * 24 * time.Hour)
	runs("100 days later, and off since", laptop(eleven))
	w.exec(`UPDATE devices SET last_seen = $1 WHERE device_id = 'laptop'`, last.Add(29*24*time.Hour))
	w.now = w.now.Add(25 * time.Hour)
	runs("seen 29 days later", laptop(eleven))
	w.exec(`UPDATE devices SET last_seen = $1 WHERE device_id = 'laptop'`, last.Add(31*24*time.Hour))
	w.now = w.now.Add(25 * time.Hour)
	runs("seen 31 days later", laptop(nothing))
	signs(1, account, "PEAP", w.now)
	runs("it signs in again", laptop(eleven))

	// Somebody deletes the sign-in server, and what it has said.
	w.exec(`DELETE FROM signin_servers`)
	w.queued("cable", "laptop", "third")
	runs("nobody has said that it signed in", map[string]string{"laptop": nothing, "cable": nothing})
}

// What came in since the last hourly run isn't anywhere yet that would take it back. So it doesn't count until then, and if somebody deletes the
// sign-in server before that, it never does.
func TestIntegrationASignInThatNobodyHasNoted(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	const account = "S-1-5-21-1-2-3-1104"
	w.device("laptop", 1, "")
	w.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'east', 'East', 'east')`)
	w.exec(`INSERT INTO directory_computer_sources (org_id, source_id, name, config, secret, enabled) VALUES ('acme', 'ad', 'Office AD', '{}', '\x00', true)`)
	w.exec(`INSERT INTO directory_computers (org_id, source_id, object_id, object_sid, dn, os, os_version, is_windows, disabled, first_read_at, last_read_at)
		VALUES ('acme', 'ad', 'c1', $1, 'CN=PC-1,DC=example,DC=test', 'Windows 11 Enterprise', '10.0 (26100)', true, false, $2, $2)`, account, w.now)
	known := func(when string, want int) {
		t.Helper()
		// Something else has it looked at again, as happens all the time.
		w.now = w.now.Add(cooldown)
		w.says(1, "mdns", "office"+when, Said{Service: "_ipp._tcp"})
		w.work()
		if n := w.count(`SELECT count(*) FROM device_facts WHERE device_id = 'laptop' AND rule = $1`, classify.BySignIn); n != want {
			t.Errorf("%s: %d facts by its sign-in, want %d", when, n, want)
		}
	}
	signs := func() {
		t.Helper()
		w.exec(`INSERT INTO signin_days (org_id, server_id, mac, kind, identity_key, policy, day, first_at, last_at, total, number, ticks, account, nas, nas_address, port, authentication, provider, proven_at)
			VALUES ('acme', 'east', $1::text::macaddr, 'computer', $2, '', ($3::timestamptz AT TIME ZONE 'UTC')::date, $3, $3, 1, 1, 1, $2, '', '', 'Wi-Fi', 'PEAP', 'Windows', $3)`, macOf(1).String(), account, w.now)
	}
	signs()
	known("before the run", 0)
	w.exec(`DELETE FROM signin_servers`)
	known("its server is gone before the run", 0)
	w.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'east', 'East', 'east')`)
	signs()
	if err := whose.One(w.ctx, w.pool, "acme", w.now, "laptop"); err != nil {
		t.Fatal(err)
	}
	known("after the run", 1)
	w.exec(`DELETE FROM signin_servers`)
	w.queued("laptop")
	known("its server is gone after the run", 0)
}

// Whatever changes about a MAC address brings all devices of its computers into the queue at once, in their order. While somebody has the first
// one of them, whoever waits for it holds none of the others yet, or two could wait for each other.
func TestIntegrationComputersAreQueuedInOrder(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for n, id := range map[int]string{1: "b-laptop", 2: "a-cable", 3: "c-spare", 4: "d-other"} {
		w.device(id, n, "")
	}
	w.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'east', 'East', 'east')`)
	w.exec(`INSERT INTO signin_seen (org_id, server_id, mac, kind, identity_key, account, first_at, last_at, whole, policies)
		SELECT 'acme', 'east', m.mac, 'computer', 'S-1-5-21-1-2-3-1104', 'PC-1$', $1, $1, true, '{}' FROM device_macs m WHERE device_id <> 'd-other'`, w.now)
	w.work()
	w.exec(`INSERT INTO classify_queue (org_id, device_id, baseline) SELECT org_id, device_id, false FROM devices`)
	for what, sql := range map[string]string{
		"the first one loses its address":     `DELETE FROM device_macs WHERE device_id = 'a-cable'`,
		"another one gets it":                 `UPDATE device_macs SET device_id = 'd-other' WHERE device_id = 'a-cable'`,
		"the last one loses its address":      `DELETE FROM device_macs WHERE device_id = 'c-spare'`,
		"several lose theirs, the last first": `WITH last AS (DELETE FROM device_macs WHERE device_id = 'c-spare') DELETE FROM device_macs WHERE device_id IN ('b-laptop', 'd-other')`,
		"its sign-ins go":                     `DELETE FROM signin_seen WHERE mac = (SELECT mac FROM device_macs WHERE device_id = 'c-spare')`,
	} {
		first, err := w.pool.Begin(w.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := first.Exec(w.ctx, `SELECT 1 FROM classify_queue WHERE device_id = 'a-cable' FOR UPDATE`); err != nil {
			t.Fatal(err)
		}
		second, err := w.pool.Begin(w.ctx)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := second.Exec(w.ctx, sql)
			done <- err
		}()
		for end, waits := time.Now().Add(20*time.Second), false; !waits; time.Sleep(10 * time.Millisecond) {
			if err := w.pool.QueryRow(w.ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, int32(first.Conn().PgConn().PID())).Scan(&waits); err != nil { //nolint:gosec // a process ID
				t.Fatal(err)
			}
			if time.Now().After(end) {
				t.Fatalf("%s: it doesn't wait for the first device", what)
			}
		}
		if _, err := w.pool.Exec(w.ctx, `SELECT 1 FROM classify_queue WHERE device_id <> 'a-cable' FOR UPDATE NOWAIT`); err != nil {
			t.Errorf("%s: while it waits for the first device, it holds another one: %v", what, err)
		}
		if err := first.Rollback(w.ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Errorf("%s: %v", what, err)
		}
		if err := second.Rollback(w.ctx); err != nil {
			t.Fatal(err)
		}
	}
}
