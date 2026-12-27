//go:build integration

package devices

import (
	"testing"
	"time"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/classify"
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
	again("the other one is there", "two.example.test", "10.0.26100", "11 24H2", classify.ClueDirectory)
	// It gets the next release. That's only switched on, so it goes on saying the build below, and only the directory hears of the new one.
	w.exec(`UPDATE directory_computers SET os_version = '10.0 (26200)' WHERE object_id = 'c2'`)
	w.queued("files")
	is("the next release", "11 25H2", classify.ClueDirectory)
	w.exec(`UPDATE directory_computers SET disabled = true WHERE object_id = 'c2'`)
	is("nobody knows which", "11 24H2, 11 25H2, 11 26H2 or Server 2025", "port")
	w.exec(`UPDATE directory_computers SET disabled = false, os_version = '10.0 (26100)' WHERE object_id = 'c2'`)
	is("and back", "11 24H2", classify.ClueDirectory)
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
	again("the new name", "two.example.test", "10.0.26100", "11 24H2", classify.ClueDirectory)
	w.exec(`DELETE FROM directory_computer_places WHERE object_id = 'c2' OR ended_at IS NOT NULL`)
	w.exec(`UPDATE directory_computer_places SET mac = $1::text::macaddr`, macOf(1).String())
	again("and back", "files.example.test", "10.0.14393", server, classify.ClueDirectory)

	// Somebody deletes the directory from Panoptes.
	w.exec(`DELETE FROM directory_computer_sources`)
	w.queued("files")
	is("no directory any more", either, "port")
}
