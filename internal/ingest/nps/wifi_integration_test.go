//go:build integration

package nps

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestIntegrationSignInWifi(t *testing.T) {
	pool, ctx := setup(t), t.Context()
	now := time.Now().UTC().Truncate(time.Second)
	number := int64(0)
	on := func(name string, ago time.Duration) Record {
		r := sample(now.Add(-ago))
		number++
		r.Number, r.NAS = number, "ap-lobby"
		if name != "" {
			r.CalledStationID = "02-00-5E-00-53-10:" + name
		}
		return r
	}
	send := func(key string, records ...Record) {
		t.Helper()
		if a, err := Import(ctx, pool, key, post(t, records...), now); err != nil || a.Accepted != len(records) || a.Refused != 0 {
			t.Fatalf("%+v %v", a, err)
		}
	}
	// want is what's known of a MAC address, as "name since last by", with times in minutes before now.
	want := func(what, mac, want string) {
		t.Helper()
		var got string
		if err := pool.QueryRow(ctx, `SELECT coalesce((SELECT concat_ws(' ', name, round(extract(epoch FROM $2 - since) / 60), round(extract(epoch FROM $2 - last_at) / 60), server_id, nas, host(nas_address))
			FROM signin_wifi WHERE org_id = 'acme' AND mac = $1::text::macaddr), '')`, mac, now).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	const other, stranger = "02:00:5e:00:53:02", "02:00:5e:00:53:03"

	send("one", on("", 100*time.Minute))
	want("a script from before", testMAC, "")
	send("one", on("Staff", 90*time.Minute), on("Staff", 80*time.Minute))
	want("two on the same", testMAC, "Staff 90 80 one ap-lobby 192.0.2.1")
	send("two", on("Staff", 70*time.Minute))
	want("another server", testMAC, "Staff 90 70 two ap-lobby 192.0.2.1")
	send("one", on("Guests", 85*time.Minute))
	want("one that arrives late", testMAC, "Staff 90 70 two ap-lobby 192.0.2.1")
	send("one", on("Guests", 60*time.Minute))
	want("another Wi-Fi", testMAC, "Guests 60 60 one ap-lobby 192.0.2.1")
	send("one", on("Staff", 50*time.Minute), on("Guests", 40*time.Minute), on("Guests", 30*time.Minute))
	want("there and back", testMAC, "Guests 40 30 one ap-lobby 192.0.2.1")
	wired, refused := on("Lab", 20*time.Minute), on("Lab", 19*time.Minute)
	wired.Port = "Ethernet"
	refused.Event, refused.Host = 6273, "host/PC-042.example.net"
	odd := on("", 18*time.Minute)
	odd.CalledStationID = "02-00-5E-00-53-10:Exam\x00ple"
	odd.NASAddress = "not an address"
	send("one", wired, refused, odd, on("", 17*time.Minute))
	want("a cable, a refusal, and two without a name", testMAC, "Guests 40 30 one ap-lobby 192.0.2.1")
	strange := on("Guests", 16*time.Minute)
	strange.NASAddress = "not an address"
	send("one", strange)
	want("an access point without an address", testMAC, "Guests 40 16 one ap-lobby")
	if got, err := Device(ctx, pool, "acme", "a"); err != nil || len(got) == 0 || got[0].Account != `EXAMPLE\sam` {
		t.Errorf("the sign-ins of the device: %+v %v", got, err)
	}

	// Whoever isn't in the inventory yet waits, and the name does too. One without a name can't be stored with what it has instead.
	waits, spoilt := on("Lab", 15*time.Minute), on("", 14*time.Minute)
	waits.MAC, spoilt.MAC = stranger, stranger
	spoilt.CalledStationID = "02-00-5E-00-53-10:\x00"
	send("one", waits, spoilt)
	want("a stranger", stranger, "")
	if _, err := pool.Exec(ctx, `INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1, 'b')`, stranger); err != nil {
		t.Fatal(err)
	}
	if err := Maintain(ctx, pool, now); err != nil {
		t.Fatal(err)
	}
	want("a stranger who's known now", stranger, "Lab 15 15 one ap-lobby 192.0.2.1")

	// A limit on the days isn't one on this.
	if _, err := pool.Exec(ctx, `UPDATE signin_servers SET budget_day = $1, day_rows = $2, new_people = $3 WHERE server_id = 'one'`, now, mostRows, newPeople); err != nil {
		t.Fatal(err)
	}
	full := on("Lab", 13*time.Minute)
	full.MAC = other
	send("one", full)
	want("above the limit", other, "Lab 13 13 one ap-lobby 192.0.2.1")

	// Its rows go with a server, and by themselves after 90 days.
	if _, err := pool.Exec(ctx, `UPDATE signin_wifi SET server_id = 'two', last_at = $1, since = $1 WHERE mac = $2::text::macaddr`, now.Add(-91*day), stranger); err != nil {
		t.Fatal(err)
	}
	if err := Maintain(ctx, pool, now); err != nil {
		t.Fatal(err)
	}
	want("after 90 days", stranger, "")
	want("before that", other, "Lab 13 13 one ap-lobby 192.0.2.1")
	if _, err := pool.Exec(ctx, `DELETE FROM signin_servers WHERE server_id = 'one'`); err != nil {
		t.Fatal(err)
	}
	want("without the server", other, "")
}

// Scripts and centers don't come up to date together. A center takes what it doesn't know, and an older one does the same with
// the name of the Wi-Fi: it reads records just like this, only without the field.
func TestIntegrationSignInFieldsNobodyKnows(t *testing.T) {
	pool, now := setup(t), time.Now().UTC().Truncate(time.Second)
	raw := func(number int, more string) json.RawMessage {
		return json.RawMessage(fmt.Sprintf(`{"Event":6272,"Number":%d,"At":%q,"MAC":"02-00-5E-00-53-01","Port":"Wi-Fi","NAS":"ap-lobby","NASAddress":"192.0.2.1","Authentication":"PEAP","Provider":"Windows",
			"Computer":false,"HostSyntax":false,"SID":"S-1-5-21-1-2-3-4","Account":"EXAMPLE\\sam","Policy":"Staff"%s}`, number, now.Format(time.RFC3339), more))
	}
	p := post(t)
	p.Records = []json.RawMessage{
		raw(1, ""),
		raw(2, `,"Later":"text","More":{"a":[1,null]},"Count":7`),
		raw(3, `,"CalledStationID":"02-00-5E-00-53-10:`+strings.Repeat("a", 9000)+`"`),
		raw(4, `,"CalledStationID":"02-00-5E-00-53-10:Example"`),
	}
	if a, err := Import(t.Context(), pool, "one", p, now); err != nil || a.Accepted != 4 || a.Refused != 0 {
		t.Fatalf("%+v %v", a, err)
	}
	var total int
	var name string
	if err := pool.QueryRow(t.Context(), `SELECT (SELECT sum(total) FROM signin_days), (SELECT name FROM signin_wifi)`).Scan(&total, &name); err != nil || total != 4 || name != "Example" {
		t.Errorf("%d sign-ins, on %q, %v", total, name, err)
	}
}

// told is what the search index has. If the device was somewhere else since its last sign-in, nobody knows what that is.
func TestIntegrationSignInAfterAMove(t *testing.T) {
	pool, ctx, now := setup(t), t.Context(), time.Now().UTC().Truncate(time.Second)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	number := int64(0)
	again := func(when string, ago time.Duration, want string) {
		t.Helper()
		r := sample(now.Add(-ago))
		number++
		r.Number, r.CalledStationID = number, "02-00-5E-00-53-10:Staff"
		if _, err := Import(ctx, pool, "one", post(t, r), now); err != nil {
			t.Fatal(err)
		}
		var told string
		if err := pool.QueryRow(ctx, `SELECT coalesce(told, '?') FROM signin_wifi`).Scan(&told); err != nil || told != want {
			t.Errorf("%s: told is %q, want %q, %v", when, told, want, err)
		}
		exec(`UPDATE signin_wifi SET told = 'Staff'`)
	}
	exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'switch', 1, 'infrastructure', 'active', now(), false, now(), now(), now())`)
	again("the first one", 60*time.Minute, "?")
	again("the same again", 50*time.Minute, "Staff")
	exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES ('acme', $1::text::macaddr, 40, 'sw', 'switch', '1', $2, $2, true)`, testMAC, now.Add(-45*time.Minute))
	again("it was somewhere else", 40*time.Minute, "?")
	again("and stays there", 30*time.Minute, "Staff")
}
