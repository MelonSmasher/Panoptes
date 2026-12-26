//go:build integration

package results

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// ssh puts an SSH server at an address that a device has, with a host key. key is a letter that stands for one, or "" if it hasn't
// shown any.
func (w *world) ssh(device, ip string, port int, key string) {
	w.t.Helper()
	data := "SSH-2.0-OpenSSH_9.6"
	if key != "" {
		data += "\nKey type: ssh-ed25519\nKey: AAAA\nFingerprint: SHA256:" + strings.Repeat(key, 43) + "\n\nKex Algorithms:\n\tcurve25519-sha256"
	}
	w.said(device, ip, "tcp", port, "ssh", data)
}

func (w *world) said(device, ip, transport string, port int, protocol, data string) {
	w.t.Helper()
	w.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, data, service, worker_id, first_seen, since, last_seen)
		SELECT 'acme', 'lan', b.ip, $3, $4, b.generation, $1, $5, $6, '', 'w1', now(), now(), now() FROM bindings b WHERE b.device_id = $1 AND b.address_space_id = 'lan' AND host(b.ip) = $2 AND b.closed_at IS NULL
		ON CONFLICT (org_id, address_space_id, ip, transport, port) DO UPDATE SET data = EXCLUDED.data, generation = EXCLUDED.generation, device_id = EXCLUDED.device_id`, device, ip, transport, port, protocol, data)
}

// noted looks for shared keys, and returns who has one and with how many others, and who is indexed again for it.
func (w *world) noted() (shared, told string) {
	w.t.Helper()
	w.exec(`DELETE FROM outbox`)
	if err := w.r.noteSharedKeys(w.t.Context()); err != nil {
		w.t.Fatal(err)
	}
	list := func(sql string) string {
		var out string
		if err := w.pool.QueryRow(w.t.Context(), sql).Scan(&out); err != nil {
			w.t.Fatal(err)
		}
		return out
	}
	return list(`SELECT coalesce(string_agg(device_id || ' ' || left(right(fingerprint, 1), 1) || others, ', ' ORDER BY device_id, fingerprint), '') FROM shared_host_keys`),
		list(`SELECT coalesce(string_agg(DISTINCT split_part(subject, '.', 3), ' '), '') FROM outbox WHERE subject LIKE 'idx.%'`)
}

func TestIntegrationSharedHostKeys(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	for i, id := range []string{"one", "two", "three", "alone", "mute", "gone", "liar"} {
		w.device(id)
		w.bind(id, "lan", fmt.Sprintf("192.0.2.%d", 11+i))
	}
	want := func(when, shared, told string) {
		t.Helper()
		if is, heard := w.noted(); is != shared || heard != told {
			t.Errorf("%s: %q share a key and %q are indexed again, want %q and %q", when, is, heard, shared, told)
		}
	}
	w.ssh("one", "192.0.2.11", 22, "a")
	w.ssh("alone", "192.0.2.14", 22, "b")
	w.ssh("mute", "192.0.2.15", 22, "")
	want("everybody has their own", "", "")

	// The same one at two ports, or two addresses, of a device is its own.
	w.bind("one", "lan", "192.0.2.41")
	w.ssh("one", "192.0.2.11", 2222, "a")
	w.ssh("one", "192.0.2.41", 22, "a")
	want("one device, three times", "", "")

	w.ssh("two", "192.0.2.12", 2222, "a")
	want("a clone", "one a1, two a1", "one two")
	want("nothing has changed", "one a1, two a1", "")
	w.ssh("three", "192.0.2.13", 22, "a")
	w.ssh("three", "192.0.2.13", 2222, "b")
	want("another one, with two keys", "alone b1, one a2, three a2, three b1, two a2", "alone three") // the others have been marked already

	// A server can say what it likes in its first line, but it has no other.
	w.said("liar", "192.0.2.17", "tcp", 22, "ssh", "SSH-2.0-x Fingerprint: SHA256:"+strings.Repeat("a", 43))
	want("somebody who only says so", "alone b1, one a2, three a2, three b1, two a2", "")

	// Who's gone doesn't count, and neither does an address that somebody else has by now.
	w.exec(`UPDATE devices SET status = 'stale' WHERE device_id = 'two'`)
	w.unbind("lan", "192.0.2.14")
	want("two have gone", "one a1, three a1", "alone three two") // three b too
	w.ssh("three", "192.0.2.13", 22, "c")
	want("a new key", "", "one three")
}

// Several devices in the inventory can be the same gear, or a pair that's like one.
func TestIntegrationSharedHostKeysOfTheSameGear(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`)
	add := func(id, ip string) {
		w.device(id)
		w.bind(id, "lan", ip)
		w.ssh(id, ip, 22, "a")
	}
	engine := func(id, ip, engine string) {
		w.said(id, ip, "udp", 161, "snmp", "SNMPv3\nengine ID: "+engine+"\nengine boots: 3")
	}
	want := func(when, shared string) {
		t.Helper()
		if is, _ := w.noted(); is != shared {
			t.Errorf("%s: %q, want %q", when, is, shared)
		}
	}
	const ofRouter, ofAnother, random = "800007db0300005e005301", "800007db0300005e005302", "80001f8804deadbeef00112233"
	for i, id := range []string{"router", "router-lab", "router-guests"} {
		ip := fmt.Sprintf("192.0.2.%d", 21+i)
		add(id, ip)
		engine(id, ip, ofRouter)
	}
	want("the addresses of a router", "")
	add("other", "192.0.2.31")
	engine("other", "192.0.2.31", ofAnother)
	want("another one with its key", "other a3, router a1, router-guests a1, router-lab a1")
	w.exec(`DELETE FROM active_services WHERE device_id <> 'none'`)

	// Machines that were cloned have the same engine too, only that it isn't made of anything.
	add("clone-1", "192.0.2.51")
	add("clone-2", "192.0.2.52")
	engine("clone-1", "192.0.2.51", random)
	engine("clone-2", "192.0.2.52", random)
	want("clones", "clone-1 a1, clone-2 a1")
	w.exec(`DELETE FROM active_services WHERE device_id <> 'none'`)

	for i, id := range []string{"left", "right", "third"} {
		ip := fmt.Sprintf("192.0.2.%d", 61+i)
		add(id, ip)
		w.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES ('acme', $1, $1, $2::text::inet, 'hq', 'lan', $1)`, id, ip)
	}
	want("three switches", "left a2, right a2, third a2")
	w.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at, mlag_peers) VALUES ('acme', 'left', now(), '[{"name": "right", "ip": "192.0.2.62"}]')`)
	want("two of them are a pair", "left a1, right a1, third a2")
	w.exec(`UPDATE infrastructure_devices SET split_into = 'third' WHERE infrastructure_device_id = 'left'`)
	want("the third is a part of a stack that has split", "right a1, third a1")
	// The pair can know each other by another address.
	w.exec(`UPDATE infrastructure_state SET mlag_peers = '[{"name": "", "ip": "198.51.100.62"}, {"name": "x", "ip": ""}]'`)
	want("nobody has that address", "left a1, right a2, third a1")
	w.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) VALUES ('acme', 'right', 'lan', '198.51.100.62', 1)`)
	want("the pair by another address", "right a1, third a1")
}

// It's looked at every five minutes, so it has to be cheap where thousands of servers have a key each and some hundred share one.
func TestIntegrationManyHostKeys(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := newWorldOn(t, d, Config{})
	const servers = 20_000
	w.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'd' || n, 1, 'mac', 'active', now(), false, now(), now(), now() FROM generate_series(1, $1::integer) n`, servers)
	w.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
		SELECT 'acme', 'b' || n, 'lan', '10.0.0.0'::inet + n, 'd' || n, 1, now(), now(), '30 minutes' FROM generate_series(1, $1::integer) n`, servers)
	w.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, data, service, worker_id, first_seen, since, last_seen)
		SELECT 'acme', 'lan', '10.0.0.0'::inet + n, 'tcp', 22, 1, 'd' || n, 'ssh', E'SSH-2.0-x\nFingerprint: SHA256:' || CASE WHEN n % 40 = 0 THEN 'shared' ELSE md5(n::text) END || repeat(E'\nmore', 300), '', 'w1', now(), now(), now()
		FROM generate_series(1, $1::integer) n`, servers)
	d.Analyze(t)
	var took []time.Duration
	for range 4 {
		began := time.Now()
		if err := w.r.noteSharedKeys(t.Context()); err != nil {
			t.Fatal(err)
		}
		took = append(took, time.Since(began).Round(time.Millisecond))
	}
	t.Logf("%d servers, of which %d share a key: the first time it took %v, and then %v", servers, servers/40, took[0], took[1:])
	if fastest := slices.MinFunc(took[1:], cmp.Compare[time.Duration]); fastest > 5*time.Second {
		t.Errorf("it takes %v", fastest)
	}
	devices := map[bool]string{true: "d40", false: "d41"}
	for shares, id := range devices {
		var others int
		if err := w.pool.QueryRow(t.Context(), `SELECT coalesce(sum(others), 0) FROM shared_host_keys WHERE device_id = $1`, id).Scan(&others); err != nil || (others == servers/40-1) != shares {
			t.Errorf("%s shares its key with %d others, %v", id, others, err)
		}
	}
}

// The index of the services by their keys is for exactly the expression that the search uses, or it's of no use.
func TestIntegrationHostKeyIndex(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	var is string
	if err := w.pool.QueryRow(t.Context(), `SELECT pg_get_indexdef('active_services_host_key'::regclass)`).Scan(&is); err != nil {
		t.Fatal(err)
	}
	expression := strings.TrimPrefix(inventory.HostKey("s"), "substring(s.data FROM ")
	if expression = strings.TrimSuffix(expression, ")"); !strings.Contains(is, expression) {
		t.Errorf("the index is %s, without %s", is, expression)
	}
}
