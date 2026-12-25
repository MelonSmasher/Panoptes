//go:build integration && netns

package main

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// Two eyes ask in one network, with the real program, bus and ingest. Both go through all of it once. An access point that's
// plugged in later is asked by both right after a sweep has found it, and what it says gets back to the server. Neither
// asks again because it has restarted, and nobody takes that for a run of the network.
func TestNetnsTwoEyesAskSomebodyNew(t *testing.T) {
	if !enter(t) {
		return
	}
	l := newLab(t, enrolltest.Options{})
	l.startIngest(t)
	vlan := l.addVLAN(30, "192.0.2.2/24")
	l.setGuard(guards(vlan))
	plug := func(mac, ip, engine string) {
		t.Helper()
		agent := snmptest.New(t, snmptest.Options{
			EngineID: []byte("\x80\x00\x7e\xd9\x04" + engine), Contexts: map[string]*snmptest.View{"": snmptest.NewView()},
			Users: []snmptest.User{{Name: "reader", Auth: snmptest.SHA256, AuthPassphrase: "a made-up passphrase", Priv: snmptest.AES128, PrivPassphrase: "another made-up one"}},
		})
		l.addHost(30, mac, ip+"/24").Do(t, func() { agent.ServeAt(t, netip.AddrPortFrom(netip.MustParseAddr(ip), 161)) })
	}
	plug("00:00:5e:00:53:01", "192.0.2.1", "core")
	in := l.listen()

	l.enroll(newEye)
	east := l.id
	l.start()
	l.addRange("east-office", "192.0.2.0/24", vlan)
	l.stateDir = filepath.Join(t.TempDir(), "west")
	l.enroll(newEye, "--name", "West")
	west := l.id
	second := l.start()
	l.addRange("west-office", "192.0.2.0/24", vlan)
	l.Tx(t, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), `INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks) VALUES ('acme', 'gear', 'home', '192.0.2.0/24', 'hq', true)`); err != nil {
			return err
		}
		if _, err := tx.Exec(t.Context(), `INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'gear', $1), ('acme', 'gear', $2)`, east, west); err != nil {
			return err
		}
		// Without a login for SNMPv3, nobody asks.
		if _, err := tx.Exec(t.Context(), `INSERT INTO snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'l', 'Gear', 'x', 'v3', 'reader', 'sha256', 'aes128')`); err != nil {
			return err
		}
		if _, err := tx.Exec(t.Context(), `INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'gear', 'l', 0)`); err != nil {
			return err
		}
		for _, eye := range []string{east, west} {
			if _, err := l.Configs.Write(t.Context(), tx, "acme", eye, 0); err != nil {
				return err
			}
		}
		return nil
	})
	count := func(sql string, args ...any) (n int) {
		t.Helper()
		if err := l.DB.App.QueryRow(t.Context(), sql, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	const (
		answers = `SELECT count(DISTINCT eye_id) FROM engine_answers WHERE ip = $1`
		runs    = `SELECT count(*) FROM collection_runs WHERE method = 'engine_discovery' AND complete`
	)
	eventually(t, 90*time.Second, "both have been through the network", func() bool { return count(runs) == 2 && count(answers, "192.0.2.1") == 2 })

	plug("00:00:5e:00:53:09", "192.0.2.9", "attic")
	eventually(t, 2*time.Minute, "a sweep finds the new one", func() bool {
		return count(`SELECT count(*) FROM bindings WHERE ip = '192.0.2.9' AND closed_at IS NULL`) == 1
	})
	// The server does this every minute by itself.
	l.Tx(t, func(tx pgx.Tx) error { return l.Configs.AskAtOnce(t.Context(), tx, "acme", time.Now()) })
	asked := time.Now()
	eventually(t, 75*time.Second, "both have asked it", func() bool { return count(answers, "192.0.2.9") == 2 })
	t.Logf("it took %v", time.Since(asked).Round(time.Millisecond))
	if n := count(`SELECT count(DISTINCT eye_id) FROM engine_asked WHERE ip = '192.0.2.9'`); n != 2 {
		t.Errorf("%d eyes are down as having asked it", n)
	}
	if n := count(runs); n != 2 {
		t.Errorf("%d runs of the network are noted, want the first two", n)
	}

	looks := func() (n int) {
		for _, s := range in.snapshots(envelopev1.Method_METHOD_ENGINE_DISCOVERY) {
			if s.GetHeader().GetTarget().GetAddresses() != nil {
				n++
			}
		}
		return n
	}
	before := looks()
	second.kill()
	l.start()
	time.Sleep(8 * time.Second)
	if n := looks(); n != before {
		t.Errorf("there are %d more looks after a restart", n-before)
	}
	if n := count(runs); n != 2 {
		t.Errorf("after a restart, there are %d runs", n)
	}
}
