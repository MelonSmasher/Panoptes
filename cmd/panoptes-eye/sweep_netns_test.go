//go:build integration && netns

package main

import (
	"bytes"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/fixtures"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// addPolled puts three devices on VLAN 30, and has an eye poll them: a switch that carries the
// VLAN and forgets who has answered after a minute, one that doesn't have the VLAN, and a
// router. Each gets its own namespace MAC approved. The eye gets to know with its next config.
func (l *lab) addPolled(t *testing.T, poller string) {
	t.Helper()
	for _, d := range []struct{ recorded, mac, address string }{
		{"access-switch", "00:00:5e:00:53:05", "192.0.2.5"}, {"old-switch", "00:00:5e:00:53:06", "192.0.2.6"}, {"router", "00:00:5e:00:53:01", "192.0.2.1"},
	} {
		l.addPolledSwitch(t, poller, d.recorded, d.recorded, d.mac, d.address, true)
	}
}

// addPolledSwitch puts one SNMPv2c device on VLAN 30 and returns its simulated agent. When
// approve is true, its namespace MAC is approved so the server lets an eye on that attached
// network read it; when false, the server keeps the community string back.
func (l *lab) addPolledSwitch(t *testing.T, poller, id, fixture, mac, address string, approve bool) *snmptest.Agent {
	t.Helper()
	const community = "made-up"
	keys := server.NewDeviceSecrets(enrolltest.Secrets(t))
	walk, err := fixtures.Read("snmp-decoders/" + fixture + "/default.walk")
	if err != nil {
		t.Fatal(err)
	}
	view, err := snmptest.ParseWalk(bytes.NewReader(walk))
	if err != nil {
		t.Fatal(err)
	}
	if id == "access-switch" {
		view.Set("1.3.6.1.2.1.17.4.2.0", snmptest.Int(60))
	}
	agent := snmptest.New(t, snmptest.Options{Community: community, Contexts: map[string]*snmptest.View{"": view}})
	l.addHost(30, mac, address+"/24").Do(t, func() { agent.ServeAt(t, netip.AddrPortFrom(netip.MustParseAddr(address), 161)) })
	sealed, err := keys.SealCredentials(&enrollv1.SnmpCredentials{Kind: &enrollv1.SnmpCredentials_Community{
		Community: &enrollv1.SnmpCommunity{Community: community},
	}}, "acme", id)
	if err != nil {
		t.Fatal(err)
	}
	approved := []string{}
	if approve {
		approved = []string{mac}
	}
	l.Tx(t, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), `
			INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
			VALUES ('acme', $1, $1, $2, 'hq', 'home', $3)`, id, address, poller); err != nil {
			return err
		}
		_, err := tx.Exec(t.Context(), `
			INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, approved_macs)
			VALUES ('acme', $1, $2, 'v2c', $3::macaddr[])`, id, sealed, approved)
		return err
	})
	return agent
}

// reads returns when a table of a polled device was read.
func (in *inbox) reads(device string, m envelopev1.Method) (at []time.Time) {
	for _, s := range in.snapshots(m) {
		if h := s.GetHeader(); h.GetTarget().GetDevice().GetInfrastructureDeviceId() == device && h.GetTarget().GetDevice().GetContext() == nil && s.GetChunkIndex() == 0 {
			at = append(at, h.GetStartedAt().AsTime())
		}
	}
	return at
}

// After a real sweep of a VLAN, the eye reads the forwarding table of the switch that carries it
// before the switch forgets who has answered, although it isn't due for minutes. This one forgets
// after a minute. It leaves alone a switch that doesn't have the VLAN, a router that has just
// been read, and an SNMPv2c switch on that attached network without an approved MAC.
func TestNetnsSwitchesAreReadAfterASweep(t *testing.T) {
	if !enter(t) {
		return
	}
	l := newLab(t, enrolltest.Options{})
	vlan := l.addVLAN(30, "192.0.2.2/24")
	l.setGuard(guards(vlan))
	l.enroll(newEye)
	l.addPolled(t, l.id)
	unapproved := l.addPolledSwitch(t, l.id, "unapproved-switch", "old-switch", "00:00:5e:00:53:07", "192.0.2.7", false)
	in := l.listen()
	l.addRange("office", "192.0.2.0/24", vlan) // which tells the eye about all of it
	l.start()

	const fdb, arp = envelopev1.Method_METHOD_SNMP_FDB, envelopev1.Method_METHOD_SNMP_NEIGHBORS
	eventually(t, long, "all of them are read for the first time", func() bool {
		return len(in.reads("access-switch", fdb)) > 0 && len(in.reads("old-switch", fdb)) > 0 && len(in.reads("router", arp)) > 0
	})
	eventually(t, long, "the VLAN is swept", func() bool { return in.swept("office") > 0 })
	// The same table isn't read twice within a minute, whatever happens.
	eventually(t, 100*time.Second, "the switch is read again", func() bool { return len(in.reads("access-switch", fdb)) > 1 })
	var swept time.Time
	for _, s := range in.snapshots(envelopev1.Method_METHOD_ARP_SWEEP) {
		if at := s.GetHeader().GetCompletedAt().AsTime(); s.GetHeader().GetComplete() && (swept.IsZero() || at.Before(swept)) {
			swept = at
		}
	}
	at := in.reads("access-switch", fdb)
	if gap := at[1].Sub(at[0]); at[1].Before(swept) || gap < 50*time.Second || gap > 2*time.Minute {
		t.Errorf("the switch was read %v after the first time, and the sweep was over %v after that; it's due every 5 minutes", gap, swept.Sub(at[0]))
	}
	if a, b := len(in.reads("old-switch", fdb)), len(in.reads("router", arp)); a != 1 || b != 1 {
		t.Errorf("the switch without the VLAN was read %d times, and the router %d times, want once", a, b)
	}
	if got := len(unapproved.Requests()) + len(unapproved.Refused()); got != 0 {
		t.Errorf("the switch without an approved MAC got %d SNMP requests, want none", got)
	}
	if got := len(in.reads("unapproved-switch", fdb)) + len(in.reads("unapproved-switch", envelopev1.Method_METHOD_SNMP_SYSTEM)); got != 0 {
		t.Errorf("the switch without an approved MAC produced %d reads, want none", got)
	}
	var withheld string
	if err := l.DB.App.QueryRow(t.Context(), `SELECT withheld FROM infrastructure_snmp WHERE org_id = 'acme' AND infrastructure_device_id = 'unapproved-switch'`).Scan(&withheld); err != nil {
		t.Fatal(err)
	}
	if withheld != string(mayuse.NoApprovedMAC) {
		t.Errorf("the switch without an approved MAC has withheld=%q, want %q", withheld, mayuse.NoApprovedMAC)
	}
}

// One eye sweeps, and another one polls the switches. They never hear from each other, so ingest
// tells the second one when the first one's sweep is over.
func TestNetnsAnotherEyeReadsTheSwitchesAfterASweep(t *testing.T) {
	if !enter(t) {
		return
	}
	l := newLab(t, enrolltest.Options{})
	l.startIngest(t)
	vlan := l.addVLAN(30, "192.0.2.2/24")
	l.setGuard(guards(vlan))
	// Both are on the same host, which makes no difference to either.
	west := &lab{
		Installation: l.Installation, t: t, eyeNS: l.eyeNS, switchNS: l.switchNS, hosts: 100,
		stateDir: filepath.Join(t.TempDir(), "west"), guardDir: l.guardDir, ingesting: true,
	}
	l.enroll(newEye)
	west.enroll(newEye, "--name", "West")
	west.addPolled(t, west.id)
	l.Tx(t, func(tx pgx.Tx) error {
		_, err := l.Configs.Write(t.Context(), tx, "acme", west.id, 0)
		return err
	})
	in := l.listen()
	west.start()

	const fdb, arp = envelopev1.Method_METHOD_SNMP_FDB, envelopev1.Method_METHOD_SNMP_NEIGHBORS
	eventually(t, long, "ingest knows which switch has the VLAN", func() bool {
		var known bool
		if err := l.DB.App.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM infrastructure_vlans WHERE infrastructure_device_id = 'access-switch' AND vlan = 30)
			OR EXISTS (SELECT 1 FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-switch' AND (pvid = 30 OR 30 = ANY(tagged_vlans) OR 30 = ANY(untagged_vlans)))`).Scan(&known); err != nil {
			t.Fatal(err)
		}
		return known && len(in.reads("access-switch", fdb)) > 0 && len(in.reads("old-switch", fdb)) > 0 && len(in.reads("router", arp)) > 0
	})
	l.addRange("office", "192.0.2.0/24", vlan)
	l.start()
	eventually(t, long, "the first eye sweeps the VLAN", func() bool { return in.swept("office") > 0 })
	for _, s := range in.snapshots(envelopev1.Method_METHOD_ARP_SWEEP) {
		if got := s.GetHeader().GetTarget().GetRange().GetVlanId(); got != 30 {
			t.Errorf("the sweep says that it was in VLAN %d", got)
		}
	}
	// The first eye sees the switches, so none of them loses its login. That's checked once a minute, shortly before the switch is read
	// again.
	eventually(t, 100*time.Second, "the second eye reads the switch again", func() bool {
		var withheld string
		if err := l.DB.App.QueryRow(t.Context(), `SELECT coalesce(string_agg(infrastructure_device_id || ': ' || withheld, ', '), '') FROM infrastructure_snmp WHERE withheld <> ''`).Scan(&withheld); err != nil {
			t.Fatal(err)
		}
		if withheld != "" {
			t.Fatalf("logins are kept back from the second eye: %s", withheld)
		}
		return len(in.reads("access-switch", fdb)) > 1
	})
	at := in.reads("access-switch", fdb)
	if gap := at[1].Sub(at[0]); gap < 50*time.Second || gap > 150*time.Second {
		t.Errorf("the switch was read again after %v; it's due every 5 minutes, and never within a minute", gap)
	}
	if a, b := len(in.reads("old-switch", fdb)), len(in.reads("router", arp)); a != 1 || b != 1 {
		t.Errorf("the switch without the VLAN was read %d times, and the router %d times, want once", a, b)
	}
}
