package identity_test

import (
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Rule: the primary name is the first available of the name a user set, DHCP option 12,
// the mDNS host name, the NetBIOS name, then reverse DNS.
// Rule: device.hostname_changed fires when it changes. A device's first name isn't a
// change.
func TestHostnamePriority(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA))
	step := func(n identity.NameObservation, primary, events string) {
		t.Helper()
		ch := l.names(n)
		l.want(string(n.Source)+" event", types(ch.Events), events)
		l.want(string(n.Source)+" primary", l.device(macA).PrimaryName().Name, primary)
	}
	l.lookups(looked(1, ip1, "host-1.example.com"))
	l.want("reverse DNS primary", l.device(macA).PrimaryName().Name, "host-1.example.com")
	step(named(identity.NameNetBIOS, 2, macA, "HOST-1"), "HOST-1", "hostname_changed")
	step(named(identity.NameMDNS, 3, ip1, "printer.local"), "printer.local", "hostname_changed")
	step(named(identity.NameDHCP, 4, macA, "front-desk"), "front-desk", "hostname_changed")
	step(named(identity.NameMDNS, 5, ip1, "printer-2.local"), "front-desk", "")
	step(named(identity.NameDHCP, 6, macA, "back-desk"), "back-desk", "hostname_changed")
	l.want("the last event", l.events[len(l.events)-1], identity.Event{
		Type: identity.EventHostnameChanged, Device: l.device(macA).ID, At: at(6), OldName: "front-desk", NewName: "back-desk",
	})

	d := l.device(macA)
	d.Names = append(d.Names, identity.Name{Source: identity.NameUser, Name: "Reception", First: at(7), Last: at(7)})
	l.store.PutDevice(d)
	step(named(identity.NameDHCP, 8, macA, "side-desk"), "Reception", "")
}

// Rule: names are compared after lower-casing and dropping any trailing domain (.local,
// .home.arpa, the search domain).
func TestNamesAreComparedWithoutTheirDomain(t *testing.T) {
	t.Parallel()
	for name, events := range map[string]string{
		"NAS":                 "",
		"nas.local":           "",
		"nas.local.":          "",
		"nas.home.arpa":       "",
		"Nas.Lan.Example":     "",
		"nas.example.org":     "hostname_changed",
		"nas-2":               "hostname_changed",
		"local":               "hostname_changed",
		"lan.example":         "hostname_changed",
		"nas.other.home.arpa": "hostname_changed",
	} {
		l := newLab(t, func(c *identity.Config) { c.SearchDomains = []string{"lan.example.", "example"} })
		l.apply(arp(0, ip1, macA))
		l.names(named(identity.NameDHCP, 1, macA, "nas"))
		l.want("nas, then "+name, types(l.names(named(identity.NameDHCP, 2, macA, name)).Events), events)
	}
}

// Rule: names that arrive through a reflector never count.
func TestDroppedNames(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA), arp(0, ip3, vrrp))
	reflected := named(identity.NameMDNS, 1, ip1, "other.local")
	reflected.Reflected = true
	noTime := named(identity.NameMDNS, 1, ip1, "x")
	noTime.ObservedAt = time.Time{}
	ch := l.names(
		reflected,
		named(identity.NameDHCP, 1, macA, " \x00"),
		named(identity.NameUser, 1, macA, "only a user can set this"),
		named("guess", 1, macA, "x"),
		noTime,
		named(identity.NameMDNS, 1, "fe80::1", "x"),
		named(identity.NameDHCP, 1, macB, "unknown-mac"),
		named(identity.NameMDNS, 1, ip2, "unknown-address"),
		named(identity.NameMDNS, 1, ip3, "gateway"),
		named(identity.NameRDNS, 1, macA, "has a type of its own"),
	)
	l.want("dropped", ch.DroppedNames, []identity.Drop{
		{Index: 0, Reason: identity.DropReflected},
		{Index: 1, Reason: identity.DropBadName},
		{Index: 2, Reason: identity.DropBadName},
		{Index: 3, Reason: identity.DropBadName},
		{Index: 4, Reason: identity.DropNoTime},
		{Index: 5, Reason: identity.DropNoAddress},
		{Index: 6, Reason: identity.DropNoDevice},
		{Index: 7, Reason: identity.DropNoDevice},
		{Index: 8, Reason: identity.DropNoDevice},
		{Index: 9, Reason: identity.DropBadName},
	})
	l.want("names", l.device(macA).Names, []identity.Name(nil))
}

// Rule: mDNS records join the owner of the address inside the record, through that
// address's binding, and never count as confirmed-alive evidence.
func TestNamesJoinThroughTheBinding(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA))
	l.apply(arp(100, ip1, macB))
	late := named(identity.NameMDNS, 20, ip1, "a.local")
	late.ReceivedAt = at(110)
	l.names(late, named(identity.NameMDNS, 110, ip1, "b.local"))
	l.want("who had the address then", l.device(macA).PrimaryName().Name, "a.local")
	l.want("who has it now", l.device(macB).PrimaryName().Name, "b.local")
	l.want("last_seen", l.device(macB).LastSeen, at(100))

	ch := l.names(named(identity.NameMDNS, 150, ip1, "c.local"))
	l.want("a name for a time nobody was seen", ch.DroppedNames, []identity.Drop{{Index: 0, Reason: identity.DropNoDevice}})
}

// Rule: every name records which eye reported it, with first and last seen times.
func TestNameProvenance(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA))
	second := named(identity.NameDHCP, 20, macA, "nas")
	second.Reporter = "eye2"
	l.names(named(identity.NameDHCP, 10, macA, "nas"), second)
	l.want("names", l.device(macA).Names, []identity.Name{
		{Source: identity.NameDHCP, MAC: mac(macA), Space: "s1", Name: "nas", Reporter: "eye2", First: at(10), Last: at(20)},
	})
}

// A provisional device's names follow the same window rule as its other evidence when a
// MAC turns up, except that what a user named it stays.
func TestNamesOfAProvisionalDevice(t *testing.T) {
	t.Parallel()
	for _, merge := range []bool{false, true} {
		l := newLab(t)
		if merge {
			l.apply(arp(0, ip2, macA))
		}
		l.apply(answer(0, ip1, noSource()))
		l.apply(answer(60, ip1))
		l.names(named(identity.NameMDNS, 1, ip1, "old.local"))
		l.want("name", l.provisional(ip1).PrimaryName().Name, "old.local")
		p := l.provisional(ip1)
		p.Names = append(p.Names, identity.Name{Source: identity.NameUser, Name: "Lab door", First: at(2), Last: at(2)})
		l.store.PutDevice(p)
		l.names(named(identity.NameNetBIOS, 61, ip1, "DOOR"))

		ch := l.apply(arp(70, ip1, macA))
		var got []string
		for _, n := range l.device(macA).Names {
			got = append(got, string(n.Source)+":"+n.Name)
		}
		l.want("names that came along", got, []string{"user:Lab door", "netbios:DOOR"})
		for _, ev := range ch.Events {
			if ev.Type == identity.EventHostnameChanged {
				t.Errorf("merge=%v: a hostname change was announced: %+v", merge, ev)
			}
		}
	}
}

// Rule: a browser's calls over WebRTC announce a random UUID as a host name. That's nobody's name, so the
// computer keeps its own.
func TestNamesThatBrowsersMakeUp(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA))
	l.names(named(identity.NameMDNS, 1, ip1, "reception.local"))
	for i, name := range []string{"0b0f1c5e-5d3a-4c5f-9a57-1f6c2f1f0a11.local", "0B0F1C5E-5D3A-4C5F-9A57-1F6C2F1F0A12.local."} {
		ch := l.names(named(identity.NameMDNS, 2+i, ip1, name))
		l.want(name+": events", types(ch.Events), "")
		l.want(name+": dropped", ch.DroppedNames, []identity.Drop{{Reason: identity.DropBadName}})
		l.want(name+": the device's name", l.device(macA).PrimaryName().Name, "reception.local")
	}
	// Somebody can call a machine by its UUID, and then it's in DHCP too. And this one isn't a UUID.
	l.names(named(identity.NameMDNS, 5, ip1, "0b0f1c5e-5d3a-4c5f-9a57.local"))
	l.want("not a UUID", l.device(macA).PrimaryName().Name, "0b0f1c5e-5d3a-4c5f-9a57.local")
	l.names(named(identity.NameDHCP, 6, macA, "0b0f1c5e-5d3a-4c5f-9a57-1f6c2f1f0a11"))
	l.want("over DHCP", l.device(macA).PrimaryName().Name, "0b0f1c5e-5d3a-4c5f-9a57-1f6c2f1f0a11")
}

// Whoever goes back to an older version finds names in the database from sources that it doesn't know.
func TestNamesFromUnknownSourcesComeLast(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	unknown := identity.Name{Source: "from_later", Name: "unknown", Last: at.Add(time.Hour)}
	for _, s := range []identity.NameSource{identity.NameUser, identity.NameDHCP, identity.NameMDNS, identity.NameNetBIOS, identity.NameRDNS} {
		d := identity.Device{Names: []identity.Name{unknown, {Source: s, Name: "known", Last: at}}}
		if got := d.PrimaryName(); got.Name != "known" {
			t.Errorf("%q counts before a name by %s", got.Name, s)
		}
	}
	if got := (identity.Device{Names: []identity.Name{unknown}}).PrimaryName(); got.Name != "unknown" {
		t.Errorf("on its own, it's %q", got.Name)
	}
}
