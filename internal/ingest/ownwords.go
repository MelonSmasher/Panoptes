package ingest

import (
	"net/netip"
	"slices"

	"github.com/melonsmasher/panoptes/internal/classify/devices"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/parsers/mdns"
	"github.com/melonsmasher/panoptes/internal/parsers/ssdp"
)

// ownWords returns what the batch's senders say about themselves, for working out what kind of
// devices they are. The services in passive_services won't do for that: anyone on the link can
// announce one for any address there. So this has only
//
//   - what a packet itself says, without what was heard before,
//   - about an address that the packet's sender has,
//   - from a sender that isn't a reflector: that would repeat what others say about it, too.
func (e *evidence) ownWords(who holders, reflectors map[place]bool) []devices.Announcement {
	var all []devices.Announcement
	add := func(h heard, kind, name string, s devices.Said) {
		at, _ := hold(h.at, h.received)
		all = append(all, devices.Announcement{Space: h.space, MAC: h.srcMAC, Kind: kind, Name: name, Said: s, At: at})
	}
	for i := range e.services {
		a := &e.services[i]
		if a.srcMAC.IsZero() || reflectors[placeOf(a.heard)] {
			continue
		}
		mine := func(addrs []netip.Addr) bool {
			return slices.ContainsFunc(addrs, func(ip netip.Addr) bool {
				if !e.local(a.heard, ip) {
					return false
				}
				d := who.DeviceAt(a.key(ip), a.when())
				return d != nil && slices.ContainsFunc(d.MACs, func(m identity.DeviceMAC) bool { return m.MAC == a.srcMAC })
			})
		}
		switch {
		case a.mdns != nil:
			places := map[string][]netip.Addr{}
			for _, x := range a.instances {
				places[x.Key()] = x.Addrs
			}
			for _, x := range mdns.Assemble(mdns.Claims(a.mdns.GetMessage())) {
				if x.SRV == nil && x.TXT == nil || !mine(places[x.Key()]) {
					continue
				}
				s := devices.Said{Service: x.Service, Label: x.Label}
				if x.TXT != nil {
					s.Text = map[string]string{}
					for _, t := range x.TXT.GetEntries() {
						if _, known := s.Text[mdns.Key(t.GetKey())]; !known { // if one repeats, the first counts
							s.Text[mdns.Key(t.GetKey())] = clean(string(t.GetValue()))
						}
					}
				}
				add(a.heard, "mdns", x.Key(), s)
			}
		case a.ssdp != nil:
			if ip, ok := ssdp.Addr(a.ssdp); ok && ssdp.Announces(a.ssdp) && a.ssdp.GetUsn() != "" && mine([]netip.Addr{ip}) {
				add(a.heard, "upnp", ssdp.Key(a.ssdp.GetUsn()), devices.Said{Type: ssdp.Type(a.ssdp), Server: a.ssdp.GetServer()})
			}
		case a.netbios.name != "" && !a.netbios.elsewhere:
			add(a.heard, "netbios", "", devices.Said{Hostname: a.netbios.name})
		}
	}
	for _, c := range e.clients {
		// A relay passes on what a client says, and so could anybody else.
		if c.mac == c.srcMAC && c.vendorClass+c.fingerprint+c.hostname != "" {
			add(c.heard, "dhcp", "", devices.Said{Hostname: c.hostname, Class: c.vendorClass, Options: c.fingerprint})
		}
	}
	for _, c := range e.v6clients {
		add(c.heard, "dhcp", "", devices.Said{V6Enterprise: c.enterprise, V6Class: c.class, V6Options: c.options})
	}
	return all
}
