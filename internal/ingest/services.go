package ingest

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/parsers/mdns"
	"github.com/melonsmasher/panoptes/internal/parsers/ssdp"
)

// announcement is a message about services, or about their end. It has one of mdns, ssdp and
// netbios.
type announcement struct {
	heard
	mdns    *envelopev1.MdnsEvent
	ssdp    *envelopev1.SsdpEvent
	netbios struct {
		name, workgroup string
		// elsewhere means that the sender isn't on the interface's own network, so its MAC is
		// another machine's.
		elsewhere bool
	}

	// instances are the services that an mDNS message is about, whole where possible, and ended
	// the ones that the message says are over.
	instances []*mdns.Instance
	ended     []ending
}

// when is the announcement's time, held back if the eye's clock is ahead.
func (a announcement) when() time.Time {
	t, _ := hold(a.at, a.received)
	return t
}

func (a announcement) key(ip netip.Addr) identity.AddrKey {
	return identity.AddrKey{Space: identity.SpaceID(a.space), IP: ip.Unmap()}
}

// service is a row of passive_services.
type service struct {
	device    identity.DeviceID
	protocol  string
	transport string
	port      int
	instance  string

	space, eye  string
	link        string // where it was announced. It isn't stored.
	ip          netip.Addr
	data        string
	fields      map[string]string
	first, last time.Time
	expires     time.Time // when it ends if nobody announces it again
}

// id is the row's key, and name is what a goodbye on the same link calls the service, on whatever
// device.
func (s service) id() string {
	return strings.Join([]string{string(s.device), s.protocol, s.transport, fmt.Sprint(s.port), s.instance}, "\x00")
}

func (s service) name() string {
	return strings.Join([]string{s.space, s.link, s.protocol, s.instance}, "\x00")
}

// maxInstance and maxField keep a service's row small: these texts come from the network.
const (
	maxInstance = 1024
	maxField    = 1024
	// maxRecordsPerSource is how many passive records one host may have on an interface. It has room
	// for an mDNS reflector, which honestly speaks for many hundreds of hosts, but stops one device
	// from filling the table. maxRecordsPerInterface is the backstop over all sources there.
	maxRecordsPerSource    = 4096
	maxRecordsPerInterface = 1 << 16

	// maxHomes is how many devices one service can be put down to. A host has a few addresses, and
	// those are one device's, or a few if it isn't known yet that they belong together. Whoever names
	// more could otherwise give every device on the network thousands of services with one packet.
	maxHomes = 4
	// maxServices is how many a device can have, and maxEnded how many of them that ended within a day
	// go into the history. Both are far above what real devices do.
	maxServices = 512
	maxEnded    = 1000
	// refreshed is how far an mDNS service's last_seen has to advance to be worth writing by itself.
	// Every message about a host is one about all of its services.
	refreshed = time.Minute
	// mdnsFreshness is how long an mDNS service lasts without being announced again. Mostly the eye notices long
	// before that nobody answers for it any more, but it only knows whom to ask for since it was started. It asks
	// everybody for what they have every hour.
	mdnsFreshness = 24 * time.Hour
)

// macArg is a MAC for a macaddr column, or NULL when it isn't known.
func macArg(m identity.MAC) any {
	if m.IsZero() {
		return nil
	}
	return m.String()
}

const knownMdns = `m.org_id = $1 AND m.eye_id = $2 AND m.interface = $3 AND m.protocol = 'mdns'`

// knownIface counts a source's records across protocols, so a host can't split a flood over mDNS
// and UPnP to double its room.
const knownIface = `m.org_id = $1 AND m.eye_id = $2 AND m.interface = $3`

// recordRoom is true when a passive record may be kept: it's already there (so a refresh goes
// through), or its source is below its own limit and the interface below the backstop. So one noisy
// host can't crowd out another's, and a flood can't wash out records that are already there. src,
// protocol, name, typ and address are the SQL for the row's values.
func recordRoom(perSource, perIface int, src, protocol, name, typ, address string) string {
	return fmt.Sprintf(`(EXISTS (SELECT 1 FROM passive_records m WHERE %[1]s AND m.protocol = %[5]s AND m.name = %[6]s AND m.type = %[7]s AND m.address = %[8]s)
		OR ((SELECT count(*) FROM passive_records m WHERE %[1]s AND m.src_mac IS NOT DISTINCT FROM %[2]s::macaddr) < %[3]d
			AND (SELECT count(*) FROM passive_records m WHERE %[1]s) < %[4]d))`,
		knownIface, src, perSource, perIface, protocol, name, typ, address)
}

func limited(s string, n int) string {
	s = clean(s)
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// ---------------------------------------------------------------- what was heard before

const (
	// remembered is how long a record is kept after its TTL ran out. By then, the eye has said
	// whether anyone still answers for it.
	remembered = time.Hour
	// goodbyeRemembered is how long a goodbye is, for announcements that arrive late.
	goodbyeRemembered = 24 * time.Hour
	// burst is how long an announcement takes that's spread over several packets.
	burst = time.Second
)

// recollect reads the batch's announcements together with what earlier ones on the same link
// said: which services they're about, and which ones are over.
func (e *evidence) recollect(ctx context.Context, tx pgx.Tx, reflectors map[place]bool) error {
	perSource := cmp.Or(e.cfg.caps.recordsPerSource, maxRecordsPerSource)
	perIface := cmp.Or(e.cfg.caps.recordsPerInterface, maxRecordsPerInterface)
	for i := range e.services {
		a := &e.services[i]
		var gone []string
		protocol := "mdns"
		switch u := a.mdns.GetUnanswered(); {
		case a.mdns.GetMessage() != nil:
			if err := a.assemble(ctx, tx, perSource, perIface); err != nil {
				return err
			}
			if err := e.loadHomesOf(ctx, tx, a.heard, a.addresses()); err != nil {
				return err
			}
			gone = mdns.Withdrawn(a.mdns.GetMessage())
		case u.GetType() == envelopev1.DnsRecordType_DNS_RECORD_TYPE_SRV:
			gone = []string{mdns.Key(u.GetName())} // only the SRV record is the service itself
		case ssdp.SaysGoodbye(a.ssdp) && a.ssdp.GetUsn() != "" && !reflectors[placeOf(a.heard)]:
			gone, protocol = []string{ssdp.Key(a.ssdp.GetUsn())}, "upnp"
		}
		for _, name := range gone {
			x := ending{heard: a.heard, protocol: protocol, instance: limited(name, maxInstance), reason: "goodbye", at: a.when()}
			if a.mdns.GetUnanswered() != nil {
				x.reason = "unanswered"
			}
			if protocol == "mdns" {
				// Several devices can have a service of one name. This is about the one at these
				// addresses.
				var err error
				if x.ips, err = a.addressesOf(ctx, tx, x.instance); err != nil {
					return err
				}
				if x.ips, err = e.locals(ctx, tx, a.heard, x.ips); err != nil {
					return err
				}
			}
			if err := x.remember(ctx, tx, perSource, perIface); err != nil {
				return err
			}
			a.ended = append(a.ended, x)
		}
	}
	return nil
}

// assemble puts the services in an mDNS message together: what the message says, and for the
// parts that it leaves out, what earlier messages on the same link said.
func (a *announcement) assemble(ctx context.Context, tx pgx.Tx, perSource, perIface int) error {
	claims := mdns.Claims(a.mdns.GetMessage())
	if len(claims) == 0 {
		return nil
	}
	if err := a.remember(ctx, tx, claims, perSource, perIface); err != nil {
		return err
	}
	names, hosts := map[string]bool{}, map[string]bool{}
	for _, r := range claims {
		switch r.GetData().(type) {
		case *envelopev1.MdnsRecord_Srv, *envelopev1.MdnsRecord_Txt:
			names[clean(mdns.Key(r.GetName()))] = true
		case *envelopev1.MdnsRecord_Ptr:
			names[clean(mdns.Key(r.GetPtr()))] = true
		case *envelopev1.MdnsRecord_Ip:
			hosts[clean(mdns.Key(r.GetName()))] = true
		}
	}
	records, err := a.recall(ctx, tx, slices.Sorted(maps.Keys(names)), slices.Sorted(maps.Keys(hosts)))
	if err != nil {
		return err
	}
	a.instances = mdns.Assemble(records)
	return nil
}

// remember keeps the records of a message for the ones that follow.
func (a *announcement) remember(ctx context.Context, tx pgx.Tx, claims []*envelopev1.MdnsRecord, perSource, perIface int) error {
	var names, hosts []string
	var types []int32
	var addrs, records [][]byte
	var expiries []time.Time
	at := a.when()
	seen := map[string]bool{}
	for _, r := range slices.Backward(claims) { // if one repeats, the last counts
		addr, host := []byte{}, ""
		switch d := r.GetData().(type) {
		case *envelopev1.MdnsRecord_Ip:
			addr = d.Ip
		case *envelopev1.MdnsRecord_Srv:
			host = mdns.Key(d.Srv.GetTarget())
		case *envelopev1.MdnsRecord_Txt:
		default:
			continue
		}
		name := clean(mdns.Key(r.GetName()))
		id := fmt.Sprintf("%s\x00%d\x00%x", name, r.GetType(), addr)
		if seen[id] || len(name) > maxInstance {
			continue
		}
		seen[id] = true
		b, err := proto.Marshal(r)
		if err != nil {
			return fmt.Errorf("ingest: %w", err)
		}
		expires := at // a goodbye
		if ttl := time.Duration(r.GetTtlSeconds()) * time.Second; ttl > 0 {
			expires = at.Add(min(ttl, 24*time.Hour) + remembered)
		}
		names, hosts, types = append(names, name), append(hosts, clean(host)), append(types, int32(r.GetType()))
		addrs, records, expiries = append(addrs, addr), append(records, b), append(expiries, expires)
	}
	if len(names) == 0 {
		return nil
	}
	// A host's addresses replace the ones it had before, unless they're part of the same
	// announcement. An old announcement doesn't bring those back.
	const known = knownMdns
	if _, err := tx.Exec(ctx, `DELETE FROM passive_records m WHERE `+known+` AND m.address <> '' AND m.name = ANY($4) AND m.heard_at < $5`,
		a.org, a.eye, a.iface, flushed(claims), at.Add(-burst)); err != nil {
		return fmt.Errorf("ingest: forgetting mDNS records: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO passive_records AS m
			(org_id, eye_id, interface, address_space_id, protocol, name, type, address, host, record, heard_at, expires_at, src_mac)
		SELECT $1::text, $2::text, $3::text, $4::text, 'mdns', r.name, r.type, r.address, nullif(r.host, ''), r.record, $5::timestamptz, r.expires_at, $13::macaddr
		FROM unnest($6::text[], $7::integer[], $8::bytea[], $9::text[], $10::bytea[], $11::timestamptz[]) AS r (name, type, address, host, record, expires_at)
		WHERE (r.address = '' OR NOT EXISTS (SELECT 1 FROM passive_records m WHERE `+known+` AND m.name = r.name AND m.type = r.type AND m.heard_at > $5::timestamptz + $12::interval))
			AND `+recordRoom(perSource, perIface, "$13", "'mdns'", "r.name", "r.type", "r.address")+`
		ON CONFLICT (org_id, eye_id, interface, protocol, name, type, address) DO UPDATE SET host = EXCLUDED.host, record = EXCLUDED.record,
			heard_at = EXCLUDED.heard_at, expires_at = EXCLUDED.expires_at, src_mac = EXCLUDED.src_mac
		WHERE m.heard_at <= EXCLUDED.heard_at`,
		a.org, a.eye, a.iface, a.space, at, names, types, addrs, hosts, records, expiries, burst, macArg(a.srcMAC)); err != nil {
		return fmt.Errorf("ingest: keeping mDNS records: %w", err)
	}
	return nil
}

// flushed returns the names whose addresses a message replaces.
func flushed(claims []*envelopev1.MdnsRecord) []string {
	list := []string{}
	for _, r := range claims {
		if r.GetIp() != nil && r.GetCacheFlush() {
			list = append(list, clean(mdns.Key(r.GetName())))
		}
	}
	return list
}

// recall returns every record that was known by then about these services, and about the
// services of these hosts.
func (a *announcement) recall(ctx context.Context, tx pgx.Tx, names, hosts []string) ([]*envelopev1.MdnsRecord, error) {
	rows, _ := tx.Query(ctx, `
		WITH known AS (SELECT * FROM passive_records WHERE org_id = $1 AND eye_id = $2 AND interface = $3 AND protocol = 'mdns' AND type <> 0
			AND expires_at > $4 AND heard_at <= $5),
		services AS (SELECT name, host FROM known WHERE host IS NOT NULL AND (name = ANY($6) OR host = ANY($7)))
		SELECT record FROM known WHERE name = ANY($6) OR name IN (SELECT name FROM services) OR name IN (SELECT host FROM services)
		ORDER BY heard_at, name, type, address`, a.org, a.eye, a.iface, a.when(), a.when().Add(burst), names, hosts)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*envelopev1.MdnsRecord, error) {
		var b []byte
		if err := row.Scan(&b); err != nil {
			return nil, err
		}
		var r envelopev1.MdnsRecord
		return &r, proto.Unmarshal(b, &r)
	})
	if err != nil {
		return nil, fmt.Errorf("ingest: recalling mDNS records: %w", err)
	}
	return list, nil
}

// addressesOf returns the addresses at which a service was known by then: its host's, and the
// sender's own.
func (a *announcement) addressesOf(ctx context.Context, tx pgx.Tx, name string) ([]netip.Addr, error) {
	ips := []netip.Addr{}
	if a.srcIP.IsValid() {
		ips = append(ips, a.srcIP.Unmap())
	}
	rows, _ := tx.Query(ctx, `SELECT DISTINCT h.address FROM passive_records s JOIN passive_records h ON h.org_id = s.org_id AND h.eye_id = s.eye_id
			AND h.interface = s.interface AND h.protocol = s.protocol AND h.name = s.host AND h.address <> '' AND h.heard_at <= $5
		WHERE s.org_id = $1 AND s.eye_id = $2 AND s.interface = $3 AND s.protocol = 'mdns' AND s.name = $4 AND s.host IS NOT NULL AND s.heard_at <= $5`,
		a.org, a.eye, a.iface, name, a.when().Add(burst))
	list, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		return nil, fmt.Errorf("ingest: finding a service's addresses: %w", err)
	}
	for _, b := range list {
		ips = append(ips, ipOf(b))
	}
	return ips, nil
}

// ---------------------------------------------------------------- who they're about

// addresses returns the addresses that an announcement is about.
func (a *announcement) addresses() []netip.Addr {
	switch {
	case a.mdns != nil:
		var list []netip.Addr
		for _, i := range a.instances {
			list = append(list, i.Addrs...)
		}
		return list
	case a.ssdp != nil:
		if ip, ok := ssdp.Addr(a.ssdp); ok {
			return []netip.Addr{ip}
		}
		return nil
	}
	return []netip.Addr{a.srcIP}
}

// named returns the addresses that are in the announcement itself.
func (a *announcement) named() []netip.Addr {
	if a.mdns == nil {
		return append(a.addresses(), a.srcIP)
	}
	list := []netip.Addr{a.srcIP}
	for _, h := range mdns.Hosts(a.mdns.GetMessage()) {
		list = append(list, h.Addrs...)
	}
	return list
}

// addressKeys returns the addresses whose holders the announcements need, and the earliest
// time that each needs one for.
func (e *evidence) addressKeys() map[identity.AddrKey]time.Time {
	keys := map[identity.AddrKey]time.Time{}
	for _, a := range e.services {
		for _, ip := range a.addresses() {
			k := a.key(ip)
			if !k.Bindable() || ip.IsUnspecified() || !e.local(a.heard, ip) {
				continue
			}
			if at, ok := keys[k]; !ok || a.when().Before(at) {
				keys[k] = a.when()
			}
		}
	}
	return keys
}

// holders is what the engine knows after a batch: whose an address was at a time.
type holders interface {
	DeviceAt(key identity.AddrKey, at time.Time) *identity.Device
}

// announced works out which services the announcements add, and whose they are.
func (e *evidence) announced(who holders) []service {
	var found []service
	for i := range e.services {
		a := &e.services[i]
		at := a.when()
		base := service{space: a.space, eye: a.eye, link: e.net.linkOf(a.eye, a.iface, a.space), first: at, last: at}
		held := map[netip.Addr]*identity.Device{} // many services can have the same addresses
		holder := func(ip netip.Addr) *identity.Device {
			d, known := held[ip]
			if !known {
				if e.local(a.heard, ip) {
					d = who.DeviceAt(a.key(ip), at)
				} else {
					e.ignore("address_elsewhere")
				}
				held[ip] = d
			}
			return d
		}
		// place adds the service to every device that has one of the addresses.
		place := func(s service, addrs []netip.Addr) {
			var homes []service
			for _, ip := range addrs {
				d := holder(ip)
				if d == nil || slices.ContainsFunc(homes, func(o service) bool { return o.device == d.ID }) {
					continue
				}
				s.device, s.ip = d.ID, ip.Unmap()
				homes = append(homes, s)
			}
			if len(homes) > maxHomes {
				e.ignore("service_of_too_many")
				homes = slices.DeleteFunc(homes, func(o service) bool { return !hasMAC(held[o.ip], a.srcMAC) })
			}
			if len(homes) == 0 {
				e.ignore("service_of_nobody_known")
			}
			found = append(found, homes...)
		}
		switch {
		case a.mdns != nil:
			for _, i := range a.instances {
				if i.SRV == nil || i.SRV.GetPort() == 0 || i.SRV.GetPort() > 65535 {
					continue // it isn't known yet where it is, or it isn't offered
				}
				s := base
				s.protocol, s.transport, s.port, s.instance = "mdns", i.Transport, int(i.SRV.GetPort()), limited(i.Key(), maxInstance)
				s.data = clean(i.Banner())
				s.expires = at.Add(mdnsFreshness)
				s.fields = map[string]string{"service": limited(i.Service, maxField), "name": limited(i.Label, maxField), "host": limited(mdns.HostName(i.SRV.GetTarget()), maxField)}
				place(s, i.Addrs)
			}
		case a.ssdp != nil:
			if usn := limited(ssdp.Key(a.ssdp.GetUsn()), maxInstance); usn != "" && ssdp.Announces(a.ssdp) {
				place(upnpService(a.ssdp, usn, base), a.addresses())
			}
		default:
			s := base
			s.protocol, s.transport, s.port = "netbios", "udp", 137
			s.fields = map[string]string{}
			if a.netbios.name != "" {
				s.fields["name"] = limited(a.netbios.name, maxField)
			}
			if a.netbios.workgroup != "" {
				s.fields["workgroup"] = limited(a.netbios.workgroup, maxField)
			}
			s.expires = at.Add(e.cfg.NetBIOSFreshness)
			place(s, a.addresses())
		}
	}
	return found
}

func hasMAC(d *identity.Device, mac identity.MAC) bool {
	return d != nil && slices.ContainsFunc(d.MACs, func(m identity.DeviceMAC) bool { return m.MAC == mac })
}

func placeOf(h heard) place { return place{h.space, h.srcMAC} }

const (
	defaultMaxAge = 30 * time.Minute // the least that UPnP allows
	longestMaxAge = 24 * time.Hour
)

// upnpService reads an SSDP announcement.
func upnpService(p *envelopev1.SsdpEvent, usn string, s service) service {
	s.protocol, s.transport, s.port, s.instance = "upnp", "udp", 1900, usn
	s.data = clean(ssdp.Banner(p))
	s.fields = map[string]string{}
	for field, value := range map[string]string{"nt": ssdp.Type(p), "usn": p.GetUsn(), "server": p.GetServer(), "location": p.GetLocation()} {
		if value != "" {
			s.fields[field] = limited(value, maxField)
		}
	}
	age := defaultMaxAge
	if p.MaxAgeSeconds != nil {
		age = min(time.Duration(p.GetMaxAgeSeconds())*time.Second, longestMaxAge)
	}
	s.expires = s.last.Add(age)
	return s
}

// ending says that a service is over.
type ending struct {
	heard
	protocol, instance, reason string
	at                         time.Time
	// ips are the addresses at which it is. nil: wherever it is, as far as that can be known on
	// the link where this was heard.
	ips []netip.Addr
}

// remember keeps the ending, for announcements from before it that arrive later.
func (e ending) remember(ctx context.Context, tx pgx.Tx, perSource, perIface int) error {
	if _, err := tx.Exec(ctx, `INSERT INTO passive_records AS m (org_id, eye_id, interface, address_space_id, protocol, name, type, heard_at, expires_at, src_mac)
		SELECT $1, $2, $3, $4, $5, $6, 0, $7, $8, $9::macaddr WHERE `+recordRoom(perSource, perIface, "$9", "$5", "$6", "0", "''")+`
		ON CONFLICT (org_id, eye_id, interface, protocol, name, type, address) DO UPDATE SET heard_at = EXCLUDED.heard_at, expires_at = EXCLUDED.expires_at, src_mac = EXCLUDED.src_mac
		WHERE m.heard_at < EXCLUDED.heard_at`, e.org, e.eye, e.iface, e.space, e.protocol, e.instance, e.at, e.at.Add(goodbyeRemembered), macArg(e.srcMAC)); err != nil {
		return fmt.Errorf("ingest: keeping a goodbye: %w", err)
	}
	return nil
}

// ---------------------------------------------------------------- the table

const serviceColumns = `device_id, protocol, transport, port, instance, address_space_id, ip, data, fields, reporter, first_seen, last_seen, expires_at`

func scanService(row pgx.CollectableRow) (service, error) {
	var s service
	var expires *time.Time
	err := row.Scan((*string)(&s.device), &s.protocol, &s.transport, &s.port, &s.instance, &s.space, &s.ip, &s.data, &s.fields, &s.eye, &s.first, &s.last, &expires)
	if expires != nil {
		s.expires = *expires
	}
	return s, err
}

// writeServices merges what was announced into the table, and ends what's over. Each of the
// devices is locked already, because the engine loaded it.
func (e *evidence) writeServices(ctx context.Context, tx *inventory.Tx, who holders) error {
	if found := e.announced(who); len(found) > 0 {
		if err := e.mergeServices(ctx, tx, string(e.batch.Org), found); err != nil {
			return err
		}
	}
	for _, a := range e.services {
		if err := a.stillThere(ctx, tx); err != nil {
			return err
		}
		for _, x := range a.ended {
			if err := e.endRecorded(ctx, tx, x); err != nil {
				return err
			}
			if x.ips == nil {
				ips, err := x.known(ctx, tx)
				if err != nil {
					return err
				}
				if x.ips, err = e.locals(ctx, tx, x.heard, ips); err != nil {
					return err
				}
			}
			if err := x.apply(ctx, tx); err != nil {
				return err
			}
		}
	}
	return nil
}

// endRecorded notes that a service has ended which isn't in the table, because the device was merged with another one that
// has the same. If it's known who has said so, it needn't have the address any more that it had then.
func (e *evidence) endRecorded(ctx context.Context, tx *inventory.Tx, x ending) error {
	ips, err := tx.RecordedAt(ctx, x.protocol, x.space, x.instance)
	if err != nil || len(ips) == 0 {
		return err
	}
	if x.ips != nil && x.srcMAC.IsZero() {
		ips = x.ips
	} else if ips, err = e.locals(ctx, tx, x.heard, ips); err != nil {
		return err
	}
	return tx.Goodbye(ctx, x.protocol, x.space, x.instance, ips, macArg(x.srcMAC), x.at)
}

// stillThere is for a host that only says that it has a service, and leaves out where: it needn't tell, and
// nobody asks for that if the eye has forgotten it. What's known of the service is as good as before.
func (a *announcement) stillThere(ctx context.Context, tx pgx.Tx) error {
	whole := map[string]bool{}
	for _, i := range a.instances {
		whole[i.Key()] = i.SRV != nil
	}
	var names []string
	for _, r := range mdns.Claims(a.mdns.GetMessage()) {
		if key := mdns.Key(r.GetPtr()); key != "" && r.GetTtlSeconds() > 0 && !whole[key] {
			names = append(names, limited(key, maxInstance))
		}
	}
	if len(names) == 0 || a.srcMAC.IsZero() {
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE passive_services s SET last_seen = $5, expires_at = $5::timestamptz + $6::interval
		WHERE org_id = $1 AND address_space_id = $2 AND protocol = 'mdns' AND instance = ANY($3) AND last_seen < $5::timestamptz - $7::interval
			AND EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = $1 AND m.device_id = s.device_id AND m.mac = $4)`,
		a.org, a.space, names, macArg(a.srcMAC), a.when(), mdnsFreshness, refreshed); err != nil {
		return fmt.Errorf("ingest: refreshing services: %w", err)
	}
	return nil
}

func (e *evidence) mergeServices(ctx context.Context, tx *inventory.Tx, org string, found []service) error {
	devices := map[string]bool{}
	for _, s := range found {
		devices[string(s.device)] = true
	}
	rows, _ := tx.Query(ctx, `SELECT `+serviceColumns+` FROM passive_services WHERE org_id = $1 AND device_id = ANY($2)`, org, slices.Sorted(maps.Keys(devices)))
	list, err := pgx.CollectRows(rows, scanService)
	if err != nil {
		return fmt.Errorf("ingest: loading services: %w", err)
	}
	have, changed := map[string]service{}, map[string]bool{}
	count := map[identity.DeviceID]int{}
	for _, s := range list {
		have[s.id()] = s
		count[s.device]++
	}
	over, err := e.endedServices(ctx, tx, org, found)
	if err != nil {
		return err
	}
	for _, s := range found {
		id := s.id()
		old, known := have[id]
		if !s.last.After(over.ended(s)) {
			continue // it ended after this, and the message came late or again
		}
		if !known {
			if count[s.device] >= maxServices {
				e.ignore("no_room_for_service")
				continue
			}
			count[s.device]++
		}
		merged := s
		if known {
			merged = old.merge(s)
		}
		if merged.protocol == "netbios" {
			merged.data = strings.TrimSpace(merged.fields["name"] + " " + merged.fields["workgroup"])
		}
		// What the index shows: not when, or through which eye.
		same := known && old.data == merged.data && maps.Equal(old.fields, merged.fields)
		if !same {
			tx.Touch(s.device)
		}
		if same && merged.protocol == "mdns" && old.ip == merged.ip && old.space == merged.space && old.first.Equal(merged.first) && merged.last.Sub(old.last) < refreshed {
			continue
		}
		have[id], changed[id] = merged, true
	}
	var spaces, instances []string
	var writes pgx.Batch
	for _, id := range slices.Sorted(maps.Keys(changed)) {
		s := have[id]
		fields, err := json.Marshal(s.fields)
		if err != nil {
			return fmt.Errorf("ingest: %w", err)
		}
		var expires *time.Time
		if !s.expires.IsZero() {
			expires = &s.expires
		}
		writes.Queue(`INSERT INTO passive_services (org_id, `+serviceColumns+`)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
			ON CONFLICT (org_id, device_id, protocol, port, transport, instance) DO UPDATE SET address_space_id = EXCLUDED.address_space_id,
				ip = EXCLUDED.ip, data = EXCLUDED.data, fields = EXCLUDED.fields, reporter = EXCLUDED.reporter,
				first_seen = EXCLUDED.first_seen, last_seen = EXCLUDED.last_seen, expires_at = EXCLUDED.expires_at`,
			org, s.device, s.protocol, s.transport, s.port, s.instance, s.space, s.ip, s.data, fields, s.eye, s.first, s.last, expires)
		if s.protocol == "mdns" {
			spaces, instances = append(spaces, s.space), append(instances, s.instance)
		}
	}
	if writes.Len() == 0 {
		return nil
	}
	if err := tx.SendBatch(ctx, &writes).Close(); err != nil {
		return fmt.Errorf("ingest: writing services: %w", err)
	}
	return endReplaced(ctx, tx, org, spaces, instances)
}

// endings says when services had last ended.
type endings struct {
	rows map[string]time.Time // by a row's ID
	// goodbyes are what was said on a link, by the services' names, and macs are whose word that
	// could be: the MACs of each device.
	goodbyes map[string][]goodbye
	macs     map[identity.DeviceID][]identity.MAC
}

type goodbye struct {
	at   time.Time
	from identity.MAC // zero if the eye noticed by itself
}

// ended returns when a service had last ended. Anybody can say goodbye in the name of somebody else,
// so it only counts from the device itself.
func (o endings) ended(s service) time.Time {
	last := o.rows[s.id()]
	macs := o.macs[s.device]
	for _, g := range o.goodbyes[s.name()] {
		if g.at.After(last) && (g.from.IsZero() || len(macs) == 0 || slices.Contains(macs, g.from)) {
			last = g.at
		}
	}
	return last
}

// endedServices finds out when the services that were announced had last ended.
func (e *evidence) endedServices(ctx context.Context, tx *inventory.Tx, org string, found []service) (endings, error) {
	first := found[0].last
	var devices, instances []string
	for _, s := range found {
		if s.last.Before(first) {
			first = s.last
		}
		devices, instances = append(devices, string(s.device)), append(instances, s.instance)
	}
	over := endings{rows: map[string]time.Time{}, goodbyes: map[string][]goodbye{}, macs: map[identity.DeviceID][]identity.MAC{}}
	var s service
	var at time.Time
	rows, _ := tx.Query(ctx, `SELECT device_id, protocol, transport, port, instance, ended_at FROM passive_service_history
		WHERE org_id = $1 AND device_id = ANY($2) AND ended_at >= $3`, org, devices, first)
	if _, err := pgx.ForEachRow(rows, []any{(*string)(&s.device), &s.protocol, &s.transport, &s.port, &s.instance, &at}, func() error {
		if at.After(over.rows[s.id()]) {
			over.rows[s.id()] = at
		}
		return nil
	}); err != nil {
		return over, fmt.Errorf("ingest: reading how services ended: %w", err)
	}
	var iface string
	var mac net.HardwareAddr
	rows, _ = tx.Query(ctx, `SELECT address_space_id, eye_id, interface, protocol, name, heard_at, src_mac FROM passive_records
		WHERE org_id = $1 AND name = ANY($2) AND type = 0 AND heard_at >= $3`, org, instances, first)
	if _, err := pgx.ForEachRow(rows, []any{&s.space, &s.eye, &iface, &s.protocol, &s.instance, &at, &mac}, func() error {
		s.link = e.net.linkOf(s.eye, iface, s.space)
		over.goodbyes[s.name()] = append(over.goodbyes[s.name()], goodbye{at, macOf(mac)})
		return nil
	}); err != nil {
		return over, fmt.Errorf("ingest: reading the goodbyes: %w", err)
	}
	if len(over.goodbyes) == 0 {
		return over, nil
	}
	rows, _ = tx.Query(ctx, `SELECT device_id, mac FROM device_macs WHERE org_id = $1 AND device_id = ANY($2)`, org, devices)
	if _, err := pgx.ForEachRow(rows, []any{(*string)(&s.device), &mac}, func() error {
		over.macs[s.device] = append(over.macs[s.device], macOf(mac))
		return nil
	}); err != nil {
		return over, fmt.Errorf("ingest: reading whose goodbyes they are: %w", err)
	}
	return over, nil
}

// merge adds another announcement of the same service, newer or older. The newest one counts,
// and the same one again changes nothing.
func (s service) merge(o service) service {
	newest, other := s, o
	if o.last.After(s.last) {
		newest, other = o, s
	}
	out := newest
	out.fields = maps.Clone(other.fields)
	if out.fields == nil || newest.protocol != "netbios" {
		out.fields = map[string]string{} // only NetBIOS spreads its fields over packets
	}
	maps.Copy(out.fields, newest.fields)
	if other.first.Before(out.first) {
		out.first = other.first
	}
	return out
}

// replacedAfter is how long an mDNS service may go unannounced at one place while the same one
// is announced at another. It's many times as often as eyes ask for it.
const replacedAfter = time.Hour

// endReplaced goes through mDNS services, by their address spaces and instances. It ends one on a port
// that its device has left for another one, and at a device where it hasn't been announced for long,
// while the same host announces it at another. Nobody ever says goodbye to those, and the eyes'
// questions about them are answered.
//
// It compares them here. If Postgres knows too little about the table, it compares each service of a
// device with all of them, and one that announces thousands would hold up everyone's messages.
func endReplaced(ctx context.Context, tx *inventory.Tx, org string, spaces, instances []string) error {
	type one struct {
		Space, Instance, Device, Transport string
		Port                               int
		Host                               *string
		Last                               time.Time
	}
	rows, _ := tx.Query(ctx, `SELECT address_space_id, instance, device_id, transport, port, fields ->> 'host', last_seen FROM passive_services
		WHERE org_id = $1 AND protocol = 'mdns' AND (address_space_id, instance) IN (SELECT * FROM unnest($2::text[], $3::text[]))`, org, spaces, instances)
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[one])
	if err != nil {
		return fmt.Errorf("ingest: finding services that have moved: %w", err)
	}
	places := map[[2]string][]one{}
	for _, s := range list {
		k := [2]string{s.Space, s.Instance}
		places[k] = append(places[k], s)
	}
	var devices, transports, over []string
	var ports []int32
	var ends []time.Time
	for _, all := range places {
		for _, o := range all {
			var at time.Time
			for _, n := range all {
				moved := n.Device == o.Device && (n.Port != o.Port || n.Transport != o.Transport) && n.Last.After(o.Last) ||
					n.Device != o.Device && n.Host != nil && o.Host != nil && *n.Host == *o.Host && n.Last.Sub(o.Last) > replacedAfter
				if moved && (at.IsZero() || n.Last.Before(at)) {
					at = n.Last
				}
			}
			if !at.IsZero() {
				devices, transports, over = append(devices, o.Device), append(transports, o.Transport), append(over, o.Instance)
				ports, ends = append(ports, int32(o.Port)), append(ends, at) //nolint:gosec // the table only has ports
			}
		}
	}
	if len(over) == 0 {
		return nil
	}
	return endServices(ctx, tx, `DELETE FROM passive_services s USING unnest($2::text[], $3::text[], $4::integer[], $5::text[], $6::timestamptz[]) AS o (device_id, transport, port, instance, at)
		WHERE s.org_id = $1 AND s.protocol = 'mdns' AND s.device_id = o.device_id AND s.transport = o.transport AND s.port = o.port AND s.instance = o.instance
		RETURNING `+endedColumns("s.")+`, o.at, 'replaced'`, org, devices, transports, ports, over, ends)
}

// known returns the addresses that have the service.
func (e ending) known(ctx context.Context, tx pgx.Tx) ([]netip.Addr, error) {
	rows, _ := tx.Query(ctx, `SELECT DISTINCT ip FROM passive_services WHERE org_id = $1 AND protocol = $2 AND address_space_id = $3 AND instance = $4`,
		e.org, e.protocol, e.space, e.instance)
	ips, err := pgx.CollectRows(rows, pgx.RowTo[netip.Addr])
	if err != nil {
		return nil, fmt.Errorf("ingest: finding a service's addresses: %w", err)
	}
	return ips, nil
}

// apply ends the service that a goodbye or an unanswered question was about, unless it was
// announced since. A goodbye only counts from the device that has the service: anybody can say one in
// its name. If the device's MAC isn't known, there's no telling. If it has several, each only speaks for what
// was announced at its own address: somebody can have merged two devices, and have them two again tomorrow. If
// nobody knows any more whose that was, it stays.
func (e ending) apply(ctx context.Context, tx *inventory.Tx) error {
	return endServices(ctx, tx, `DELETE FROM passive_services WHERE org_id = $1 AND protocol = $2 AND address_space_id = $3 AND instance = $4
			AND last_seen <= $5 AND ip = ANY($6::inet[])
			AND ($8::macaddr IS NULL OR EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = $1 AND m.device_id = passive_services.device_id AND m.mac = $8)
				OR NOT EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = $1 AND m.device_id = passive_services.device_id))
			AND ($8::macaddr IS NULL OR coalesce((`+inventory.Announcer("passive_services.address_space_id", "passive_services.ip", "passive_services.last_seen")+`) = $8::macaddr::text, NOT `+inventory.IsMerged("passive_services.device_id")+`))
		RETURNING `+endedColumns("")+`, $5::timestamptz, $7::text`, e.org, e.protocol, e.space, e.instance, e.at, e.ips, e.reason, macArg(e.srcMAC))
}

// endedColumns lists the columns that a statement for endServices returns first.
func endedColumns(prefix string) string {
	return prefix + "org_id, " + prefix + strings.ReplaceAll(serviceColumns, ", ", ", "+prefix)
}

// endServices moves services to the history. The statement deletes them, and returns their
// endedColumns, when they ended, and the reason.
func endServices(ctx context.Context, tx *inventory.Tx, sql string, args ...any) error {
	rows, _ := tx.Query(ctx, sql, args...)
	type ended struct {
		Org, Device, Protocol, Transport string
		Port                             int
		Instance, Space                  string
		IP                               netip.Addr
		Data                             string
		Fields                           []byte
		Reporter                         string
		First, Last                      time.Time
		Expires                          *time.Time
		At                               time.Time
		Reason                           string
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[ended])
	if err != nil {
		return fmt.Errorf("ingest: ending services: %w", err)
	}
	if len(list) == 0 {
		return nil
	}
	if err := tx.Ended(ctx, each(list, func(s ended) inventory.Announced {
		return inventory.Announced{Device: s.Device, Protocol: s.Protocol, Transport: s.Transport, Port: s.Port, Instance: s.Instance, Space: s.Space, IP: s.IP, Last: s.Last}
	})); err != nil {
		return err
	}
	room, err := roomInHistory(ctx, tx, list[0].Org, each(list, func(s ended) string { return s.Device }))
	if err != nil {
		return err
	}
	var writes pgx.Batch
	for _, s := range list {
		tx.Touch(identity.DeviceID(s.Device))
		if room[s.Device]--; room[s.Device] < 0 {
			continue
		}
		if s.At.Before(s.Last) {
			s.At = s.Last
		}
		writes.Queue(`INSERT INTO passive_service_history (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, fields,
				reporter, first_seen, last_seen, ended_at, end_reason)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) ON CONFLICT DO NOTHING`,
			s.Org, s.Device, s.Protocol, s.Transport, s.Port, s.Instance, s.Space, s.IP, s.Data, s.Fields, s.Reporter, s.First, s.Last, s.At, s.Reason)
	}
	if writes.Len() == 0 {
		return nil
	}
	if err := tx.SendBatch(ctx, &writes).Close(); err != nil {
		return fmt.Errorf("ingest: writing how services ended: %w", err)
	}
	return nil
}

// roomInHistory returns how many more services of each device can go into the history today. It's
// kept for years, and a device that announces something and takes it back all the time would fill the
// disk.
func roomInHistory(ctx context.Context, tx pgx.Tx, org string, devices []string) (map[string]int, error) {
	room := map[string]int{}
	for _, d := range devices {
		room[d] = maxEnded
	}
	rows, _ := tx.Query(ctx, `SELECT device_id, count(*) FROM passive_service_history WHERE org_id = $1 AND device_id = ANY($2) AND ended_at > now() - interval '1 day' GROUP BY 1`,
		org, slices.Sorted(maps.Keys(room)))
	var device string
	var n int
	if _, err := pgx.ForEachRow(rows, []any{&device, &n}, func() error { room[device] -= n; return nil }); err != nil {
		return nil, fmt.Errorf("ingest: counting how services ended: %w", err)
	}
	return room, nil
}

func each[T, U any](list []T, f func(T) U) []U {
	out := make([]U, 0, len(list))
	for _, x := range list {
		out = append(out, f(x))
	}
	return out
}
