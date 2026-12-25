package ingest

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// Anyone on a network can send packets from as many MACs as they like. So it takes more than a
// packet to become a device:
//
//   - A client that has only asked DHCP for an address isn't one yet. Its messages wait until it's
//     heard in any other way, or asks again askedAgain later. Then they count as if nothing had
//     happened.
//   - Each interface of an eye, and each switch or router, only has room for so many new devices. That
//     fills up again over time. What there's no room for is counted, and not stored. Devices
//     that are known go on as before.
//
// The same goes for addresses that are in no range, and for all IPv6 addresses, because one MAC can claim any
// number of those. But phones make up new ones each time they connect. So there's more room for them where
// many devices are at home, and one device only gets so many in a day.

const (
	// askedAgain is how far apart two DHCP messages have to be to show that somebody is there.
	askedAgain = 5 * time.Minute
	// askersKept is how long the messages of a client wait that's never heard of again.
	askersKept = 24 * time.Hour
	// maxAsked is how many messages of one client wait, and maxAskers how many of all clients on
	// an interface. Whoever is over that is found as soon as it uses its address.
	maxAsked  = 4
	maxAskers = 10000
	// maxPassedOn is how many of those one MAC can have passed on for others. A relay does that, and so
	// does somebody who makes up clients. It has to be few enough that these don't use up the room for
	// new devices, because every askedAgain they can be others.
	maxPassedOn = 8

	// addressesEach is how many new addresses there's room for, for each new device. A host has
	// several IPv6 addresses, and makes up more every day.
	addressesEach = 4
	// roomAtHome is for how many more new addresses there's room for each device that's at home on an
	// interface, and atHomePerHour how fast that fills up again: 12 a day. A phone that makes up two each
	// time it connects needs about 10.
	roomAtHome    = 8
	atHomePerHour = 0.5
	// maxAtHome is how many devices count on an interface, and maxAtHomeEye on all of an eye's.
	maxAtHome, maxAtHomeEye = 4096, 8192
	// settledAfter is how long a device has to be known to count, and seenWithin how lately somebody has
	// to have seen it.
	settledAfter, seenWithin = 24 * time.Hour, 7 * 24 * time.Hour
	// addressesPerDevice is how many new addresses one device can have in 24 hours. Some hosts have far
	// more than a phone, and get there in a few days.
	addressesPerDevice = 64
	// refusingFor is how long after the last refusal a place still counts as over its limit.
	refusingFor = time.Hour
)

// asker is a DHCP message of a client that uses no address.
type asker struct {
	heard
	message *envelopev1.DhcpEvent
	stored  bool
}

func (a asker) mac() identity.MAC { return macOf(a.message.GetClientMac()) }

func (a asker) when() time.Time {
	t, _ := hold(a.at, a.received)
	return t
}

// settleAskers goes through the clients that asked for an address, and through what's waiting of
// all the MACs in the batch.
func (e *evidence) settleAskers(ctx context.Context, tx pgx.Tx) error {
	shown := map[identity.MAC]bool{} // in any other way than by asking
	for _, o := range e.batch.Observations {
		shown[o.MAC] = true
	}
	macs := maps.Clone(shown)
	for _, o := range e.grants {
		macs[o.MAC] = true
	}
	asked := map[identity.MAC][]asker{}
	for _, a := range e.askers {
		if _, gateway := identity.ParseVirtualGateway(a.mac()); gateway || a.mac().IsZero() {
			e.addClient(a.heard, a.message) // it never becomes a device, so there's nothing to wait for
			continue
		}
		macs[a.mac()], macs[a.srcMAC] = true, true
		asked[a.mac()] = append(asked[a.mac()], a)
	}
	e.askers = nil
	if err := e.loadKnown(ctx, tx, macs); err != nil {
		return err
	}
	waiting, err := e.loadAskers(ctx, tx, macs)
	if err != nil {
		return err
	}
	for _, a := range waiting {
		asked[a.mac()] = append(asked[a.mac()], a)
	}
	// If a server gives an address to somebody who has asked for one, that somebody is there. But what
	// it says about clients that nobody knows and nobody has heard can be made up, and then so are they.
	e.grants = slices.DeleteFunc(e.grants, func(o identity.Observation) bool {
		_, gateway := identity.ParseVirtualGateway(o.MAC)
		if gateway || e.known[o.MAC] || shown[o.MAC] {
			return false
		}
		if slices.ContainsFunc(asked[o.MAC], func(a asker) bool { return a.srcMAC == o.MAC }) {
			shown[o.MAC] = true
			return false
		}
		e.refuseGrant(o, "given_to_nobody_known")
		return true
	})
	var over []identity.MAC
	var wait []asker
	for _, mac := range slices.SortedFunc(maps.Keys(asked), identity.MAC.Compare) {
		list := asked[mac]
		slices.SortStableFunc(list, func(a, b asker) int { return a.when().Compare(b.when()) })
		if e.known[mac] || shown[mac] || list[len(list)-1].when().Sub(list[0].when()) >= askedAgain {
			over = append(over, mac)
			for _, a := range list {
				e.addClient(a.heard, a.message)
			}
			continue
		}
		for n, a := range list {
			if a.stored {
				continue
			}
			if a.srcMAC != mac && e.known[a.srcMAC] {
				e.present(a.heard, identity.MethodDHCP) // whoever passed it on is there
			}
			e.ignore("only_asking")
			if n < maxAsked {
				wait = append(wait, a)
			}
		}
	}
	if err := e.forgetAskers(ctx, tx, over); err != nil {
		return err
	}
	return e.storeAskers(ctx, tx, wait)
}

// loadKnown finds out which MACs have a device, except for those that it has looked up already.
func (e *evidence) loadKnown(ctx context.Context, tx pgx.Tx, macs map[identity.MAC]bool) error {
	var ask []string
	for m := range macs {
		if _, done := e.known[m]; !done && !m.IsZero() { // an IP sweep's answers have none
			e.known[m] = false
			ask = append(ask, m.String())
		}
	}
	if len(ask) == 0 {
		return nil
	}
	rows, _ := tx.Query(ctx, `SELECT DISTINCT mac FROM device_macs WHERE org_id = $1 AND mac = ANY($2::macaddr[])`, string(e.batch.Org), ask)
	var mac net.HardwareAddr
	if _, err := pgx.ForEachRow(rows, []any{&mac}, func() error {
		e.known[macOf(mac)] = true
		return nil
	}); err != nil {
		return fmt.Errorf("ingest: finding out which MACs are known: %w", err)
	}
	return nil
}

func (e *evidence) loadAskers(ctx context.Context, tx pgx.Tx, macs map[identity.MAC]bool) ([]asker, error) {
	list := []string{}
	for m := range macs {
		if !m.IsZero() {
			list = append(list, m.String())
		}
	}
	rows, _ := tx.Query(ctx, `SELECT eye_id, interface, address_space_id, site_id, observed_at, received_at, baseline, source_mac, source_ip, event
		FROM dhcp_askers WHERE org_id = $1 AND mac = ANY($2::macaddr[]) ORDER BY mac, observed_at, eye_id, interface FOR UPDATE`, string(e.batch.Org), list)
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (asker, error) {
		a := asker{stored: true, message: &envelopev1.DhcpEvent{}}
		a.org = string(e.batch.Org)
		var mac net.HardwareAddr
		var ip *netip.Addr
		var event []byte
		if err := row.Scan(&a.eye, &a.iface, &a.space, &a.site, &a.at, &a.received, &a.baseline, &mac, &ip, &event); err != nil {
			return a, err
		}
		a.srcMAC, a.at, a.received = macOf(mac), a.at.UTC(), a.received.UTC()
		if ip != nil {
			a.srcIP = *ip
		}
		return a, proto.Unmarshal(event, a.message)
	})
	if err != nil {
		return nil, fmt.Errorf("ingest: loading DHCP clients that wait: %w", err)
	}
	return out, nil
}

func (e *evidence) forgetAskers(ctx context.Context, tx pgx.Tx, macs []identity.MAC) error {
	if len(macs) == 0 {
		return nil
	}
	list := make([]string, len(macs))
	for i, m := range macs {
		list[i] = m.String()
	}
	if _, err := tx.Exec(ctx, `DELETE FROM dhcp_askers WHERE org_id = $1 AND mac = ANY($2::macaddr[])`, string(e.batch.Org), list); err != nil {
		return fmt.Errorf("ingest: letting DHCP clients go: %w", err)
	}
	return nil
}

func (e *evidence) storeAskers(ctx context.Context, tx pgx.Tx, list []asker) error {
	room := map[segment]int{}
	for _, a := range list {
		k := segment{a.eye, a.iface}
		if _, counted := room[k]; !counted {
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM dhcp_askers WHERE org_id = $1 AND eye_id = $2 AND interface = $3`, a.org, a.eye, a.iface).Scan(&n); err != nil {
				return fmt.Errorf("ingest: counting DHCP clients that wait: %w", err)
			}
			room[k] = maxAskers - n
		}
		if room[k] <= 0 {
			e.ignore("too_many_asking")
			continue
		}
		room[k]--
		event, err := proto.Marshal(a.message)
		if err != nil {
			return fmt.Errorf("ingest: %w", err)
		}
		var ip *netip.Addr
		if a.srcIP.IsValid() {
			ip = &a.srcIP
		}
		if _, err := tx.Exec(ctx, `INSERT INTO dhcp_askers (org_id, mac, observed_at, eye_id, interface, address_space_id, site_id, received_at, baseline, source_mac, source_ip, event)
			SELECT $1::text, $2::text::macaddr, $3::timestamptz, $4::text, $5::text, $6::text, $7::text, $8::timestamptz, $9::boolean, $10::text::macaddr, $11::inet, $12::bytea
			WHERE $2::text = $10::text OR (SELECT count(DISTINCT mac) FROM dhcp_askers WHERE org_id = $1 AND eye_id = $4 AND interface = $5
				AND source_mac = $10::text::macaddr AND mac NOT IN (source_mac, $2::text::macaddr)) < $13
			ON CONFLICT DO NOTHING`,
			a.org, a.mac().String(), a.when(), a.eye, a.iface, a.space, a.site, a.received, a.baseline, a.srcMAC.String(), ip, event, maxPassedOn); err != nil {
			return fmt.Errorf("ingest: having a DHCP client wait: %w", err)
		}
	}
	return nil
}

// ---------------------------------------------------------------- room for new ones

// source is where new devices come from: an interface of an eye, or a switch or router, for all that's in
// its tables.
//
// An interface, or a switch, can have a network for visitors as well as others. Those have room of their own there, of
// kind "visitors", with the same place. Otherwise, an event with a thousand guests would take the room of the office.
type source struct{ kind, eye, target string }

// isSwitch reports whether the place is a switch or router. Then it has no eye.
func (s source) isSwitch() bool { return s.eye == "" }

// forVisitors returns where one comes from that was seen in a network for visitors, or in none: the place, or the room
// for visitors there. An interface that only has visitors needs no other room than its own.
func (e *evidence) forVisitors(s source, space string, ip netip.Addr, place identity.Place) source {
	if ip.IsValid() && !place.Ordinary { // as identity has it: anybody can take a visitors' address
		if p := e.net.placeAt(identity.SpaceID(space), ip); p != (identity.Place{}) {
			place = p
		}
	}
	if place.Visitors != "" && (s.isSwitch() || e.net.hasBoth(s.eye, s.target)) {
		s.kind = "visitors"
	}
	return s
}

func (s source) compare(o source) int {
	return cmp.Or(cmp.Compare(s.kind, o.kind), cmp.Compare(s.eye, o.eye), cmp.Compare(s.target, o.target))
}

// sourceOf returns where an observation comes from. There's none for one that can't bring any
// number of devices: what an administrator added, and the first reading of a switch.
func sourceOf(o identity.Observation) (source, bool) {
	if eye, iface, _ := strings.Cut(string(o.Link), "/"); iface != "" {
		return source{"interface", eye, iface}, true
	}
	if o.Method == identity.MethodSNMPFDB && !o.Baseline {
		return source{"switch", "", o.Reporter}, true
	}
	return source{}, false
}

// candidate is a MAC or an address that isn't known yet.
type candidate struct {
	source
	at    time.Time
	mac   identity.MAC
	key   identity.AddrKey // for an address
	isKey bool
}

// admitNew takes the devices and addresses out of the evidence that there's no room for.
func (e *evidence) admitNew(ctx context.Context, tx pgx.Tx) error {
	macs, first := map[identity.MAC]bool{}, map[identity.MAC]candidate{}
	for _, o := range e.batch.Observations {
		macs[o.MAC] = true
	}
	for _, p := range e.batch.CachePolls {
		for _, x := range p.Entries {
			macs[x.MAC] = true
		}
	}
	if err := e.loadKnown(ctx, tx, macs); err != nil {
		return err
	}
	addrs := map[identity.AddrKey]candidate{}
	noteMAC := func(c candidate) {
		// If it's in the office as well, it needs room there, however little there is for visitors.
		visits := c.kind == "visitors"
		if have, ok := first[c.mac]; !e.known[c.mac] && (!ok || visits == (have.kind == "visitors") && c.at.Before(have.at) || !visits && have.kind == "visitors") {
			first[c.mac] = c
		}
	}
	noteAddress := func(c candidate, space string, ip netip.Addr) {
		k, ok := e.anyNumber(space, ip)
		if !ok {
			return
		}
		if have, ok := addrs[k]; !ok || c.at.Before(have.at) {
			c.key, c.isKey = k, true
			addrs[k] = c
		}
	}
	for _, o := range e.batch.Observations {
		_, gateway := identity.ParseVirtualGateway(o.MAC)
		from, bounded := sourceOf(o)
		if gateway || o.MAC.IsZero() || !bounded {
			continue
		}
		at, _ := hold(o.ObservedAt, o.ReceivedAt)
		c := candidate{source: e.forVisitors(from, string(o.Space), o.IP, o.Place), at: at, mac: o.MAC}
		noteMAC(c)
		if onLink(o.Method) {
			noteAddress(c, string(o.Space), o.IP)
		}
	}
	for _, p := range e.batch.CachePolls {
		if p.Baseline {
			continue // the first reading brings all who are there, like that of a switch
		}
		at, _ := hold(p.StartedAt, p.ReceivedAt)
		for _, x := range p.Entries {
			_, gateway := identity.ParseVirtualGateway(x.MAC)
			if _, never := e.net.macs.Filter(x.MAC, x.IP); gateway || never {
				continue // it never becomes a device
			}
			c := candidate{source: e.forVisitors(source{"switch", "", p.Table.Router}, string(x.Space), x.IP, identity.Place{}), at: at, mac: x.MAC}
			noteMAC(c)
			noteAddress(c, string(x.Space), x.IP)
		}
	}
	if err := e.dropKnownAddresses(ctx, tx, addrs); err != nil {
		return err
	}
	had, err := e.addressesToday(ctx, tx, addrs)
	if err != nil {
		return err
	}
	bySource := map[source][]candidate{}
	for _, list := range [][]candidate{slices.Collect(maps.Values(first)), slices.Collect(maps.Values(addrs))} {
		for _, n := range list {
			bySource[n.source] = append(bySource[n.source], n)
		}
	}
	refusedMACs, refusedKeys := map[identity.MAC]bool{}, map[identity.AddrKey]bool{}
	// Each eye has a total, besides the budget of every interface. An interface the centre didn't
	// configure has no budget of its own that grows with a range, so without the total an eye could
	// make up any number of interfaces, and any number of devices with them.
	eyes := map[string]*budget{}
	for _, s := range slices.SortedFunc(maps.Keys(bySource), source.compare) { // in one order, because of the locks
		if s.isSwitch() {
			continue
		}
		if _, ok := eyes[s.eye]; !ok {
			b, err := e.loadBudget(ctx, tx, source{"eye", s.eye, s.eye}, e.capacityEye(s.eye), e.eyeRate(s.eye))
			if err != nil {
				return err
			}
			eyes[s.eye] = b
		}
	}
	for _, s := range slices.SortedFunc(maps.Keys(bySource), source.compare) { // in one order, because of the locks
		list := bySource[s]
		slices.SortFunc(list, func(a, b candidate) int {
			return cmp.Or(a.at.Compare(b.at), a.mac.Compare(b.mac), a.key.Compare(b.key))
		})
		if err := e.charge(ctx, tx, s, list, eyes[s.eye], had, refusedMACs, refusedKeys); err != nil {
			return err
		}
	}
	for eye, b := range eyes {
		if err := e.saveBudget(ctx, tx, source{"eye", eye, eye}, b); err != nil {
			return err
		}
	}
	e.refuse(refusedMACs, refusedKeys)
	return nil
}

// budget is how much room a source has left, with its refills already added.
type budget struct {
	devices, addresses float64
	capacity           int
	filled             time.Time
	// left are the devices that there was no room for, and leftAddresses the new addresses of others.
	left, leftAddresses refusals
}

// refusals are what there was no room for.
type refusals struct {
	n           int64 // since it began
	since, last *time.Time
}

// add notes some more, and returns whether that's news.
func (r *refusals) add(n int64, now time.Time) bool {
	if n == 0 {
		return false
	}
	news := r.last == nil || now.Sub(*r.last) > refusingFor
	if news {
		r.since, r.n = &now, 0
	}
	r.n, r.last = r.n+n, &now
	return news
}

// loadBudget reads a source's budget and adds what it has refilled since, at rate a device an hour.
func (e *evidence) loadBudget(ctx context.Context, tx pgx.Tx, s source, capacity, rate int) (*budget, error) {
	now := e.batch.Now
	var b budget
	var before, atHome int
	if err := tx.QueryRow(ctx, `INSERT INTO newcomer_budgets AS b (org_id, kind, eye_id, target, devices, addresses, capacity, filled_at)
		VALUES ($1, $2, $3, $4, $5::integer, $5::integer * $6::integer, $5::integer, $7) ON CONFLICT (org_id, kind, eye_id, target) DO UPDATE SET target = b.target
		RETURNING devices, addresses, capacity, at_home, filled_at, refused, refusing_since, last_refused_at, refused_addresses, refusing_addresses_since, last_refused_address_at`,
		string(e.batch.Org), s.kind, s.eye, s.target, capacity, addressesEach, now).
		Scan(&b.devices, &b.addresses, &before, &atHome, &b.filled, &b.left.n, &b.left.since, &b.left.last, &b.leftAddresses.n, &b.leftAddresses.since, &b.leftAddresses.last); err != nil {
		return nil, fmt.Errorf("ingest: reading how much room there is: %w", err)
	}
	b.capacity = capacity
	hours := max(0, now.Sub(b.filled).Hours())
	more := max(0, float64(capacity-before)) + hours*float64(rate)
	b.devices = min(float64(capacity), b.devices+more)
	b.addresses = min(float64(capacity*addressesEach+atHome*roomAtHome), b.addresses+more*addressesEach+hours*float64(atHome)*atHomePerHour)
	return &b, nil
}

func (e *evidence) saveBudget(ctx context.Context, tx pgx.Tx, s source, b *budget) error {
	if _, err := tx.Exec(ctx, `UPDATE newcomer_budgets SET devices = $5, addresses = $6, capacity = $7, filled_at = greatest(filled_at, $8),
			refused = $9, refusing_since = $10, last_refused_at = $11, refused_addresses = $12, refusing_addresses_since = $13, last_refused_address_at = $14
		WHERE org_id = $1 AND kind = $2 AND eye_id = $3 AND target = $4`,
		string(e.batch.Org), s.kind, s.eye, s.target, b.devices, b.addresses, b.capacity, e.batch.Now, b.left.n, b.left.since, b.left.last,
		b.leftAddresses.n, b.leftAddresses.since, b.leftAddresses.last); err != nil {
		return fmt.Errorf("ingest: noting how much room there is: %w", err)
	}
	return nil
}

// dropKnownAddresses leaves only the addresses that have no record yet.
func (e *evidence) dropKnownAddresses(ctx context.Context, tx pgx.Tx, addrs map[identity.AddrKey]candidate) error {
	if len(addrs) == 0 {
		return nil
	}
	var spaces []string
	var ips []netip.Addr
	for k := range addrs {
		spaces, ips = append(spaces, string(k.Space)), append(ips, k.IP)
	}
	rows, _ := tx.Query(ctx, `SELECT a.address_space_id, a.ip FROM unnest($2::text[], $3::inet[]) AS k (space, ip)
		JOIN addresses a ON a.org_id = $1 AND a.address_space_id = k.space AND a.ip = k.ip`, string(e.batch.Org), spaces, ips)
	var k identity.AddrKey
	if _, err := pgx.ForEachRow(rows, []any{(*string)(&k.Space), &k.IP}, func() error {
		delete(addrs, k)
		return nil
	}); err != nil {
		return fmt.Errorf("ingest: finding out which addresses are known: %w", err)
	}
	return nil
}

// anyNumber returns the key of an address if one device can claim any number like it: in no range, or IPv6.
func (e *evidence) anyNumber(space string, ip netip.Addr) (identity.AddrKey, bool) {
	k := identity.AddrKey{Space: identity.SpaceID(space), IP: ip.Unmap()}
	return k, ip.IsValid() && !ip.IsUnspecified() && k.Bindable() && (k.IP.Is6() || len(e.net.covering(space, k.IP)) == 0)
}

// addressesToday returns how many addresses the MACs behind some new ones have got in the last 24 hours.
func (e *evidence) addressesToday(ctx context.Context, tx pgx.Tx, addrs map[identity.AddrKey]candidate) (map[identity.MAC]int, error) {
	had := map[identity.MAC]int{}
	var macs []string
	for _, a := range addrs {
		if _, ok := had[a.mac]; !ok {
			had[a.mac] = 0
			macs = append(macs, a.mac.String())
		}
	}
	if len(macs) == 0 {
		return had, nil
	}
	rows, _ := tx.Query(ctx, `SELECT m.mac::text, count(*) FROM unnest($2::text[]::macaddr[]) AS m (mac)
		JOIN device_macs d ON d.org_id = $1 AND d.mac = m.mac
		JOIN bindings b ON b.org_id = $1 AND b.device_id = d.device_id AND b.mac = m.mac AND b.opened_at > $3
		GROUP BY 1`, string(e.batch.Org), macs, e.batch.Now.Add(-24*time.Hour))
	var text string
	var n int
	if _, err := pgx.ForEachRow(rows, []any{&text, &n}, func() error {
		mac, err := identity.ParseMAC(text)
		had[mac] = n
		return err
	}); err != nil {
		return nil, fmt.Errorf("ingest: counting the new addresses of devices: %w", err)
	}
	return had, nil
}

// countAtHome counts the devices that are at home on each interface, and behind each router. They've been known for a
// while, have answered the eye there lately or are in the router's cache, and that at an IPv4 address in one of the
// ranges there. That's how many an administrator expects there at most. So neither a device that makes others up nor a
// stolen eye can have more than that count, however patient they are.
func (i *Ingest) countAtHome(ctx context.Context, org string, now time.Time) error {
	if _, err := i.pool.Exec(ctx, `
		WITH home AS (
			SELECT n.eye_id, n.target, least($5::bigint, count(DISTINCT b.device_id), count(DISTINCT b.ip)) AS devices
			FROM newcomer_budgets n
			JOIN ranges r ON r.org_id = $1 AND r.eye_id = n.eye_id AND r.interface = n.target AND r.kind = 'attached' AND family(r.cidr) = 4
			JOIN bindings b ON b.org_id = $1 AND b.address_space_id = r.address_space_id AND b.ip <<= r.cidr
				AND b.last_confirmed_alive > $3 AND b.last_held > $3
			JOIN devices d ON d.org_id = $1 AND d.device_id = b.device_id AND d.first_seen <= $2
			WHERE n.org_id = $1 AND n.kind = 'interface' GROUP BY 1, 2
		), behind AS (
			SELECT n.target, least($5::bigint, count(DISTINCT d.device_id), count(DISTINCT l.ip)) AS devices
			FROM newcomer_budgets n
			JOIN range_routers v ON v.org_id = $1 AND v.infrastructure_device_id = n.target
			JOIN ranges r ON r.org_id = $1 AND r.range_id = v.range_id AND family(r.cidr) = 4
			JOIN router_listings l ON l.org_id = $1 AND l.infrastructure_device_id = n.target AND l.context = v.context AND l.end_at IS NULL
				AND l.address_space_id = r.address_space_id AND l.ip <<= r.cidr
			JOIN device_macs m ON m.org_id = $1 AND m.mac = l.mac
			JOIN devices d ON d.org_id = $1 AND d.device_id = m.device_id AND d.first_seen <= $2
			WHERE n.org_id = $1 AND n.kind = 'switch' GROUP BY 1
		), eyes AS (
			SELECT eye_id, least($4::bigint, sum(devices)::bigint) AS devices FROM home GROUP BY 1
		), locked AS ( -- in the order that evidence takes them in
			SELECT kind, eye_id, target FROM newcomer_budgets WHERE org_id = $1 ORDER BY kind, eye_id, target FOR UPDATE
		)
		UPDATE newcomer_budgets n SET at_home = c.devices FROM (
			SELECT l.kind, l.eye_id, l.target, coalesce(CASE l.kind WHEN 'eye' THEN e.devices WHEN 'switch' THEN b.devices ELSE h.devices END, 0) AS devices
			FROM locked l LEFT JOIN home h ON h.eye_id = l.eye_id AND h.target = l.target LEFT JOIN eyes e ON e.eye_id = l.eye_id
				LEFT JOIN behind b ON l.kind = 'switch' AND b.target = l.target
		) c WHERE n.org_id = $1 AND n.kind = c.kind AND n.eye_id = c.eye_id AND n.target = c.target AND n.at_home <> c.devices`,
		org, now.Add(-settledAfter), now.Add(-seenWithin), maxAtHomeEye, maxAtHome); err != nil {
		return fmt.Errorf("ingest: counting the devices that are at home on each interface: %w", err)
	}
	return nil
}

// charge takes room for the new ones from one source, in the order that they came in, and notes
// the ones that there's no room for. An interface also draws on its eye's total, if there is one:
// a candidate needs room in both.
func (e *evidence) charge(ctx context.Context, tx pgx.Tx, s source, list []candidate, eye *budget, had map[identity.MAC]int, macs map[identity.MAC]bool, keys map[identity.AddrKey]bool) error {
	now := e.batch.Now
	b, err := e.loadBudget(ctx, tx, s, e.capacity(s), e.cfg.NewDevicesPerHour)
	if err != nil {
		return err
	}
	take := func(from *budget, address bool) bool {
		if from == nil {
			return true
		}
		room := &from.devices
		if address {
			room = &from.addresses
		}
		if *room < 1 {
			return false
		}
		*room--
		return true
	}
	var devices, addresses int64
	by := map[identity.MAC]int64{} // the addresses
	for _, x := range list {
		if x.isKey && macs[x.mac] {
			continue // it goes with its device
		}
		if x.isKey {
			if had[x.mac]++; had[x.mac] > addressesPerDevice {
				addresses, by[x.mac], keys[x.key] = addresses+1, by[x.mac]+1, true
				continue
			}
		}
		// Both have to have room, and only then is either charged.
		fits := (!x.isKey || eye == nil || eye.addresses >= 1) && (x.isKey || eye == nil || eye.devices >= 1) && take(b, x.isKey)
		if fits && eye != nil {
			take(eye, x.isKey)
		}
		if fits {
			continue
		}
		if x.isKey {
			had[x.mac]--
			addresses, by[x.mac], keys[x.key] = addresses+1, by[x.mac]+1, true
		} else {
			devices, macs[x.mac] = devices+1, true
		}
	}
	if b.left.add(devices, now) {
		e.overrun(s, eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_NEW_DEVICES, b.left.n, nil, now)
	}
	if b.leftAddresses.add(addresses, now) {
		e.overrun(s, eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_NEW_ADDRESSES, b.leftAddresses.n, by, now)
	}
	if eye != nil { // the same ones weigh on the total too, and people are told once
		eye.left.add(devices, now)
		eye.leftAddresses.add(addresses, now)
	}
	return e.saveBudget(ctx, tx, s, b)
}

// overrun tells people that there's no more room, once until there has been for refusingFor. by says how many
// of the addresses are from which MAC.
func (e *evidence) overrun(s source, kind eventsv1.EyeOverrunKind, refused int64, by map[identity.MAC]int64, now time.Time) {
	d := &eventsv1.EyeOverrun{EyeId: s.eye, Refused: uint64(refused), Kind: kind} //nolint:gosec // it only counts up
	most := int64(0)
	for _, mac := range slices.SortedFunc(maps.Keys(by), identity.MAC.Compare) {
		if n := by[mac]; n > most {
			most, d.LoudestMac, d.LoudestPercent = n, mac[:], uint32(100*n/refused) //nolint:gosec // it's at most 100
		}
	}
	if s.isSwitch() {
		d.Place = &eventsv1.EyeOverrun_InfrastructureDeviceId{InfrastructureDeviceId: s.target}
		for _, x := range e.net.devices {
			if x.ID == s.target {
				d.EyeId = x.Eye
			}
		}
	} else {
		d.Place = &eventsv1.EyeOverrun_Interface{Interface: s.target}
	}
	eye := e.net.eyes[d.GetEyeId()]
	d.SiteId, d.EyeName = eye.Site, eye.Name
	e.events = append(e.events, &eventsv1.Event{OccurredAt: timestamppb.New(now), Detail: &eventsv1.Event_EyeOverrun{EyeOverrun: d}})
}

// capacity is how many new devices a source has room for when nothing has come from it: some, and one for each
// address in the ranges of an interface, or in those behind a router. The room for visitors on an interface goes by the
// ranges that are for them.
func (e *evidence) capacity(s source) int {
	n := e.cfg.NewDevices
	for _, r := range e.net.ranges {
		behind := s.kind == "switch" && slices.ContainsFunc(e.net.served, func(v servedRange) bool { return v.Range == r.ID && v.Table.Router == s.target })
		at := s.kind == "interface" && r.Attached && r.Eye == s.eye && r.Interface == s.target
		guests := s.kind == "visitors" && !s.isSwitch() && r.Attached && r.Eye == s.eye && r.Interface == s.target && e.net.visitorsAt(r.Space, r.Prefix) != nil
		if (at || behind || guests) && r.Prefix.Addr().Is4() {
			n += 1 << min(32-r.Prefix.Bits(), 16)
		}
	}
	return n
}

// eyeShape counts what an eye is configured for: the interfaces of its attached ranges, and the
// devices it polls.
func (e *evidence) eyeShape(eye string) (interfaces, switches, addresses int) {
	seen := map[string]bool{}
	for _, r := range e.net.ranges {
		if r.Attached && r.Eye == eye && !seen[r.Interface] {
			seen[r.Interface] = true
			interfaces++
			if e.net.hasBoth(eye, r.Interface) {
				interfaces++ // the room for visitors there
			}
		}
		if r.Attached && r.Eye == eye && r.Prefix.Addr().Is4() {
			addresses += 1 << min(32-r.Prefix.Bits(), 16)
		}
	}
	for _, d := range e.net.devices {
		if d.Eye == eye {
			switches++
		}
	}
	return interfaces, switches, addresses
}

// capacityEye is the eye's total: at least the budgets of its interfaces and switches together,
// and one interface's more, for the ones that the centre can't match to a config.
func (e *evidence) capacityEye(eye string) int {
	interfaces, switches, addresses := e.eyeShape(eye)
	return e.cfg.NewDevices*(interfaces+switches+1) + addresses
}

// eyeRate is how fast the eye's total fills up again, as its parts would together.
func (e *evidence) eyeRate(eye string) int {
	interfaces, switches, _ := e.eyeShape(eye)
	return e.cfg.NewDevicesPerHour * (interfaces + switches + 1)
}

// refuse takes MACs and addresses out of the evidence, with everything that came along.
func (e *evidence) refuse(macs map[identity.MAC]bool, keys map[identity.AddrKey]bool) {
	if len(macs)+len(keys) == 0 {
		return
	}
	for range macs {
		e.ignore("no_room_for_device")
	}
	for range keys {
		e.ignore("no_room_for_address")
	}
	e.batch.Observations = slices.DeleteFunc(e.batch.Observations, func(o identity.Observation) bool { return macs[o.MAC] })
	for i := range e.batch.Observations {
		o := &e.batch.Observations[i]
		if keys[identity.AddrKey{Space: o.Space, IP: o.IP.Unmap()}] {
			o.IP = netip.Addr{}
		}
	}
	// The router says nothing of those then. An address that somebody else had is no longer theirs in its cache.
	for i := range e.batch.CachePolls {
		p := &e.batch.CachePolls[i]
		p.Entries = slices.DeleteFunc(p.Entries, func(x identity.CacheEntry) bool {
			return macs[x.MAC] || keys[identity.AddrKey{Space: x.Space, IP: x.IP.Unmap()}]
		})
	}
	e.batch.Names = slices.DeleteFunc(e.batch.Names, func(n identity.NameObservation) bool { return macs[n.MAC] })
	e.clients = slices.DeleteFunc(e.clients, func(c dhcpClient) bool { return macs[c.mac] })
	e.services = slices.DeleteFunc(e.services, func(a announcement) bool { return macs[a.srcMAC] })
}
