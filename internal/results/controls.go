package results

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	// standInsRemembered is how long what something answered in place of others is good for telling it again, when a
	// worker can't compare. standInsKept is how long the rows stay after they were last confirmed.
	standInsRemembered = 14 * 24 * time.Hour
	standInsKept       = 90 * 24 * time.Hour
	// sweptWithin is how old the last complete sweep can be that says that nobody has an address.
	sweptWithin = 24 * time.Hour
	// namedWithin is how long a DNS server counts after DHCP or a router last named it.
	namedWithin = 30 * 24 * time.Hour
	// alikeDevices is how many devices of a network have to say the same on a port that isn't one of the usual ones,
	// so that it's compared. maxAlike is how many such ports that can be.
	alikeDevices = 3
	maxAlike     = 8
	// askedAtOnce is how many addresses are looked up at once until there are enough that nobody has. In most networks,
	// some of the first ones are free.
	askedAtOnce = 16
	// maxRemembered is how many ports a target remembers.
	maxRemembered = 32
)

// network is what's known of the addresses around a target.
type network struct {
	free    []netip.Addr      // where nobody is
	own     *enrichv1.Control // the network's own address, if there aren't enough of them
	inPlace []*enrichv1.InPlace
}

// controls returns what a target is compared with. In IPv4, that's others for each job, so that nobody who answers at
// two of them has a say in all scans. targets are the job's own, and can't be among them.
func (n *network) controls(targets []netip.Addr) (out []*enrichv1.Control) {
	for _, i := range rand.Perm(len(n.free)) { //nolint:gosec // it only has to vary
		if ip := n.free[i]; len(out) < contract.MaxControls && !slices.Contains(targets, ip) {
			out = append(out, &enrichv1.Control{Ip: ip.AsSlice()})
		}
	}
	if len(out) < contract.MaxControls {
		out = nil
		if n.own != nil {
			out = append(out, n.own)
		}
	}
	return out
}

// comparer says what the targets of jobs are compared with. It's for one address space and one transaction.
type comparer struct {
	tx         pgx.Tx
	org, space string
	exclusions []netip.Prefix
	now        time.Time
	known      map[netip.Prefix]*network
	nets       *networks
}

// networks are the IPv4 networks that somebody has told Panoptes of, in one address space.
type networks struct {
	all []netip.Prefix // the smallest first
	// polled are the ones that a polled device is on, so that it's certain where they start.
	polled []netip.Prefix
}

func readNetworks(ctx context.Context, q db.Querier, org, space string) (*networks, error) {
	n := &networks{}
	rows, _ := q.Query(ctx, `
		SELECT net, bool_or(polled) FROM (
			SELECT cidr AS net, false AS polled FROM ranges WHERE org_id = $1 AND address_space_id = $2
			UNION ALL SELECT network(set_masklen(ip, prefix_length)), true FROM infrastructure_addresses WHERE org_id = $1 AND address_space_id = $2 AND prefix_length > 0) n
		WHERE family(net) = 4 AND masklen(net) BETWEEN 8 AND 30 GROUP BY net ORDER BY masklen(net) DESC, net`, org, space)
	var net netip.Prefix
	var polled bool
	if _, err := pgx.ForEachRow(rows, []any{&net, &polled}, func() error {
		n.all = append(n.all, net)
		if polled {
			n.polled = append(n.polled, net)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("results: reading which networks there are: %w", err)
	}
	return n, nil
}

// smallest returns the smallest of some networks that has an address. The zero Prefix means that none does.
func smallest(list []netip.Prefix, ip netip.Addr) netip.Prefix {
	for _, p := range list {
		if p.Contains(ip) {
			return p
		}
	}
	return netip.Prefix{}
}

// around returns the network where the same should answer in place of an address as at the ones next to it. If it isn't
// known how small it is, that's the /24.
func (n *networks) around(ip netip.Addr) netip.Prefix {
	p := contract.Network(ip)
	if s := smallest(n.all, ip); s.Bits() > p.Bits() && ip.Is4() {
		return s
	}
	return p
}

// inside returns the smaller networks in one, where something else may answer.
func (n *networks) inside(p netip.Prefix) []netip.Prefix {
	out := []netip.Prefix{} // never NULL
	for _, s := range n.all {
		if s.Bits() > p.Bits() && p.Contains(s.Addr()) {
			out = append(out, s)
		}
	}
	return out
}

// ends returns a network's first and last address. A condition with these can use an index, and <<= can't.
func ends(p netip.Prefix) (first, last netip.Addr) {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < 8*len(b); i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	last, _ = netip.AddrFromSlice(b)
	return p.Masked().Addr(), last
}

// compare gives the targets of a job their controls.
func (c *comparer) compare(ctx context.Context, device string, list []*enrichv1.Target) error {
	if len(list) == 0 {
		return nil
	}
	var ips []netip.Addr
	for _, t := range list {
		ip, _ := contract.Addr(t.GetIp())
		ips = append(ips, ip)
	}
	// What a router answers itself is its own, and so is what the network's DNS server does. The others only seem to.
	routers, dns := map[netip.Addr]bool{}, map[netip.Addr]bool{}
	rows, _ := c.tx.Query(ctx, `
		SELECT t.ip, `+router("$1", "$2", "$3", "t.ip")+`, EXISTS (SELECT 1 FROM named_dns_servers n WHERE n.org_id = $1 AND n.address_space_id = $2 AND n.ip = t.ip AND n.named_at > $5)
		FROM unnest($4::inet[]) AS t (ip)`, c.org, c.space, device, ips, c.now.Add(-namedWithin))
	var ip netip.Addr
	var routes, named bool
	if _, err := pgx.ForEachRow(rows, []any{&ip, &routes, &named}, func() error {
		routers[ip.Unmap()], dns[ip.Unmap()] = routes, named
		return nil
	}); err != nil {
		return fmt.Errorf("finding out who really answers: %w", err)
	}
	said := map[string]*contract.PortSet{"tcp": {}, "udp": {}}
	rows, _ = c.tx.Query(ctx, `SELECT transport, port FROM own_ports WHERE org_id = $1 AND `+isDevice("device_id", "$2"), c.org, device)
	var transport string
	var port int32
	if _, err := pgx.ForEachRow(rows, []any{&transport, &port}, func() error {
		said[transport].Add(uint16(port)) //nolint:gosec // the database has only ports
		return nil
	}); err != nil {
		return fmt.Errorf("reading which ports are the device's: %w", err)
	}
	for i, t := range list {
		if routers[ips[i]] {
			continue
		}
		n, err := c.network(ctx, ips[i])
		if err != nil {
			return err
		}
		t.Controls = n.controls(ips)
		t.InPlace = n.inPlace
		own := map[string][]uint16{"tcp": said["tcp"].List(), "udp": said["udp"].List()}
		if dns[ips[i]] {
			own["tcp"], own["udp"] = append(own["tcp"], 53), append(own["udp"], 53)
		}
		t.OwnTcp, t.OwnUdp = contract.Ports(own["tcp"]...).Ranges(), contract.Ports(own["udp"]...).Ranges()
	}
	return nil
}

// router is an SQL expression: whether an address is a router's. That's an eye's gateway, what a range says is its
// anchor, an address that several routers share, and a polled device that knows hosts in more than one network, as
// internal/classify/devices has it. Being polled isn't enough: switches and access points are as well.
func router(org, space, device, ip string) string {
	return `(EXISTS (SELECT 1 FROM eye_gateways g WHERE g.org_id = ` + org + ` AND g.device_id = ` + device + `)
		OR EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = ` + org + ` AND r.address_space_id = ` + space + ` AND r.anchor = ` + ip + `)
		OR EXISTS (SELECT 1 FROM bindings v WHERE v.org_id = ` + org + ` AND v.address_space_id = ` + space + ` AND v.ip = ` + ip + ` AND v.closed_at IS NULL AND v.mac::text ~ '` + sharedMAC + `')
		OR (SELECT count(DISTINCT (a.address_space_id, network(set_masklen(a.ip, coalesce(a.prefix_length, 24))))) FROM infrastructure_devices i JOIN infrastructure_addresses a USING (org_id, infrastructure_device_id)
			WHERE i.org_id = ` + org + ` AND i.device_id = ` + device + ` AND family(a.ip) = 4 AND NOT a.ip <<= '127.0.0.0/8'
				AND EXISTS (SELECT 1 FROM router_listings l WHERE l.org_id = a.org_id AND l.infrastructure_device_id = a.infrastructure_device_id
					AND l.address_space_id = a.address_space_id AND l.ip << network(set_masklen(a.ip, coalesce(a.prefix_length, 24))))) > 1)`
}

// sharedMAC fits the MACs that routers share an address with: VRRP and CARP, HSRP, and GLBP. See identity.ParseVirtualGateway.
const sharedMAC = `^(00:00:5e:00:0[12]:|00:00:0c:07:ac:|00:00:0c:9f:f|00:05:73:a0:0|00:07:b4:0[0-3]:)`

// network returns what the targets around an address are compared with.
func (c *comparer) network(ctx context.Context, ip netip.Addr) (*network, error) {
	var err error
	if c.nets == nil {
		if c.nets, err = readNetworks(ctx, c.tx, c.org, c.space); err != nil {
			return nil, err
		}
	}
	p := c.nets.around(ip)
	if n := c.known[p]; n != nil {
		return n, nil
	}
	n := &network{}
	if p.Addr().Is4() {
		err = c.unusedIPv4(ctx, ip, p, n)
	} else {
		n.free, err = c.unusedIPv6(ctx, p)
	}
	if err != nil {
		return nil, fmt.Errorf("looking for addresses that nobody has: %w", err)
	}
	first, last := ends(p)
	inside := c.nets.inside(p)
	rows, _ := c.tx.Query(ctx, `
		SELECT worker_id, transport, port, array_agg(DISTINCT answer) FROM stand_ins
		WHERE org_id = $1 AND address_space_id = $2 AND ip BETWEEN $3 AND $4 AND NOT ip <<= ANY($5::cidr[]) AND over_job IS NULL AND last_at > $6
		GROUP BY worker_id, transport, port HAVING count(DISTINCT answer) <= 8 ORDER BY count(*) DESC, transport, port, worker_id LIMIT $7`,
		c.org, c.space, first, last, inside, c.now.Add(-standInsRemembered), maxRemembered)
	var worker, transport string
	var port int32
	var answers [][]byte
	add := func(worker string, answers [][]byte) {
		t := enrichv1.Transport_TRANSPORT_TCP
		if transport == "udp" {
			t = enrichv1.Transport_TRANSPORT_UDP
		}
		n.inPlace = append(n.inPlace, &enrichv1.InPlace{WorkerId: worker, Transport: t, Port: uint32(port), Answers: answers}) //nolint:gosec // the database has only ports
	}
	if _, err := pgx.ForEachRow(rows, []any{&worker, &transport, &port, &answers}, func() error {
		add(worker, slices.Clone(answers))
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading what was answered in place of others: %w", err)
	}
	if len(n.controls(nil)) > 0 {
		// Once it has turned out whose they are, there's no need to ask again.
		rows, _ := c.tx.Query(ctx, `
			SELECT transport, port FROM active_services
			WHERE org_id = $1 AND address_space_id = $2 AND ip BETWEEN $3 AND $4 AND NOT ip <<= ANY($5::cidr[]) AND own_looks = 0 AND (protocol <> '' OR data <> '')
				AND NOT (transport = 'tcp' AND port = ANY($6) OR transport = 'udp' AND port = ANY($7))
			GROUP BY transport, port HAVING count(DISTINCT device_id) >= $8 AND max(protocol || product || version || data) = min(protocol || product || version || data)
			ORDER BY count(*) DESC, transport, port LIMIT $9`,
			c.org, c.space, first, last, inside, numbers(contract.Usual(enrichv1.Transport_TRANSPORT_TCP)), numbers(contract.Usual(enrichv1.Transport_TRANSPORT_UDP)), alikeDevices, maxAlike)
		if _, err := pgx.ForEachRow(rows, []any{&transport, &port}, func() error {
			add("", nil)
			return nil
		}); err != nil {
			return nil, fmt.Errorf("looking for ports that are alike: %w", err)
		}
	}
	c.known[p] = n
	return n, nil
}

func numbers(list []uint16) (out []int32) {
	for _, p := range list {
		out = append(out, int32(p))
	}
	return out
}

func (c *comparer) excluded(ip netip.Addr) bool {
	return slices.ContainsFunc(c.exclusions, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// unusedIPv4 finds the addresses of a network that nobody has: an eye has swept them lately, and nobody has ever been
// heard there. If there aren't enough, it's the network's own address, if a polled device says where its network
// starts. ip is any address in it.
func (c *comparer) unusedIPv4(ctx context.Context, ip netip.Addr, p netip.Prefix, n *network) error {
	rows, _ := c.tx.Query(ctx, `
		SELECT f.ip FROM (SELECT set_masklen(network($3::cidr)::inet + n, 32) AS ip FROM generate_series(1, (1 << (32 - masklen($3::cidr))) - 2) n
			WHERE n % 4 IN (1, 2)) f -- the others can be the first or last address of a smaller network
		WHERE NOT f.ip <<= ANY($5::cidr[]) AND EXISTS (SELECT 1 FROM collection_coverage s WHERE s.org_id = $1 AND s.address_space_id = $2 AND s.target_kind = 'range' AND s.method IN ('arp_sweep', 'ip_sweep')
			AND s.cidr >>= f.ip AND s.last_ok AND s.last_ok_completed_at > $4 AND NOT f.ip <<= ANY(s.skipped))`, c.org, c.space, p, c.now.Add(-sweptWithin), c.nets.inside(p))
	swept, err := pgx.CollectRows(rows, pgx.RowTo[netip.Addr])
	if err != nil {
		return err
	}
	rand.Shuffle(len(swept), func(i, j int) { swept[i], swept[j] = swept[j], swept[i] })
	for some := range slices.Chunk(swept, askedAtOnce) {
		taken, err := inventory.TakenAddresses(ctx, c.tx, identity.OrgID(c.org), identity.SpaceID(c.space), some)
		if err != nil {
			return err
		}
		for ip, t := range taken {
			if t == (inventory.Taken{}) && !c.excluded(ip) {
				n.free = append(n.free, ip)
			}
		}
		if len(n.free) >= contract.MaxControls {
			break
		}
	}
	// In the network of a polled device, that's the first address. If that's in another one that's known, it's no
	// better than any address there.
	own := smallest(c.nets.polled, ip)
	if !own.IsValid() || smallest(c.nets.all, own.Addr()) != smallest(c.nets.all, ip) || c.excluded(own.Addr()) {
		return nil
	}
	var had bool
	if err := c.tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = $2 AND b.ip = $3)`, c.org, c.space, own.Addr()).Scan(&had); err != nil {
		return err
	}
	if !had {
		n.own = &enrichv1.Control{Ip: own.Addr().AsSlice(), NobodyCanHave: true}
	}
	return nil
}

// unusedIPv6 returns two addresses that it makes up. There are so many that nobody has them, and they always are the
// same in a network, so that the router doesn't look for new ones each time.
func (c *comparer) unusedIPv6(ctx context.Context, p netip.Prefix) (out []netip.Addr, err error) {
	var list []netip.Addr
	for n := range 10 {
		sum := sha256.Sum256(fmt.Appendf(nil, "%s %s %s %d", c.org, c.space, p, n))
		b := p.Addr().As16()
		copy(b[8:], sum[:8])
		list = append(list, netip.AddrFrom16(b))
	}
	taken, err := inventory.TakenAddresses(ctx, c.tx, identity.OrgID(c.org), identity.SpaceID(c.space), list)
	if err != nil {
		return nil, err
	}
	for _, ip := range list {
		if taken[ip] == (inventory.Taken{}) && !c.excluded(ip) && len(out) < contract.MaxControls {
			out = append(out, ip)
		}
	}
	return out, nil
}

// ---------------------------------------------------------------- what a look says

const (
	// ownLooks is how many looks have to find that a port is the device's own, so that it stays when something starts to
	// answer in its place. At one of them, the answers of both controls could have got lost.
	ownLooks = 2
	// untried goes before a job in silent_job, if it has nothing to say about the port.
	untried = "untried "
)

// stood returns the ports of an address where something else answered until now: going by this worker, and going by any
// other one that's still there and has proven it lately. This worker's that were over before this job are gone.
func (a *applier) stood(ctx context.Context, ip netip.Addr) (stood, elsewhere map[place]bool, err error) {
	if _, err := a.Exec(ctx, `DELETE FROM stand_ins WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND worker_id = $4 AND over_job <> $5`,
		a.org, a.space, ip, a.worker, a.job.GetJobId()); err != nil {
		return nil, nil, fmt.Errorf("results: forgetting what was answered in place of a device: %w", err)
	}
	return a.standing(ctx, ip)
}

// standing is what stood returns, and forgets nothing.
func (a *applier) standing(ctx context.Context, ip netip.Addr) (stood, elsewhere map[place]bool, err error) {
	rows, _ := a.Query(ctx, `SELECT i.transport, i.port, i.worker_id = $4 FROM stand_ins i WHERE i.org_id = $1 AND i.address_space_id = $2 AND i.ip = $3
		AND (i.worker_id = $4 AND (i.over_job IS NULL OR i.over_job = $6) OR i.over_job IS NULL AND i.last_at > $5 AND `+isThere("i.worker_id")+`)`,
		a.org, a.space, ip, a.worker, a.received.Add(-standInsRemembered), a.job.GetJobId())
	stood, elsewhere = map[place]bool{}, map[place]bool{}
	var p place
	var mine bool
	if _, err := pgx.ForEachRow(rows, []any{&p.transport, &p.port, &mine}, func() error {
		if mine {
			stood[p] = true
		} else {
			elsewhere[p] = true
		}
		return nil
	}); err != nil {
		return nil, nil, fmt.Errorf("results: reading what was answered in place of a device: %w", err)
	}
	return stood, elsewhere, nil
}

// proven returns when it last turned out that something gives an answer in place of the devices around an address. A
// worker that couldn't compare has only remembered that. It can be over at the other addresses by now, and still nobody
// knows about this one: its page has to say so.
func (a *applier) proven(ctx context.Context, ip netip.Addr, p place, answer []byte) (at time.Time, err error) {
	if a.nets == nil {
		if a.nets, err = readNetworks(ctx, a.Tx, string(a.org), a.space); err != nil {
			return at, err
		}
	}
	around := a.nets.around(ip)
	first, last := ends(around)
	var known *time.Time
	if err := a.QueryRow(ctx, `SELECT max(last_at) FROM stand_ins WHERE org_id = $1 AND address_space_id = $2 AND ip BETWEEN $3 AND $4 AND NOT ip <<= ANY($5::cidr[])
		AND worker_id = $6 AND transport = $7 AND port = $8 AND answer = $9`,
		a.org, a.space, first, last, a.nets.inside(around), a.worker, p.transport, p.port, answer).Scan(&known); err != nil {
		return at, fmt.Errorf("results: reading since when an answer is remembered: %w", err)
	}
	if known == nil {
		// Nothing is left of it. The job remembered it, so it's no older than this, and that's too old to go into
		// another job.
		return a.issued.Add(-standInsRemembered), nil
	}
	return *known, nil
}

// isThere is an SQL condition: that a worker can still scan an address space. $1 is the organization, and $2 the space.
func isThere(worker string) string {
	return `EXISTS (SELECT 1 FROM worker_address_spaces s JOIN worker_keys k USING (org_id, worker_id)
		WHERE s.org_id = $1 AND s.address_space_id = $2 AND s.worker_id = ` + worker + ` AND k.revoked_at IS NULL)`
}

// gone reports whether a worker isn't one of this address space any more. What it saw can't be checked again.
func (a *applier) gone(ctx context.Context, worker string) (gone bool, err error) {
	if err := a.QueryRow(ctx, `SELECT NOT `+isThere("$3"), a.org, a.space, worker).Scan(&gone); err != nil {
		return false, fmt.Errorf("results: finding out whether a worker is still there: %w", err)
	}
	return gone, nil
}

// isAbout reports whether a stand-in is about a port where this service is known. The one for every port without words
// isn't about those that said something this time, and those that the job says are the target's own: a person
// has said that, or DHCP.
func (a *applier) isAbout(s *enrichv1.StandIn, t *enrichv1.TargetResult, p place, known *enrichv1.Service) (bool, error) {
	if transportName(s.GetTransport()) != p.transport || slices.ContainsFunc(a.vouched, func(o OwnPort) bool { return o.Transport == p.transport && o.Port == int(p.port) }) {
		return false, nil
	}
	if s.GetPort() > 0 || !contract.Wordless(known) {
		return s.GetPort() == p.port, nil
	}
	lists := [][]*enrichv1.PortRange{s.GetExcept()}
	for _, asked := range a.job.GetTargets() {
		if bytes.Equal(asked.GetIp(), t.GetIp()) {
			lists = append(lists, asked.GetOwnTcp())
		}
	}
	for _, list := range lists {
		ports, err := contract.PortsIn(list)
		if err != nil {
			return false, err // it has been checked
		}
		if ports.Has(uint16(p.port)) { //nolint:gosec // the database has only ports
			return false, nil
		}
	}
	return true, nil
}

// stoodIn reports whether a result says that something else answers on a port, where this service is known.
func (a *applier) stoodIn(t *enrichv1.TargetResult, p place, known *enrichv1.Service) (bool, error) {
	for _, s := range t.GetStandIns() {
		if is, err := a.isAbout(s, t, p, known); is || err != nil {
			return is, err
		}
	}
	return false, nil
}

// takesEverything reports whether a result says that something takes every connection.
func takesEverything(t *enrichv1.TargetResult) bool {
	return slices.ContainsFunc(t.GetStandIns(), func(s *enrichv1.StandIn) bool { return s.GetPort() == 0 })
}

// standIns takes in which ports something else answered. What's stored about them never was the device's, so it goes
// without any news. It stays if there's a reason to believe that it was: the device was found to have it before,
// another worker that's still there saw it last, or it used to be something else. have loses what goes.
func (a *applier) standIns(ctx context.Context, ip netip.Addr, device identity.DeviceID, t *enrichv1.TargetResult, have map[place]*row) error {
	if a.overtaken {
		return nil
	}
	for _, s := range t.GetStandIns() {
		p, at := place{transportName(s.GetTransport()), s.GetPort()}, a.when(s.GetObservedAt().AsTime())
		proven := at
		if s.GetRemembered() {
			var err error
			if proven, err = a.proven(ctx, ip, p, s.GetAnswer()); err != nil {
				return err
			}
		}
		// What's only remembered is as old as the last proof. Otherwise it would keep itself alive.
		if _, err := a.Exec(ctx, `
			INSERT INTO stand_ins AS o (org_id, address_space_id, ip, transport, port, worker_id, answer, protocol, first_at, last_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)
			ON CONFLICT (org_id, address_space_id, ip, transport, port, worker_id) DO UPDATE SET answer = EXCLUDED.answer, protocol = EXCLUDED.protocol,
				first_at = least(o.first_at, EXCLUDED.first_at), last_at = greatest(o.last_at, EXCLUDED.last_at), over_job = NULL`,
			a.org, a.space, ip, p.transport, p.port, a.worker, s.GetAnswer(), s.GetProtocol(), proven); err != nil {
			return fmt.Errorf("results: noting what was answered in place of a device: %w", err)
		}
		for _, q := range sortedPlaces(have) {
			old := have[q]
			if is, err := a.isAbout(s, t, q, old.service); err != nil {
				return err
			} else if !is {
				continue
			}
			same := vague(old.service) || contract.Wordless(old.service) || string(contract.Likeness(old.service, ip)) == string(s.GetAnswer())
			another := old.worker != a.worker
			if another {
				gone, err := a.gone(ctx, old.worker)
				if err != nil {
					return err
				}
				another = !gone
			}
			if s.GetRemembered() || !same || another || old.own >= ownLooks || old.lastSeen.After(at) {
				if _, err := a.Exec(ctx, `UPDATE active_services SET silent_job = $6 WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND transport = $4 AND port = $5`,
					a.org, a.space, ip, q.transport, q.port, untried+a.job.GetJobId()); err != nil {
					return fmt.Errorf("results: noting a port that can't be looked at: %w", err)
				}
				continue
			}
			// What the device is may change with it, and that's no news either.
			if err := a.correct(ctx, func() error {
				return end(ctx, a.Tx, `
					DELETE FROM active_services s WHERE s.org_id = $1 AND s.address_space_id = $2 AND s.ip = $3 AND s.transport = $4 AND s.port = $5
					RETURNING `+endedColumns+`, $6::timestamptz, 'stand_in'`, a.org, a.space, ip, q.transport, q.port, at)
			}); err != nil {
				return err
			}
			a.Touch(device)
			delete(have, q)
		}
	}
	return nil
}

// correct does something that puts right what was wrong all along. What the triggers of internal/classify make of that
// isn't news.
func (a *applier) correct(ctx context.Context, do func() error) error {
	set := func(to string) error {
		if _, err := a.Exec(ctx, `SELECT set_config('panoptes.correction', $1, true)`, to); err != nil {
			return fmt.Errorf("results: %w", err)
		}
		return nil
	}
	if err := set("on"); err != nil {
		return err
	}
	if err := do(); err != nil {
		return err
	}
	return set("off")
}

// over notes that nothing else answers on some ports any more.
func (a *applier) over(ctx context.Context, ip netip.Addr, list map[place]bool) error {
	if a.overtaken {
		return nil
	}
	for p := range list {
		if _, err := a.Exec(ctx, `UPDATE stand_ins SET over_job = $7 WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND transport = $4 AND port = $5 AND worker_id = $6 AND over_job IS NULL`,
			a.org, a.space, ip, p.transport, p.port, a.worker, a.job.GetJobId()); err != nil {
			return fmt.Errorf("results: noting that nothing answers in place of a device any more: %w", err)
		}
	}
	return nil
}

const forgetOldStandIns = `DELETE FROM stand_ins WHERE last_at < $1`

// forgetStandIns takes away what nobody has confirmed for long.
func (r *Results) forgetStandIns(ctx context.Context, now time.Time) error {
	if _, err := r.pool.Exec(ctx, forgetOldStandIns, now.Add(-standInsKept)); err != nil {
		return fmt.Errorf("results: forgetting what was answered in place of devices: %w", err)
	}
	return nil
}
