package ingest

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/portlog"
	"github.com/melonsmasher/panoptes/internal/ingest/topology"
	"github.com/melonsmasher/panoptes/internal/snmp/rules"
)

const (
	// runsKept is how long forwarding runs stay after they've ended, by the switch's newest
	// reading. Then they've long stopped to matter to where anyone is.
	runsKept = 48 * time.Hour
	// neighborsKept is how long a neighbor stays that isn't heard any more, for the map.
	neighborsKept = 30 * 24 * time.Hour
	// neighborsGone is how many of those stay for each port. Whoever is on it can have another name with
	// every reading.
	neighborsGone = 20
)

// switches is what one transaction learns from and about the polled devices of an
// organization. Only one transaction at a time works on them, because how one switch is wired
// has a say in where the hosts of another one are.
type switches struct {
	*inventory.Tx
	org      string
	net      *network
	engine   *identity.Engine
	evidence *evidence
	// An absence decision after correlation can still need more addresses.
	hasAbsence bool

	devices map[string]*polled
	// ports are those that are something else than they were: who's behind them has to be looked
	// at again.
	ports map[topology.Place]bool
	// hosts are the addresses whose location has to be worked out again. It's true for those
	// that a switch itself had news about, and false if only the wiring is known better.
	hosts map[identity.MAC]bool
	// on are the ports that a switch has the address on, or had it lately, for the ones in hosts
	// that its forwarding table had news about.
	on map[identity.MAC][]topology.Place
	// behind are the ones that the wiring has news about.
	behind map[identity.MAC]bool
	// forwarded are the devices whose forwarding tables have been read, and renamed says that the
	// devices' own addresses aren't the same as before.
	forwarded map[string]bool
	renamed   bool
	// forwardedAt is when the oldest of those tables was read.
	forwardedAt map[string]time.Time
	// sharedSince marks the first combined reading of a newly confirmed shared crowd.
	sharedSince map[topology.Place]time.Time
	// waiting means a VLAN table was stored for the rest of its reading.
	waiting bool
	// heard are the entries that show that a host is there.
	heard []heardThere
	// moves are the changes of locations, to be announced once it's known whose they are.
	moves []move
	// relabeled are the ports with other neighbors than before, or that run differently. The index has all of that.
	relabeled map[topology.Place]bool
	// worse are the ports with new errors, which the index has as well.
	worse map[topology.Place]bool
	// relinked are the ports whose links have come up again since the last reading, or at another time than was thought.
	relinked []relinked
	// wiring is how it's all connected, owners has the devices' own addresses, and wireless
	// says whether there's an access point at a place, for those that somebody has asked about.
	wiring   *topology.Wiring
	owners   map[identity.MAC]string
	wireless map[topology.Place]bool
	// announces are the addresses of who announces themselves at a place, for those that somebody has asked about.
	announces map[topology.Place]map[identity.MAC]bool
	// maybe is for the ports that could turn out to be crowded,
	// and resolved for those where it's only known now that hosts are plugged in there.
	// passed is when those had the one reading with many devices, if that's what left it open: whoever was there then was too.
	// accessible are the phones and access points that announce themselves on a device's ports.
	maybe, resolved map[topology.Place]bool
	passed          map[topology.Place]span
	// placed are those where nobody could say until now that anybody is there at all, so whoever has been there counts, and not only
	// those who still are.
	placed     map[topology.Place]bool
	accessible map[string][]accessPoint
	// read is when each device was last read, by what is stored.
	read map[string]tablesRead
	// neighborLinks are each device's neighbors now, by which port of theirs it's on, as far as they're read. deviceMACs are its own
	// MACs, and lapsed the ports with a switch that was read until just now.
	neighborLinks map[string][]topology.Place
	deviceMACs    map[string][]string
	lapsed        map[topology.Place]bool
	// recognized are the ports with a neighbor that was there before, and that turned out just now to be a device that's read. Nothing has
	// happened there, whatever becomes of the port and of whoever is behind it.
	recognized map[topology.Place]bool
	// longSaid is who has said for longer than since the last look that they're at the other end of a port. nil: nobody.
	longSaid map[saidThere]bool
	// leadsAt is since when the places are known that lead on.
	leadsAt map[topology.Place]time.Time
}

// relinked is a port that's up now as before, only that it was thought to be so since another time.
type relinked struct {
	topology.Place
	was, is time.Time
}

// heardThere is a reading of a forwarding table, for the identity engine.
type heardThere struct {
	device       *polled
	entries      []topology.Entry
	at, received time.Time
}

// polled is a device whose snapshots are being worked in.
type polled struct {
	deviceRow
	// readAt is when each table was last read in full, by the time columns of
	// infrastructure_state.
	readAt map[string]time.Time
	system systemRow
	// answered is when it last answered, and by that got a place in the inventory.
	answered time.Time
	// rewired says that its interfaces were read just now, and again that they had been before.
	// macs are theirs, if they or its addresses were read.
	rewired, again bool
	// listed are the addresses that it said are its own, just now.
	listed []listing
	macs   []identity.MAC
	// notOwn are the devices that have some of those MACs, and aren't known to be this one.
	notOwn []string
	// baselineUntil is when its first cycle ended. Zero: it hasn't.
	baselineUntil time.Time
	// enrolled says that it has just got its place in the inventory. Until then, nobody could be said to be at its ports.
	enrolled bool

	// states is what the reading that's being worked in says about when the ports have changed. started is
	// when the device did, liar says that it isn't believed about the ports, and unitsAt is when it last
	// said what it's made of.
	states           *portlog.Reading
	started, unitsAt time.Time
	liar             bool
	// indexedStart is the start that the search index has.
	indexedStart time.Time
	// engine is the SNMPv3 engine that answered the reading that's being worked in.
	engine *envelopev1.SnmpEngine
	// configVersion is the eye's config that it was read under.
	configVersion uint64
	// displaced says that something else is at its address, by what was read just now.
	displaced bool
	// A complete response can arrive before the hardware that identifies it.
	unclear     time.Time
	replacement bool
	// late says that the reading that's being worked in is older than what has said which device it is, and which engine
	// it has now.
	late bool
	// unsure says that the reading that's being worked in may be of another device, and that its interfaces will tell.
	unsure bool

	// ports and rows are its interfaces, by the newest reading. nil: there hasn't been one.
	ports  *topology.Ports
	rows   *envelopev1.SnmpInterfacesRows
	loaded bool
	stp    stpSwitchState
}

type systemRow struct{ Name, Description, Location, Contact, ObjectID string }

// lockSwitches makes the transactions that are about polled devices take turns. It has to come
// before anything else that they lock.
func lockSwitches(ctx context.Context, tx pgx.Tx, org string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('switches ' || $1, 0))`, org); err != nil {
		return fmt.Errorf("ingest: waiting for the switches: %w", err)
	}
	return nil
}

func newSwitches(tx *inventory.Tx, org string, n *network, engine *identity.Engine, e *evidence) *switches {
	return &switches{
		Tx: tx, org: org, net: n, engine: engine, evidence: e, devices: map[string]*polled{},
		ports: map[topology.Place]bool{}, hosts: map[identity.MAC]bool{}, relabeled: map[topology.Place]bool{}, worse: map[topology.Place]bool{},
		on: map[identity.MAC][]topology.Place{}, behind: map[identity.MAC]bool{}, forwarded: map[string]bool{}, wireless: map[topology.Place]bool{}, announces: map[topology.Place]map[identity.MAC]bool{},
		sharedSince: map[topology.Place]time.Time{},
		maybe:       map[topology.Place]bool{}, resolved: map[topology.Place]bool{},
		passed: map[topology.Place]span{}, placed: map[topology.Place]bool{}, read: map[string]tablesRead{}, forwardedAt: map[string]time.Time{}, accessible: map[string][]accessPoint{},
		neighborLinks: map[string][]topology.Place{}, recognized: map[topology.Place]bool{}, lapsed: map[topology.Place]bool{},
	}
}

// work takes in a batch of snapshots, works out what follows for the wiring and for where the
// hosts are, and leaves what the switches heard to the identity engine.
func (s *switches) work(ctx context.Context, runs []*run) error {
	runs = slices.SortedStableFunc(slices.Values(runs), func(a, b *run) int { return a.started.Compare(b.started) })
	var read []string
	tables := false
	for _, r := range runs {
		read = append(read, r.header.GetTarget().GetDevice().GetInfrastructureDeviceId())
		tables = tables || r.rows.GetSnmpFdb() != nil
	}
	var before string
	if !tables {
		var err error
		if before, err = s.wiringOf(ctx, read); err != nil {
			return err
		}
	}
	for _, r := range runs {
		if err := s.take(ctx, r); err != nil {
			return err
		}
	}
	if err := s.settle(ctx); err != nil {
		return err
	}
	if err := s.touchWorse(ctx); err != nil {
		return err
	}
	// How everything is wired takes longer to work out the more switches there are. If nothing has changed that it goes by, it's as it was.
	// Some of that also goes by how long ago something was. The next table of any switch sees to that, or the review.
	if len(s.forwarded) == 0 && !s.renamed && len(s.ports) == 0 && len(s.hosts) == 0 && len(s.relabeled) == 0 {
		same := len(runs) == 1 && s.waiting
		if !tables {
			after, err := s.wiringOf(ctx, read)
			if err != nil {
				return err
			}
			same = before == after
		}
		if same {
			s.giveChances(&s.evidence.batch)
			return nil
		}
	}
	for _, step := range []func(context.Context) error{s.rewire, s.relocate} {
		if err := step(ctx); err != nil {
			return err
		}
	}
	s.listen()
	s.giveChances(&s.evidence.batch)
	return nil
}

// ofVLAN is what the instances of a table are called that there's one of for each VLAN, with the
// VLAN after it.
const ofVLAN = "vlan "

func (p *polled) snapshotSpace(name string) string {
	if vrf, ok := strings.CutPrefix(name, "vrf "); ok {
		return p.VRFs[vrf]
	}
	return p.Space
}

// contextOf names the instance of a table that a snapshot is of.
func contextOf(r *run) string {
	switch c := r.header.GetTarget().GetDevice().GetContext().GetContext().(type) {
	case *envelopev1.SnmpContext_VlanId:
		return ofVLAN + strconv.FormatUint(uint64(c.VlanId), 10)
	case *envelopev1.SnmpContext_Vrf:
		return "vrf " + clean(c.Vrf)
	}
	return ""
}

func (s *switches) device(ctx context.Context, id string) (*polled, error) {
	if p := s.devices[id]; p != nil {
		return p, nil
	}
	i := slices.IndexFunc(s.net.devices, func(d deviceRow) bool { return d.ID == id })
	if i < 0 {
		return nil, fmt.Errorf("ingest: there's no polled device %q", id)
	}
	p := &polled{deviceRow: s.net.devices[i], readAt: map[string]time.Time{}}
	var at [9]*time.Time
	var until *time.Time
	err := s.QueryRow(ctx, `SELECT system_name, description, location, contact, object_id, system_at, interfaces_at, addresses_at, neighbors_at,
			forwarding_at, interfaces_first_at, interfaces_before, addresses_before, neighbors_before, baseline_until
		FROM infrastructure_state WHERE org_id = $1 AND infrastructure_device_id = $2`, s.org, id).
		Scan(&p.system.Name, &p.system.Description, &p.system.Location, &p.system.Contact, &p.system.ObjectID, &at[0], &at[1], &at[2], &at[3], &at[4], &at[5], &at[6], &at[7], &at[8], &until)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("ingest: reading the state of a device: %w", err)
	}
	for i, column := range []string{"system_at", "interfaces_at", "addresses_at", "neighbors_at", "forwarding_at", "interfaces_first_at", "interfaces_before", "addresses_before", "neighbors_before"} {
		if at[i] != nil {
			p.readAt[column] = at[i].UTC()
		}
	}
	if until != nil {
		p.baselineUntil = until.UTC()
	}
	if err := s.loadClock(ctx, p); err != nil {
		return nil, err
	}
	if err := s.loadSTPState(ctx, p); err != nil {
		return nil, err
	}
	s.devices[id] = p
	return p, nil
}

// take works in one complete snapshot of a device. Snapshots can arrive in any order: for most
// tables only the newest one counts, and for neighbors and forwarding entries every one says
// when something was there.
func (s *switches) take(ctx context.Context, r *run) error {
	p, err := s.device(ctx, r.header.GetTarget().GetDevice().GetInfrastructureDeviceId())
	if err != nil {
		return err
	}
	if err := s.evidence.dropDeleted(ctx, s.Tx, r.rows, p.snapshotSpace(contextOf(r)), r.started, r.finished, r.received); err != nil {
		return err
	}
	p.states, p.engine, p.configVersion = statesOf(r), engineOf(r.header), r.configVersion
	if it, err := s.stillIt(ctx, p, r); err != nil {
		return err
	} else if !it {
		if !p.replacement {
			p.unclear = latestOf(p.unclear, r.started)
		}
		s.evidence.ignore("another_device")
		return nil
	}
	// Some never say what they're made of. The engine that has signed is known all the same.
	if err := s.pin(ctx, p, time.Time{}); err != nil {
		return err
	}
	if err := s.fillGaps(ctx, p, r); err != nil {
		return err
	}
	// An old table's interface numbers belong to the old list. Finish it before
	// keep can replace the list, even if the next forwarding reading never arrives.
	if r.rows.GetSnmpInterfaces() != nil && r.started.After(p.readAt["interfaces_at"]) {
		if err := s.finishVLANs(ctx, p); err != nil {
			return err
		}
	}
	var round time.Time
	if r.rows.GetSnmpFdb() != nil {
		round, err = s.beginVLAN(ctx, p, r)
		if err != nil {
			return err
		}
	}
	newest, err := s.keep(ctx, p, r)
	if err != nil {
		return err
	}
	if r.started.After(p.answered) {
		p.answered = r.started
	}
	if m := identity.Method(r.method()); m == identity.MethodSNMPFDB || m == identity.MethodSNMPAddresses {
		if err := s.watch(ctx, p, m, "", r.started); err != nil {
			return err
		}
	}
	switch rows := r.rows.GetRows().(type) {
	case *envelopev1.SnapshotChunk_SnmpSystem:
		if newest && p.unsure && p.callsItselfElse(rows.SnmpSystem) {
			return s.putOffSystem(ctx, p, r.started)
		}
		if newest {
			return s.takeSystem(ctx, p, rows.SnmpSystem, r.started)
		}
	case *envelopev1.SnapshotChunk_SnmpInterfaces:
		if newest {
			return s.takeInterfaces(ctx, p, r.header, rows.SnmpInterfaces, r.started)
		}
	case *envelopev1.SnapshotChunk_SnmpLldp:
		return s.takeNeighbors(ctx, p, topology.LLDP, r.rows, r.started)
	case *envelopev1.SnapshotChunk_SnmpCdp:
		return s.takeNeighbors(ctx, p, topology.CDP, r.rows, r.started)
	case *envelopev1.SnapshotChunk_SnmpEdp:
		return s.takeNeighbors(ctx, p, topology.EDP, r.rows, r.started)
	case *envelopev1.SnapshotChunk_SnmpFdb:
		if !round.IsZero() {
			if newest {
				return s.waitForVLANs(ctx, p, r, round)
			}
			// A second copy of a waiting table must not go into the history on its own.
			var held bool
			if err := s.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM infrastructure_snapshots
				WHERE org_id = $1 AND infrastructure_device_id = $2 AND method = 'snmp_fdb' AND context = $3 AND vlan_round = $4)`,
				s.org, p.ID, contextOf(r), round).Scan(&held); err != nil {
				return fmt.Errorf("ingest: looking for a waiting table: %w", err)
			}
			if held {
				s.waiting = true
				return nil
			}
		}
		return s.takeForwarding(ctx, p, contextOf(r), rows.SnmpFdb, r.started, r.received, vlanRound(r.rows))
	case *envelopev1.SnapshotChunk_SnmpAddresses:
		if newest {
			p.reads("addresses", r.started)
			return s.takeAddresses(ctx, p, rows.SnmpAddresses, r.started, r.received)
		}
	case *envelopev1.SnapshotChunk_SnmpNeighbors:
		return s.takeCache(ctx, p, contextOf(r), rows.SnmpNeighbors, r.started, r.received)
	}
	return nil
}

const (
	// shortBreak is the shortest time without a reading that counts as not looking.
	shortBreak = 15 * time.Minute
	// sameCycle is less than any pause between two cycles. The tables of a device that has one
	// for each VLAN are read right after one another.
	sameCycle = time.Minute
)

// watchSpan is a time in which a device was being watched. pause is how long it was between its last two readings, or what's usual
// from before it.
type watchSpan struct {
	from, until time.Time
	pause       *time.Duration
}

// goesOn reports whether a device was still being watched up to a reading, given the last stretches, the newest first. usual is how
// often the table is read at least. Some devices are so slow that they're read less often. But an outage isn't what's usual, or the
// next one would pass for watching. So it takes three pauses alike in a row, with nothing but a reading between them.
func goesOn(list []watchSpan, usual time.Duration, at time.Time) bool {
	pause := at.Sub(list[0].until)
	if list[0].pause != nil {
		usual = max(usual, *list[0].pause)
	}
	if pause <= max(shortBreak, usual*5/2) {
		return true
	}
	if len(list) < 3 {
		return false
	}
	for i, s := range list[:2] {
		before := s.from.Sub(list[i+1].until)
		if before > pause*3/2 || pause > before*3/2 || s.until.Sub(s.from) > pause/2 {
			return false
		}
	}
	return true
}

// watch notes that a table was read. A device is being watched from one reading to the next,
// unless that took much longer than usual. space is empty for a table that isn't about
// one address space.
func (s *switches) watch(ctx context.Context, p *polled, method identity.Method, space string, at time.Time) error {
	rows, _ := s.Query(ctx, `SELECT watched_from, watched_until, pause FROM infrastructure_watches
		WHERE org_id = $1 AND infrastructure_device_id = $2 AND method = $3 AND address_space_id = $4 ORDER BY watched_from DESC LIMIT 3`, s.org, p.ID, method, space)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (x watchSpan, err error) { return x, row.Scan(&x.from, &x.until, &x.pause) })
	if err != nil {
		return fmt.Errorf("ingest: reading how a device is watched: %w", err)
	}
	if len(list) > 0 && !at.After(list[0].until) {
		return nil
	}
	usual := defaultIntervals[string(method)]
	if method == identity.MethodSNMPNeighbors {
		usual = max(usual, p.Neighbors)
	}
	var last *time.Duration
	if len(list) > 0 {
		last = list[0].pause
	}
	if len(list) > 0 && goesOn(list, usual, at) {
		pause := at.Sub(list[0].until)
		if pause < sameCycle && last != nil {
			pause = *last
		}
		_, err = s.Exec(ctx, `UPDATE infrastructure_watches SET watched_until = $5, pause = $6
			WHERE org_id = $1 AND infrastructure_device_id = $2 AND method = $3 AND watched_from = $4 AND address_space_id = $7`, s.org, p.ID, method, list[0].from, at, pause, space)
	} else {
		_, err = s.Exec(ctx, `INSERT INTO infrastructure_watches (org_id, infrastructure_device_id, method, watched_from, watched_until, pause, address_space_id)
			VALUES ($1, $2, $3, $4, $4, $5, $6)`, s.org, p.ID, method, at, last, space)
	}
	if err != nil {
		return fmt.Errorf("ingest: noting that a device is watched: %w", err)
	}
	return nil
}

// keep stores a snapshot, if there's no newer one of the same table.
func (s *switches) keep(ctx context.Context, p *polled, r *run) (newest bool, err error) {
	raw, err := proto.Marshal(r.rows)
	if err != nil {
		return false, fmt.Errorf("ingest: %w", err)
	}
	// A new context is kept only while the device and method are below their limit on contexts; and
	// any snapshot, new or a refresh of one that's there, only while the bytes of all the others plus
	// this one stay within the byte limit. So an eye can't fill the store with endless invented
	// contexts, nor with a few that it refreshes to the largest snapshot each, and reading them back
	// can't use much more memory than the byte limit. What's refused is counted, so it's seen that a
	// device has more than is kept; its kept table then simply ages, which the page shows.
	var exists bool
	var contexts, others int64
	if err := s.QueryRow(ctx, `SELECT count(*) FILTER (WHERE context = $4) > 0, count(*),
			coalesce(sum(octet_length(snapshot)) FILTER (WHERE context <> $4), 0)
		FROM infrastructure_snapshots WHERE org_id = $1 AND infrastructure_device_id = $2 AND method = $3`,
		s.org, p.ID, r.method(), contextOf(r)).Scan(&exists, &contexts, &others); err != nil {
		return false, fmt.Errorf("ingest: measuring what's kept: %w", err)
	}
	tooMany := !exists && contexts >= int64(cmp.Or(s.net.caps.storedContexts, maxStoredContexts))
	tooBig := others+int64(len(raw)) > int64(cmp.Or(s.net.caps.snapshotBytes, maxSnapshotBytes))
	if tooMany || tooBig {
		s.evidence.ignore("switch_tables_full")
		return false, nil
	}
	tag, err := s.Exec(ctx, `INSERT INTO infrastructure_snapshots AS s (org_id, infrastructure_device_id, method, context, eye_id, snapshot_id, started_at, received_at, snapshot)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (org_id, infrastructure_device_id, method, context) DO UPDATE SET eye_id = EXCLUDED.eye_id, snapshot_id = EXCLUDED.snapshot_id,
			started_at = EXCLUDED.started_at, received_at = EXCLUDED.received_at, pending = false, vlan_round = NULL, snapshot = EXCLUDED.snapshot
		WHERE s.started_at < EXCLUDED.started_at`,
		s.org, p.ID, r.method(), contextOf(r), r.eye, r.header.GetSnapshotId(), r.started, r.received, raw)
	if err != nil {
		return false, fmt.Errorf("ingest: keeping a snapshot: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// fillGaps completes a list of interfaces from the one before. If a device can't be asked for
// something that isn't essential, such as descriptions, the eye reports the rest. That doesn't mean
// that there are none any more.
func (s *switches) fillGaps(ctx context.Context, p *polled, r *run) error {
	if now := r.rows.GetSnmpLldp(); now != nil {
		return s.fillMED(ctx, p, r, now)
	}
	now := r.rows.GetSnmpInterfaces()
	if now == nil {
		return nil
	}
	unread := func(tables ...string) bool {
		return slices.ContainsFunc(r.header.GetErrors(), func(e *envelopev1.SnapshotError) bool {
			return rules.Unread(e) && slices.ContainsFunc(tables, func(t string) bool { return strings.Contains(e.GetSubject(), t) })
		})
	}
	noMLAG, noList, noPorts := unread("Mlag"), unread("dot1qVlan", "ieee8021QBridgeVlan", "extremeVlanIf"), unread("Vlan", "vlan", "vmMembership")
	// Cisco's list of VLANs is essential on IOS. On a Nexus, it can be missing. A switch always has a VLAN, so if it says that
	// there's no list, or shows an empty one, that isn't true.
	says := func(table string) bool {
		return slices.ContainsFunc(r.header.GetErrors(), func(e *envelopev1.SnapshotError) bool { return strings.Contains(e.GetSubject(), table) })
	}
	// Nor does it always say which of its ports are trunks. Then it isn't known what those carry, and what was known stays.
	noPorts = noPorts || says("vlanTrunk")
	noList = noList || len(now.Vlans) == 0 && says("vtpVlan")
	gap := func(i *envelopev1.InterfaceRow) bool {
		return i.IfAlias == nil || i.SpeedBps == nil || i.Mtu == nil || i.AdminStatus == nil || i.OperStatus == nil
	}
	unnamed := func(v *envelopev1.VlanRow) bool { return v.Name == nil }
	if !noMLAG && !noList && !noPorts && !slices.ContainsFunc(now.Interfaces, gap) && !slices.ContainsFunc(now.Vlans, unnamed) {
		return nil
	}
	_, chunks, err := s.kept(ctx, p, r.method(), false)
	if err != nil || len(chunks) == 0 {
		return err
	}
	before := chunks[0].GetSnmpInterfaces()
	interfaces, vlans, ports := map[uint32]*envelopev1.InterfaceRow{}, map[uint32]*envelopev1.VlanRow{}, map[uint32]*envelopev1.BridgePortRow{}
	for _, i := range before.GetInterfaces() {
		interfaces[i.IfIndex] = i
	}
	for _, v := range before.GetVlans() {
		vlans[v.VlanId] = v
	}
	for _, b := range before.GetBridgePorts() {
		ports[b.BridgePort] = b
	}
	// After a restart, a number can be another port. Then what was said by number is of no use.
	renumbered := slices.ContainsFunc(now.BridgePorts, func(b *envelopev1.BridgePortRow) bool {
		return ports[b.BridgePort] != nil && ports[b.BridgePort].IfIndex != b.IfIndex
	})
	for _, i := range now.Interfaces {
		was := interfaces[i.IfIndex]
		if was == nil {
			continue
		}
		if was.GetIfName() != i.GetIfName() || was.GetIfDescr() != i.GetIfDescr() {
			renumbered = renumbered || was.IfType != nil && i.IfType != nil && *was.IfType != *i.IfType
			continue
		}
		i.IfAlias, i.SpeedBps, i.Mtu = cmp.Or(i.IfAlias, was.IfAlias), cmp.Or(i.SpeedBps, was.SpeedBps), cmp.Or(i.Mtu, was.Mtu)
		i.AdminStatus, i.OperStatus = cmp.Or(i.AdminStatus, was.AdminStatus), cmp.Or(i.OperStatus, was.OperStatus)
	}
	listed := map[uint32]bool{}
	for _, v := range now.Vlans {
		listed[v.VlanId] = true
		if was := vlans[v.VlanId]; was != nil {
			v.Name = cmp.Or(v.Name, was.Name)
			if noPorts && !renumbered {
				v.Ports = cmp.Or(v.Ports, was.Ports)
			}
		}
	}
	for _, v := range before.GetVlans() {
		if noList && !listed[v.VlanId] {
			if renumbered {
				v.Ports = nil
			}
			now.Vlans = append(now.Vlans, v)
		}
	}
	if renumbered {
		return nil
	}
	for _, b := range now.BridgePorts {
		if was := ports[b.BridgePort]; was != nil && noPorts {
			b.Pvid = cmp.Or(b.Pvid, was.Pvid)
		}
	}
	if noMLAG && len(now.MlagPorts) == 0 {
		now.MlagPorts = before.GetMlagPorts()
	}
	if noMLAG && len(now.MlagPeers) == 0 {
		now.MlagPeers = before.GetMlagPeers()
	}
	return nil
}

// fillMED has a neighbor go on saying what it said over LLDP-MED before, if the switch wasn't asked for all of that now.
func (s *switches) fillMED(ctx context.Context, p *polled, r *run, now *envelopev1.SnmpLldpRows) error {
	if !slices.ContainsFunc(r.header.GetErrors(), func(e *envelopev1.SnapshotError) bool {
		return strings.HasPrefix(e.GetSubject(), "lldpXMed") && (rules.Unread(e) || strings.HasPrefix(e.GetMessage(), rules.NotAsked))
	}) {
		return nil
	}
	kept, chunks, err := s.kept(ctx, p, r.method(), false)
	if err != nil {
		return err
	}
	if len(chunks) == 0 {
		return s.recallMED(ctx, p, r, now)
	}
	if !kept[0].Started.Before(r.started) {
		return nil
	}
	type place struct{ port, index uint32 }
	before := map[place]*envelopev1.LldpSystem{}
	for _, n := range chunks[0].GetSnmpLldp().GetNeighbors() {
		before[place{n.LocalPortNum, n.RemoteIndex}] = n.GetSystem()
	}
	for _, n := range now.GetNeighbors() {
		is, was := n.GetSystem(), before[place{n.LocalPortNum, n.RemoteIndex}]
		if is == nil || was.GetMed() == nil || !proto.Equal(is.ChassisId, was.ChassisId) || !proto.Equal(is.PortId, was.PortId) {
			continue
		}
		med := proto.CloneOf(was.Med)
		proto.Merge(med, is.GetMed())
		is.Med = med
	}
	return nil
}

// recallMED is fillMED if there's no reading from before any more: it named a device that somebody has deleted since. What the others said is still
// known of each of them.
func (s *switches) recallMED(ctx context.Context, p *polled, r *run, now *envelopev1.SnmpLldpRows) error {
	type port struct{ neighbor, port string }
	before := map[port]*topology.MED{}
	rows, _ := s.Query(ctx, `SELECT neighbor, remote_port, med FROM infrastructure_neighbors
		WHERE org_id = $1 AND infrastructure_device_id = $2 AND protocol = $3 AND med IS NOT NULL AND last_seen < $4 ORDER BY last_seen`, s.org, p.ID, topology.LLDP, r.started)
	var at port
	var med *topology.MED
	if _, err := pgx.ForEachRow(rows, []any{&at.neighbor, &at.port, &med}, func() error { before[at], med = med, nil; return nil }); err != nil {
		return fmt.Errorf("ingest: reading what neighbors said over LLDP-MED: %w", err)
	}
	for _, x := range now.GetNeighbors() {
		n := topology.FromLLDP("", x.GetSystem())
		if was := before[port{n.ID, n.RemotePort}]; x.GetSystem() != nil && was != nil {
			said := was.Message()
			proto.Merge(said, x.GetSystem().GetMed())
			x.System.Med = said
		}
	}
	return nil
}

// keptSnapshot is the newest snapshot of a table.
type keptSnapshot struct {
	Context           string
	Started, Received time.Time
	Snapshot          []byte
}

// ofHosts are the tables that have others in them, and hostsKept is for how long they're worked in again. After that, nobody knows any
// more which of them were deleted: see the table deleted_macs.
var ofHosts = []string{"snmp_fdb", "snmp_lldp", "snmp_cdp", "snmp_edp", "snmp_neighbors"}

const hostsKept = 7 * 24 * time.Hour

// kept returns the newest snapshots of a device's tables, by the method that read them. keep bounds
// how many bytes are stored over all contexts, so what's read here is bounded too. Each snapshot's
// raw bytes are let go of as soon as it's decoded, since only the decoded form is used, so the raw
// and the decoded aren't both held at once.
func (s *switches) kept(ctx context.Context, p *polled, method string, pendingOnly bool) ([]keptSnapshot, []*envelopev1.SnapshotChunk, error) {
	return s.readKept(ctx, p, method, pendingOnly, false)
}

func (s *switches) readKept(ctx context.Context, p *polled, method string, pendingOnly, waitingOnly bool) ([]keptSnapshot, []*envelopev1.SnapshotChunk, error) {
	rows, _ := s.Query(ctx, `SELECT context, started_at, received_at, snapshot FROM infrastructure_snapshots
		WHERE org_id = $1 AND infrastructure_device_id = $2 AND method = $3 AND (pending OR NOT $4) AND (vlan_round IS NOT NULL OR NOT $5)
		ORDER BY CASE WHEN $5 THEN started_at END, context COLLATE "C"`, s.org, p.ID, method, pendingOnly, waitingOnly)
	defer rows.Close()
	var list []keptSnapshot
	var chunks []*envelopev1.SnapshotChunk
	for rows.Next() {
		var k keptSnapshot
		if err := rows.Scan(&k.Context, &k.Started, &k.Received, &k.Snapshot); err != nil {
			return nil, nil, fmt.Errorf("ingest: reading a snapshot again: %w", err)
		}
		// Waiting tables are accepted work. The age limit is only for reusing
		// previously applied observations. A deletion can still have intervened.
		if waitingOnly {
			if s.evidence.tooOld(k.Started) {
				continue
			}
		} else if slices.Contains(ofHosts, method) && k.Received.Before(s.evidence.batch.Now.Add(-hostsKept)) {
			continue
		}
		k.Started, k.Received = k.Started.UTC(), k.Received.UTC()
		c := &envelopev1.SnapshotChunk{}
		if err := proto.Unmarshal(k.Snapshot, c); err != nil && waitingOnly {
			s.evidence.ignore("unreadable_table") // or nothing of this switch would ever be taken again
			continue
		} else if err != nil {
			return nil, nil, fmt.Errorf("ingest: reading a snapshot again: %w", err)
		}
		k.Snapshot = nil // the raw bytes aren't needed once it's decoded
		list, chunks = append(list, k), append(chunks, c)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("ingest: reading a snapshot again: %w", err)
	}
	// It can be from before a device was deleted that it still has.
	for i, c := range chunks {
		if err := s.evidence.dropDeleted(ctx, s.Tx, c, p.snapshotSpace(list[i].Context), list[i].Started, list[i].Started, list[i].Received); err != nil {
			return nil, nil, err
		}
	}
	return list, chunks, nil
}

// vlanListComplete reports whether an interfaces snapshot read the device's VLAN list without
// a refusal, timeout, or failed walk on any VLAN-list table.
func vlanListComplete(h *envelopev1.SnapshotHeader) bool {
	if !h.GetComplete() {
		return false
	}
	return !slices.ContainsFunc(h.GetErrors(), func(e *envelopev1.SnapshotError) bool {
		if !rules.Unread(e) {
			return false
		}
		s := e.GetSubject()
		return strings.Contains(s, "dot1qVlan") || strings.Contains(s, "ieee8021QBridgeVlan") ||
			strings.Contains(s, "extremeVlanIf") || strings.Contains(s, "vtpVlan")
	})
}

// loadPorts reads the device's interfaces, unless that's been done.
func (s *switches) loadPorts(ctx context.Context, p *polled) error {
	if p.loaded {
		return nil
	}
	p.loaded = true
	_, chunks, err := s.kept(ctx, p, "snmp_interfaces", false)
	if err != nil || len(chunks) == 0 {
		return err
	}
	p.rows = chunks[0].GetSnmpInterfaces()
	p.ports = topology.ReadPorts(p.rows)
	p.ports.VLANsComplete = vlanListComplete(chunks[0].GetHeader())
	return nil
}

// reads notes that the device's interfaces or addresses were read, and when that was the last time before.
func (p *polled) reads(table string, at time.Time) {
	if last, ok := p.readAt[table+"_at"]; ok {
		p.readAt[table+"_before"] = last
	}
	p.readAt[table+"_at"] = at
}

// ---------------------------------------------------------------- interfaces

// interfaceRow is a row of infrastructure_interfaces, without the port's role.
type interfaceRow struct {
	Name        string  `json:"name"`
	IfIndex     uint32  `json:"if_index"`
	Description string  `json:"description"`
	Alias       string  `json:"alias"`
	Type        uint32  `json:"if_type"`
	Physical    bool    `json:"physical"`
	MAC         *string `json:"mac"`
	Admin       string  `json:"admin_status"`
	Oper        string  `json:"oper_status"`
	Speed       uint64  `json:"speed_bps"`
	MTU         uint32  `json:"mtu"`
	Duplex      string  `json:"duplex"`
	LAG         *string `json:"lag"`
	MLAG        *uint32 `json:"mlag_id"`
	PVID        *uint32 `json:"pvid"`
	Tagged      []int32 `json:"tagged_vlans"`
	Untagged    []int32 `json:"untagged_vlans"`
}

func rowOf(p topology.Port) interfaceRow {
	vlans := func(list []uint32) []int32 {
		out := make([]int32, len(list))
		for i, v := range list {
			out[i] = int32(v) //nolint:gosec // topology only returns valid VLANs
		}
		return out
	}
	r := interfaceRow{
		Name: p.Name, IfIndex: p.IfIndex, Description: p.Description, Alias: p.Alias, Type: p.Type, Physical: p.Physical(),
		Admin: enumName(p.Admin, "INTERFACE_ADMIN_STATUS_"), Oper: enumName(p.Oper, "INTERFACE_OPER_STATUS_"), Speed: p.SpeedBPS, MTU: p.MTU,
		Tagged: vlans(p.Tagged), Untagged: vlans(p.Untagged),
	}
	if p.Admin == 0 {
		r.Admin = ""
	}
	if p.Oper == 0 {
		r.Oper = ""
	}
	if p.Duplex != 0 {
		r.Duplex = enumName(p.Duplex, "INTERFACE_DUPLEX_")
	}
	if !p.MAC.IsZero() {
		mac := p.MAC.String()
		r.MAC = &mac
	}
	if p.LAG != "" {
		r.LAG = &p.LAG
	}
	if p.MLAG != 0 {
		r.MLAG = &p.MLAG
	}
	if p.PVID != 0 && p.PVID <= 4094 {
		r.PVID = &p.PVID
	}
	return r
}

func (s *switches) takeInterfaces(ctx context.Context, p *polled, header *envelopev1.SnapshotHeader, rows *envelopev1.SnmpInterfacesRows, at time.Time) error {
	if err := s.takeSystemPutOff(ctx, p, at); err != nil {
		return err
	}
	p.rows, p.ports, p.loaded = rows, topology.ReadPorts(rows), true
	p.ports.VLANsComplete = vlanListComplete(header)
	before := p.readAt["interfaces_at"]
	if _, p.again = p.readAt["interfaces_at"]; !p.again {
		p.readAt["interfaces_first_at"] = at
	}
	p.rewired, p.macs = true, p.ports.MACs()
	p.reads("interfaces", at)
	if err := s.noteHardware(ctx, p, before, at); err != nil {
		return err
	}
	added, err := s.noteFormerMACs(ctx, p, p.macs, at)
	if err != nil {
		return err
	}
	if err := s.recall(ctx, added); err != nil {
		return err
	}
	if err := s.noteOwnMACs(ctx, p); err != nil {
		return err
	}

	list := make([]interfaceRow, len(p.ports.List))
	for i, x := range p.ports.List {
		list[i] = rowOf(x)
	}
	doc, err := json.Marshal(list)
	if err != nil {
		return fmt.Errorf("ingest: %w", err)
	}
	if err := s.renamePorts(ctx, p, doc); err != nil {
		return err
	}
	var same bool
	if err := s.QueryRow(ctx, `SELECT coalesce(array_agg(DISTINCT mac ORDER BY mac) FILTER (WHERE mac IS NOT NULL), '{}')
			= (SELECT coalesce(array_agg(DISTINCT mac ORDER BY mac) FILTER (WHERE mac IS NOT NULL), '{}') FROM jsonb_populate_recordset(NULL::infrastructure_interfaces, $3))
		FROM infrastructure_interfaces WHERE org_id = $1 AND infrastructure_device_id = $2`, s.org, p.ID, doc).Scan(&same); err != nil {
		return fmt.Errorf("ingest: comparing the interfaces' addresses: %w", err)
	}
	s.renamed = s.renamed || !same
	// Whoever is behind a port that's gone, or that joined or left a LAG, is somewhere else now.
	changed, _ := s.Query(ctx, `
		WITH new AS (SELECT * FROM jsonb_populate_recordset(NULL::infrastructure_interfaces, $3)),
		gone AS (DELETE FROM infrastructure_interfaces o WHERE org_id = $1 AND infrastructure_device_id = $2 AND name NOT IN (SELECT name FROM new) RETURNING o.*),
		-- A member of a stack that restarts takes its ports along for a while. What they lead to is still there.
		kept AS (UPDATE port_states p SET led = to_jsonb(l) FROM gone, LATERAL (SELECT gone.role, gone.role_reason, gone.leads_on, gone.by_crowd, gone.crowd, gone.crowd_at, gone.crowd_sure_at,
				gone.leads_told, gone.leads_unread, gone.leads_since, gone.leads_checked, gone.leads_seen_at, gone.leads_quiet_at) l WHERE p.org_id = $1 AND p.infrastructure_device_id = $2 AND p.port = gone.name AND gone.leads_on IS NOT NULL)
		SELECT name FROM gone
		UNION SELECT o.name FROM infrastructure_interfaces o JOIN new USING (name) WHERE o.org_id = $1 AND o.infrastructure_device_id = $2
			AND (o.lag IS DISTINCT FROM new.lag OR o.mlag_id IS DISTINCT FROM new.mlag_id)`, s.org, p.ID, doc)
	names, err := pgx.CollectRows(changed, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("ingest: comparing the interfaces: %w", err)
	}
	for _, name := range names {
		s.ports[topology.Place{Device: p.ID, Port: name}] = true
		s.relabeled[topology.Place{Device: p.ID, Port: name}] = true // it can be gone, and what's written on it with it
	}
	// Of whoever is on a port, the index has how it runs, and what's written on it. Nearly always, that's as it was. So only
	// what's really different counts, or every reading would have thousands of devices indexed again.
	different, _ := s.Query(ctx, `
		WITH old AS (SELECT * FROM infrastructure_interfaces WHERE org_id = $1 AND infrastructure_device_id = $2),
		put AS (INSERT INTO infrastructure_interfaces AS o (org_id, infrastructure_device_id, name, if_index, description, alias, if_type, physical, mac,
			admin_status, oper_status, speed_bps, mtu, lag, mlag_id, pvid, tagged_vlans, untagged_vlans, duplex)
		SELECT $1::text, $2::text, name, if_index, description, alias, if_type, physical, mac,
			admin_status, oper_status, speed_bps, mtu, lag, mlag_id, pvid, tagged_vlans, untagged_vlans, duplex
		FROM jsonb_populate_recordset(NULL::infrastructure_interfaces, $3)
		ON CONFLICT (org_id, infrastructure_device_id, name) DO UPDATE SET if_index = EXCLUDED.if_index, description = EXCLUDED.description, alias = EXCLUDED.alias,
			if_type = EXCLUDED.if_type, physical = EXCLUDED.physical, mac = EXCLUDED.mac, admin_status = EXCLUDED.admin_status, oper_status = EXCLUDED.oper_status,
			speed_bps = EXCLUDED.speed_bps, mtu = EXCLUDED.mtu, lag = EXCLUDED.lag, mlag_id = EXCLUDED.mlag_id, pvid = EXCLUDED.pvid,
			tagged_vlans = EXCLUDED.tagged_vlans, untagged_vlans = EXCLUDED.untagged_vlans,
			-- It's only asked about if there's time. Until then, it's what it was, unless the port has changed.
			duplex = CASE WHEN EXCLUDED.duplex <> '' THEN EXCLUDED.duplex WHEN o.oper_status = EXCLUDED.oper_status THEN o.duplex ELSE '' END
		WHERE EXCLUDED.duplex NOT IN ('', o.duplex)
			OR (o.if_index, o.description, o.alias, o.if_type, o.physical, o.mac, o.admin_status, o.oper_status, o.speed_bps, o.mtu, o.lag, o.mlag_id, o.pvid, o.tagged_vlans, o.untagged_vlans)
			IS DISTINCT FROM (EXCLUDED.if_index, EXCLUDED.description, EXCLUDED.alias, EXCLUDED.if_type, EXCLUDED.physical, EXCLUDED.mac, EXCLUDED.admin_status,
				EXCLUDED.oper_status, EXCLUDED.speed_bps, EXCLUDED.mtu, EXCLUDED.lag, EXCLUDED.mlag_id, EXCLUDED.pvid, EXCLUDED.tagged_vlans, EXCLUDED.untagged_vlans)
		RETURNING *)
		SELECT unnest(array_remove(ARRAY[put.name, CASE WHEN old.lag IS DISTINCT FROM put.lag THEN old.lag END], NULL)) FROM put LEFT JOIN old USING (name)
		-- The index has nothing about an access point's own ports, and how fast a radio is changes all the time.
		WHERE NOT (SELECT coalesce(is_access_point($1, $2), false)) AND (put.alias, put.lag, `+runsAt("put")+`) IS DISTINCT FROM (old.alias, old.lag, `+runsAt("old")+`)`,
		s.org, p.ID, doc)
	if names, err = pgx.CollectRows(different, pgx.RowTo[string]); err != nil {
		return fmt.Errorf("ingest: storing the interfaces: %w", err)
	}
	for _, name := range names {
		s.relabeled[topology.Place{Device: p.ID, Port: name}] = true
	}
	if _, err := s.Exec(ctx, `WITH back AS (UPDATE port_states p SET led = NULL FROM port_states was WHERE p.org_id = $1 AND p.infrastructure_device_id = $2 AND p.led IS NOT NULL
				AND (was.org_id, was.infrastructure_device_id, was.port) = (p.org_id, p.infrastructure_device_id, p.port)
				AND EXISTS (SELECT 1 FROM infrastructure_interfaces i WHERE i.org_id = $1 AND i.infrastructure_device_id = $2 AND i.name = p.port)
			RETURNING p.port, coalesce(p.missing_since > $3::timestamptz - interval '1 day', true) AS lately, was.led)
		UPDATE infrastructure_interfaces o SET role = x.role, role_reason = x.role_reason, leads_on = x.leads_on, by_crowd = x.by_crowd, crowd = x.crowd, crowd_at = x.crowd_at, crowd_sure_at = x.crowd_sure_at,
			leads_told = x.leads_told, leads_unread = x.leads_unread, leads_since = x.leads_since, leads_checked = x.leads_checked, leads_seen_at = x.leads_seen_at, leads_quiet_at = x.leads_quiet_at
		FROM back, jsonb_populate_record(NULL::infrastructure_interfaces, back.led) x WHERE o.org_id = $1 AND o.infrastructure_device_id = $2 AND o.name = back.port AND back.lately`, s.org, p.ID, at); err != nil {
		return fmt.Errorf("ingest: noting where ports lead that are back: %w", err)
	}
	if err := s.storeVLANs(ctx, p); err != nil {
		return err
	}
	if err := s.takePortStates(ctx, p, before); err != nil {
		return err
	}
	if err := s.takeSTP(ctx, p, rows, before, at); err != nil {
		return err
	}
	if err := s.takePortHealth(ctx, p, rows, at); err != nil {
		return err
	}

	// What was read before can mean something else with these interfaces, or something at last.
	for _, m := range []struct {
		protocol topology.Protocol
		method   string
	}{{topology.LLDP, "snmp_lldp"}, {topology.CDP, "snmp_cdp"}, {topology.EDP, "snmp_edp"}} {
		kept, chunks, err := s.kept(ctx, p, m.method, false)
		if err != nil {
			return err
		}
		for i, c := range chunks {
			if err := s.takeNeighbors(ctx, p, m.protocol, c, kept[i].Started); err != nil {
				return err
			}
		}
	}
	kept, chunks, err := s.kept(ctx, p, "snmp_addresses", false)
	if err != nil {
		return err
	}
	for i, c := range chunks {
		if err := s.takeAddresses(ctx, p, c.GetSnmpAddresses(), kept[i].Started, kept[i].Received); err != nil {
			return err
		}
	}
	if kept, chunks, err = s.kept(ctx, p, "snmp_fdb", true); err != nil {
		return err
	}
	for i, c := range chunks {
		if err := s.takeForwarding(ctx, p, kept[i].Context, c.GetSnmpFdb(), kept[i].Started, kept[i].Received, vlanRound(c)); err != nil {
			return err
		}
	}
	return nil
}

// runsAt is the SQL for what the index has of how a port runs, see inventory.PortRuns: nothing while it's down, whatever the
// switch says then.
func runsAt(port string) string {
	return `CASE WHEN ` + inventory.PortUp(port) + ` THEN trunc(` + port + `.speed_bps / 1000000) || replace(` + port + `.duplex, 'unknown', '') END`
}

// renamePorts takes along what's known about ports that go by another name now, such as after
// somebody named them, or after an upgrade that spells them differently. To everything else here, a
// port is its name, so all the hosts on it would seem to have moved.
//
// It's the same port if it has the same number and is the same kind of interface, its old name is
// gone, and nothing had the new one. If a restart gave other numbers to the ports, their names are
// still there.
func (s *switches) renamePorts(ctx context.Context, p *polled, doc []byte) error {
	rows, _ := s.Query(ctx, `WITH new AS (SELECT * FROM jsonb_populate_recordset(NULL::infrastructure_interfaces, $3)),
			old AS (SELECT * FROM infrastructure_interfaces WHERE org_id = $1 AND infrastructure_device_id = $2)
		SELECT old.name, new.name FROM old JOIN new USING (if_index)
		WHERE old.if_type = new.if_type AND (old.mac = new.mac OR old.mac IS NULL OR new.mac IS NULL)
			AND old.name NOT IN (SELECT name FROM new) AND new.name NOT IN (SELECT name FROM old)`, s.org, p.ID, doc)
	var was, is []string
	var a, b string
	if _, err := pgx.ForEachRow(rows, []any{&a, &b}, func() error { was, is = append(was, a), append(is, b); return nil }); err != nil {
		return fmt.Errorf("ingest: looking for ports with another name: %w", err)
	}
	if len(was) == 0 {
		return nil
	}
	const names = `FROM unnest($3::text[], $4::text[]) AS n (was, "is") WHERE o.org_id = $1 AND o.infrastructure_device_id = $2 `
	for _, sql := range []string{
		`UPDATE infrastructure_interfaces o SET lag = n.is ` + names + `AND o.lag = n.was`,
		`UPDATE infrastructure_interfaces o SET name = n.is ` + names + `AND o.name = n.was`,
		`UPDATE locations o SET port = n.is ` + names + `AND o.port = n.was`,
		// A port that isn't there any more can have had the new name.
		`DELETE FROM port_states o USING unnest($3::text[], $4::text[]) AS n (was, "is") WHERE o.org_id = $1 AND o.infrastructure_device_id = $2 AND o.port = n.is`,
		`UPDATE port_states o SET port = n.is ` + names + `AND o.port = n.was`,
		`UPDATE port_changes o SET port = n.is ` + names + `AND o.port = n.was AND NOT EXISTS (SELECT 1 FROM port_changes x
			WHERE (x.org_id, x.infrastructure_device_id, x.port, x.month) = (o.org_id, o.infrastructure_device_id, n.is, o.month))`,
		`DELETE FROM port_counters o USING unnest($3::text[], $4::text[]) AS n (was, "is") WHERE o.org_id = $1 AND o.infrastructure_device_id = $2 AND o.port = n.is`,
		`UPDATE port_counters o SET port = n.is ` + names + `AND o.port = n.was`,
		`DELETE FROM port_power o USING unnest($3::text[], $4::text[]) AS n (was, "is") WHERE o.org_id = $1 AND o.infrastructure_device_id = $2 AND o.port = n.is`,
		`UPDATE port_power o SET port = n.is ` + names + `AND o.port = n.was`,
		`UPDATE port_errors o SET port = n.is ` + names + `AND o.port = n.was AND NOT EXISTS (SELECT 1 FROM port_errors x
			WHERE (x.org_id, x.infrastructure_device_id, x.port, x.day) = (o.org_id, o.infrastructure_device_id, n.is, o.day))`,
		`DELETE FROM stp_port_states o USING unnest($3::text[], $4::text[]) AS n (was, "is") WHERE o.org_id = $1 AND o.infrastructure_device_id = $2 AND o.port = n.is`,
		`UPDATE stp_port_states o SET port = n.is ` + names + `AND o.port = n.was`,
		// The new name can be one that another port had long ago.
		`UPDATE forwarding_runs o SET port = n.is ` + names + `AND o.port = n.was AND NOT EXISTS (SELECT 1 FROM forwarding_runs x
			WHERE (x.org_id, x.infrastructure_device_id, x.context, x.mac, x.vlan, x.port, x.first_at) = (o.org_id, o.infrastructure_device_id, o.context, o.mac, o.vlan, n.is, o.first_at))`,
		`UPDATE infrastructure_neighbors o SET port = n.is ` + names + `AND o.port = n.was AND NOT EXISTS (SELECT 1 FROM infrastructure_neighbors x
			WHERE (x.org_id, x.infrastructure_device_id, x.port, x.protocol, x.neighbor, x.remote_port) = (o.org_id, o.infrastructure_device_id, n.is, o.protocol, o.neighbor, o.remote_port))`,
		`WITH moved AS (DELETE FROM port_overrides o USING unnest($3::text[], $4::text[]) AS n (was, "is")
				WHERE o.org_id = $1 AND o.infrastructure_device_id = $2 AND o.port = n.was RETURNING n.is, o.treat_as)
			INSERT INTO port_overrides (org_id, infrastructure_device_id, port, treat_as) SELECT $1, $2, moved.is, treat_as FROM moved ON CONFLICT DO NOTHING`,
	} {
		if _, err := s.Exec(ctx, sql, s.org, p.ID, was, is); err != nil {
			return fmt.Errorf("ingest: giving ports another name: %w", err)
		}
	}
	for i := range was {
		old, now := topology.Place{Device: p.ID, Port: was[i]}, topology.Place{Device: p.ID, Port: is[i]}
		for mac, places := range s.on {
			for j := range places {
				if places[j] == old {
					s.on[mac][j] = now
				}
			}
		}
		for _, set := range []map[topology.Place]bool{s.ports, s.relabeled, s.worse} {
			if set[old] {
				delete(set, old)
				set[now] = true
			}
		}
		s.relabeled[now] = true // the index has the port's name
	}
	s.renamed = true
	return nil
}

func (s *switches) storeVLANs(ctx context.Context, p *polled) error {
	ids, names := []int32{}, []string{}
	for _, v := range p.ports.VLANs {
		ids, names = append(ids, int32(v.ID)), append(names, v.Name) //nolint:gosec // topology only returns valid VLANs
	}
	for _, sql := range []string{
		`DELETE FROM infrastructure_vlans WHERE org_id = $1 AND infrastructure_device_id = $2 AND vlan <> ALL($3::integer[]) AND $4::text[] IS NOT NULL`,
		`INSERT INTO infrastructure_vlans AS v (org_id, infrastructure_device_id, vlan, name)
			SELECT $1::text, $2::text, n.vlan, n.name FROM unnest($3::integer[], $4::text[]) AS n (vlan, name)
			ON CONFLICT (org_id, infrastructure_device_id, vlan) DO UPDATE SET name = EXCLUDED.name WHERE v.name <> EXCLUDED.name`,
	} {
		if _, err := s.Exec(ctx, sql, s.org, p.ID, ids, names); err != nil {
			return fmt.Errorf("ingest: storing the VLANs: %w", err)
		}
	}
	return nil
}

// ---------------------------------------------------------------- neighbors

// neighborRow is a row of infrastructure_neighbors, as far as the neighbor says it itself.
type neighborRow struct {
	Port         string   `json:"port"`
	Protocol     string   `json:"protocol"`
	Neighbor     string   `json:"neighbor"`
	RemotePort   string   `json:"remote_port"`
	Description  string   `json:"description"`
	PortName     string   `json:"remote_port_description"`
	MAC          *string  `json:"mac"`
	SystemName   string   `json:"system_name"`
	Capabilities []string `json:"capabilities"`
	Addresses    []string `json:"addresses"`
	// PortMAC is what it calls its own port, if that's a MAC address. Many telephones go by their IP address, and then it's the
	// only one that they say.
	PortMAC *string       `json:"port_mac"`
	MED     *topology.MED `json:"med"`
}

func rowOfNeighbor(n topology.Neighbor) neighborRow {
	row := neighborRow{
		Port: n.Port, Protocol: string(n.Protocol), Neighbor: n.ID, RemotePort: n.RemotePort, PortName: n.RemotePortDescription,
		SystemName: n.Name, Description: n.Description, Capabilities: append([]string{}, n.Capabilities...), Addresses: []string{}, MED: n.MED,
	}
	if m := n.PortMAC(); !m.IsZero() {
		mac := m.String()
		row.PortMAC = &mac
	}
	if !n.MAC.IsZero() {
		mac := n.MAC.String()
		row.MAC = &mac
	}
	for _, a := range n.Addresses {
		row.Addresses = append(row.Addresses, a.WithZone("").String())
	}
	return row
}

// otherNeighbors returns who a device hears now over anything but EDP. Extreme's switches speak that as well as LLDP, and
// LLDP says more. So EDP only adds the ones that are nowhere else. If one stops speaking LLDP, it's there over EDP from the
// next reading on, and the other way around.
func (s *switches) otherNeighbors(ctx context.Context, p *polled) ([]topology.Neighbor, error) {
	rows, _ := s.Query(ctx, `SELECT port, mac, system_name FROM infrastructure_neighbors WHERE org_id = $1 AND infrastructure_device_id = $2 AND protocol <> $3 AND current`, s.org, p.ID, topology.EDP)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (n topology.Neighbor, err error) {
		var mac net.HardwareAddr
		err = row.Scan(&n.Port, &mac, &n.Name)
		n.MAC = macOf(mac)
		return n, err
	})
	if err != nil {
		return nil, fmt.Errorf("ingest: reading the other neighbors: %w", err)
	}
	return list, nil
}

// takeNeighbors notes who announced themselves to a device by one of the protocols. The table
// says who's there now if nobody has looked since. An older one only says that they were there.
func (s *switches) takeNeighbors(ctx context.Context, p *polled, protocol topology.Protocol, c *envelopev1.SnapshotChunk, at time.Time) error {
	if err := s.loadPorts(ctx, p); err != nil || p.ports == nil {
		return err // it's read again when the interfaces are known
	}
	list := []neighborRow{}
	found := topology.ReadNeighbors(c.GetSnmpLldp(), c.GetSnmpCdp(), p.ports, p.rows)
	if protocol == topology.EDP {
		others, err := s.otherNeighbors(ctx, p)
		if err != nil {
			return err
		}
		found = slices.DeleteFunc(topology.ReadEDP(c.GetSnmpEdp(), p.ports), func(n topology.Neighbor) bool { return slices.ContainsFunc(others, n.Same) })
	}
	for _, n := range found {
		row := rowOfNeighbor(n)
		if !slices.ContainsFunc(list, func(o neighborRow) bool {
			return o.Port == row.Port && o.Neighbor == row.Neighbor && o.RemotePort == row.RemotePort
		}) {
			list = append(list, row)
		}
	}
	doc, err := json.Marshal(list)
	if err != nil {
		return fmt.Errorf("ingest: %w", err)
	}
	// The same table can be read again with other interfaces, and then what was made of it the
	// first time never was. Every statement returns the ports where the neighbors are different.
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM infrastructure_neighbors o WHERE org_id = $1 AND infrastructure_device_id = $2 AND protocol = $4 AND first_seen = $5 AND last_seen = $5
			AND NOT EXISTS (SELECT 1 FROM jsonb_populate_recordset(NULL::infrastructure_neighbors, $3) n
				WHERE (n.port, n.neighbor, n.remote_port) = (o.port, o.neighbor, o.remote_port))
			RETURNING port`, []any{s.org, p.ID, doc, protocol, at}},
		{`WITH new AS (SELECT * FROM jsonb_populate_recordset(NULL::infrastructure_neighbors, $3)),
			latest AS (SELECT NOT EXISTS (SELECT 1 FROM infrastructure_snapshots WHERE org_id = $1 AND infrastructure_device_id = $2
				AND method = 'snmp_' || $4::text AND started_at > $5)
				AND NOT EXISTS (SELECT 1 FROM infrastructure_neighbors WHERE org_id = $1 AND infrastructure_device_id = $2
				AND protocol = $4 AND last_seen > $5) AS here),
			old AS (SELECT * FROM infrastructure_neighbors WHERE org_id = $1 AND infrastructure_device_id = $2 AND protocol = $4),
			put AS (INSERT INTO infrastructure_neighbors AS o (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, remote_port_description,
					mac, port_mac, system_name, description, capabilities, addresses, med, first_seen, last_seen, current, announced_since)
				SELECT $1::text, $2::text, port, protocol, neighbor, remote_port, remote_port_description, mac, port_mac, system_name, description, capabilities, addresses, med,
					$5, $5, latest.here, $5 FROM new, latest
				ON CONFLICT (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port) DO UPDATE SET
					remote_port_description = CASE WHEN EXCLUDED.last_seen >= o.last_seen THEN EXCLUDED.remote_port_description ELSE o.remote_port_description END,
					mac = CASE WHEN EXCLUDED.last_seen >= o.last_seen THEN EXCLUDED.mac ELSE o.mac END, port_mac = EXCLUDED.port_mac,
					med = CASE WHEN EXCLUDED.last_seen >= o.last_seen THEN EXCLUDED.med ELSE o.med END,
					system_name = CASE WHEN EXCLUDED.last_seen >= o.last_seen THEN EXCLUDED.system_name ELSE o.system_name END,
					description = CASE WHEN EXCLUDED.last_seen >= o.last_seen THEN EXCLUDED.description ELSE o.description END,
					capabilities = CASE WHEN EXCLUDED.last_seen >= o.last_seen THEN EXCLUDED.capabilities ELSE o.capabilities END,
					addresses = CASE WHEN EXCLUDED.last_seen >= o.last_seen THEN EXCLUDED.addresses ELSE o.addresses END,
					announced_since = CASE WHEN NOT o.current AND EXCLUDED.current THEN EXCLUDED.last_seen ELSE coalesce(o.announced_since, o.first_seen) END,
					first_seen = least(o.first_seen, EXCLUDED.first_seen), last_seen = greatest(o.last_seen, EXCLUDED.last_seen), current = o.current OR EXCLUDED.current
				RETURNING port, neighbor, remote_port, system_name, capabilities, current),
			left_ AS (UPDATE infrastructure_neighbors o SET current = false FROM latest WHERE latest.here AND org_id = $1 AND infrastructure_device_id = $2 AND protocol = $4
				AND current AND NOT EXISTS (SELECT 1 FROM new n WHERE (n.port, n.neighbor, n.remote_port) = (o.port, o.neighbor, o.remote_port))
				RETURNING port)
			SELECT port FROM left_
			UNION SELECT put.port FROM put LEFT JOIN old USING (port, neighbor, remote_port)
				WHERE (put.system_name, put.capabilities, put.current) IS DISTINCT FROM (old.system_name, old.capabilities, old.current)`,
			[]any{s.org, p.ID, doc, protocol, at}},
	} {
		rows, _ := s.Query(ctx, q.sql, q.args...)
		ports, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return fmt.Errorf("ingest: storing the neighbors: %w", err)
		}
		for _, port := range ports {
			s.relabeled[topology.Place{Device: p.ID, Port: port}] = true
		}
	}
	if last, ok := p.readAt["neighbors_at"]; !ok || at.After(last) {
		if ok && at.Sub(last) > sameCycle { // each protocol has a table of its own
			p.readAt["neighbors_before"] = last
		}
		p.readAt["neighbors_at"] = at
	}
	return nil
}

// ---------------------------------------------------------------- addresses

// takeAddresses notes which addresses a device has itself. In the inventory, they're its own
// from then on, whichever of its MACs answers there. The one that it's polled at is one of
// them, whatever it says. What only the names of its interfaces say is kept apart from those (see
// takeNamed).
func (s *switches) takeAddresses(ctx context.Context, p *polled, rows *envelopev1.SnmpAddressesRows, at, received time.Time) error {
	if err := s.loadPorts(ctx, p); err != nil {
		return err
	}
	type own struct {
		key    identity.AddrKey
		index  uint32
		length *uint32
	}
	if p.ports != nil {
		p.macs = p.ports.MACs() // its addresses can show that one more of them is its own
	}
	list := map[identity.AddrKey]own{}
	answers := identity.AddrKey{Space: identity.SpaceID(p.Space), IP: p.Address}
	list[answers] = own{key: answers}
	said := map[identity.AddrKey]bool{}
	if p.ByNetwork && len(rows.GetAddresses()) > 0 {
		// Nobody has said that this device is at that address. It can be a host that passes on what it's asked. So it's
		// the device's own only if that says so. One that lists none at all can't.
		delete(list, answers)
	}
	for _, a := range rows.GetAddresses() {
		space := p.Space
		if vrf := a.GetVrf(); vrf != "" {
			if space = p.VRFs[vrf]; space == "" {
				s.evidence.ignore("unknown_vrf")
				continue
			}
		}
		if t := a.GetType(); t != envelopev1.InterfaceAddressType_INTERFACE_ADDRESS_TYPE_UNSPECIFIED && t != envelopev1.InterfaceAddressType_INTERFACE_ADDRESS_TYPE_UNICAST {
			continue
		}
		key, err := identity.ScopeAddr(identity.SpaceID(space), "", ipOf(a.GetIp()))
		if err != nil || !key.Bindable() || key.IP.IsLoopback() {
			continue
		}
		o := own{key: key, index: a.GetIfIndex()}
		if n := a.GetPrefixLength(); a.PrefixLength != nil && n <= uint32(key.IP.BitLen()) { //nolint:gosec // 32 or 128
			o.length = &n
		}
		list[key], said[key] = o, true
	}
	named := p.leftOut(said)
	if i := slices.IndexFunc(named, func(n namedAddress) bool { return n.ip == answers.IP }); i >= 0 {
		there := named[i] // it answers there and says so itself
		list[answers], named = own{key: answers, index: there.index, length: &there.length}, slices.Delete(named, i, i+1)
	}
	var spaces []string
	var ips []netip.Addr
	var indexes []int64
	var lengths []*int32
	for _, k := range slices.SortedFunc(maps.Keys(list), identity.AddrKey.Compare) {
		o := list[k]
		s.evidence.signBy(witness{router: p.ID, how: howOwn}, seen, string(k.Space), k.IP, at, at, received)
		var length *int32
		if o.length != nil {
			n := int32(*o.length) //nolint:gosec // at most 128
			length = &n
		}
		spaces, ips, indexes, lengths = append(spaces, string(k.Space)), append(ips, k.IP), append(indexes, int64(o.index)), append(lengths, length)
	}
	p.listed = append(p.listed, listing{slices.SortedFunc(maps.Keys(list), identity.AddrKey.Compare), at, received})
	for _, sql := range []string{
		`INSERT INTO infrastructure_former_addresses AS f (org_id, infrastructure_device_id, address_space_id, ip, gone_at)
			SELECT org_id, infrastructure_device_id, address_space_id, ip, $7::timestamptz FROM infrastructure_addresses o WHERE org_id = $1 AND infrastructure_device_id = $2 AND $5::bigint[] IS NOT NULL AND $6::integer[] IS NOT NULL
				AND NOT EXISTS (SELECT 1 FROM unnest($3::text[], $4::inet[]) AS n (space, ip) WHERE n.space = o.address_space_id AND n.ip = o.ip)
				AND EXISTS (SELECT 1 FROM interface_sightings s WHERE s.org_id = $1 AND s.address_space_id = o.address_space_id AND s.ip = o.ip)
			ON CONFLICT (org_id, infrastructure_device_id, address_space_id, ip) DO UPDATE SET gone_at = greatest(f.gone_at, EXCLUDED.gone_at)`,
		`DELETE FROM infrastructure_addresses o WHERE org_id = $1 AND infrastructure_device_id = $2 AND $5::bigint[] IS NOT NULL AND $6::integer[] IS NOT NULL AND $7::timestamptz IS NOT NULL
			AND NOT EXISTS (SELECT 1 FROM unnest($3::text[], $4::inet[]) AS n (space, ip) WHERE n.space = o.address_space_id AND n.ip = o.ip)`,
		`INSERT INTO infrastructure_addresses AS o (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length)
			SELECT $1::text, $2::text, n.* FROM unnest($3::text[], $4::inet[], $5::bigint[], $6::integer[]) AS n WHERE $7::timestamptz IS NOT NULL
			ON CONFLICT (org_id, infrastructure_device_id, address_space_id, ip) DO UPDATE SET if_index = EXCLUDED.if_index, prefix_length = EXCLUDED.prefix_length
			WHERE (o.if_index, o.prefix_length) IS DISTINCT FROM (EXCLUDED.if_index, EXCLUDED.prefix_length)`,
	} {
		if _, err := s.Exec(ctx, sql, s.org, p.ID, spaces, ips, indexes, lengths, at); err != nil {
			return fmt.Errorf("ingest: storing a device's addresses: %w", err)
		}
	}
	if err := s.takeNamed(ctx, p, named); err != nil {
		return err
	}
	return s.takeDefaultRoutes(ctx, p, rows.GetDefaultRoutes(), at)
}

// routesKept is how long it's remembered where a device sent what isn't for its own networks.
const routesKept = 90 * 24 * time.Hour

// takeDefaultRoutes notes where a device sends what isn't for its own networks. If it says nothing about that, what's
// known stays.
func (s *switches) takeDefaultRoutes(ctx context.Context, p *polled, rows []*envelopev1.DefaultRouteRow, at time.Time) error {
	var spaces []string
	var indexes []int64
	var hops []netip.Addr
	for _, r := range rows[:min(len(rows), maxDefaultRoutes)] {
		space := p.Space
		if vrf := r.GetVrf(); vrf != "" {
			if space = p.VRFs[vrf]; space == "" {
				s.evidence.ignore("unknown_vrf")
				continue
			}
		}
		hop := netip.IPv4Unspecified()
		if len(r.GetNextHopIp()) > 0 {
			if hop = ipOf(r.GetNextHopIp()); !hop.Is4() {
				continue
			}
		}
		spaces, indexes, hops = append(spaces, space), append(indexes, int64(r.GetIfIndex())), append(hops, hop)
	}
	if len(spaces) == 0 {
		return nil
	}
	if _, err := s.Exec(ctx, `
		INSERT INTO infrastructure_default_routes AS o (org_id, infrastructure_device_id, address_space_id, if_index, next_hop, last_seen)
			SELECT DISTINCT $1::text, $2::text, n.space, n.if_index, n.next_hop, $6::timestamptz FROM unnest($3::text[], $4::bigint[], $5::inet[]) AS n (space, if_index, next_hop)
			ON CONFLICT (org_id, infrastructure_device_id, address_space_id, if_index, next_hop) DO UPDATE SET last_seen = EXCLUDED.last_seen
			WHERE EXCLUDED.last_seen > o.last_seen + interval '1 day'`, s.org, p.ID, spaces, indexes, hops, at); err != nil {
		return fmt.Errorf("ingest: storing a device's default routes: %w", err)
	}
	if _, err := s.Exec(ctx, `DELETE FROM infrastructure_default_routes WHERE org_id = $1 AND infrastructure_device_id = $2 AND last_seen < $3`, s.org, p.ID, at.Add(-routesKept)); err != nil {
		return fmt.Errorf("ingest: forgetting a device's default routes: %w", err)
	}
	return nil
}

// maxDefaultRoutes is more than an honest eye sends.
const maxDefaultRoutes = 16

// ---------------------------------------------------------------- the device itself

// baseline reports whether what was seen on a device at a time was there when it was first
// read.
func (p *polled) baseline(at time.Time) bool {
	return p.baselineUntil.IsZero() || !at.After(p.baselineUntil)
}

// reservePolls protects the second and later polls from waiting for
// addresses after a device has been locked. Include the first poll with
// interface MACs, then stop. It can split an owner or join another host,
// changing which historical bindings the following polls will load.
func (s *switches) reservePolls(ctx context.Context, ids []string, claims ...identity.AddrKey) (*inventory.Polls, *polled, error) {
	if len(ids) < 2 {
		return nil, nil, nil
	}
	var owners []identity.DeviceID
	var last *polled
	count := 0
	for _, id := range ids {
		p := s.devices[id]
		if p.answered.IsZero() || !p.canEnroll() {
			continue
		}
		count++
		last = p
		if p.Device != "" {
			owners = append(owners, identity.DeviceID(p.Device))
		}
		if len(p.macs) != 0 {
			break
		}
	}
	if count < 2 {
		return nil, nil, nil
	}
	poll := identity.Poll{MACs: last.macs}
	if last.Device != "" && len(last.macs) > 0 {
		// judged also considers a former interface that answered.
		// Its other owners can have split MACs of their own.
		seen, _, err := s.seen(ctx, last)
		if err != nil {
			return nil, nil, err
		}
		poll.Seen = seen
	}
	plan, err := s.PlanPolls(ctx, owners, poll.OwnerMACs(), claims...)
	return plan, last, err
}

// settle writes down what was learned about each device, and gives it its place in the
// inventory.
func (s *switches) settle(ctx context.Context) error {
	ids := slices.Sorted(maps.Keys(s.devices))
	claims, err := s.previewClaims(ctx)
	if err != nil {
		return err
	}
	plan, last, err := s.reservePolls(ctx, ids, claims.keys()...)
	if err != nil {
		return err
	}
	if claims != nil && claims.checkLookups && s.repeatedCache() {
		if err := plan.RequireExisting(claims.lookups); err != nil {
			return err
		}
	}
	var loader identity.Loader = s.Tx
	if plan != nil {
		loader = plan
	}
	for _, id := range ids {
		p := s.devices[id]
		if p.answered.IsZero() {
			continue
		}
		if err := s.enroll(ctx, p, loader, claims); err != nil {
			return err
		}
		if p == last && claims == nil {
			if err := plan.Check(); err != nil {
				return err
			}
			loader = s.Tx
		}
		if err := s.storeState(ctx, p); err != nil {
			return err
		}
		if err := s.joinItself(ctx, p); err != nil {
			return err
		}
		if err := s.storeClock(ctx, p); err != nil {
			return err
		}
	}
	if claims != nil {
		if err := claims.write(ctx, s); err != nil {
			return err
		}
		if claims.checkLookups && len(s.evidence.batch.CachePolls) > 0 {
			plan.ExpectCache(claims.assign.keys)
		} else if claims.checkLookups {
			plan.ExpectLookups(claims.assign.keys)
		} else if err := plan.Check(claims.assign.keys...); err != nil {
			return err
		}
	} else if err := claimAddresses(ctx, s.Tx, s.org, s.evidence.batch.Now); err != nil {
		return err
	}
	return s.sayWhereTheyAre(ctx)
}

// canEnroll says when to give a device its place in the inventory. The first time, that takes its interfaces and
// its addresses: it may be there already, as whoever has one of their MACs. If its addresses can't be
// read, the second look at its interfaces has to do.
func (p *polled) canEnroll() bool {
	// A first look can be a device already read at another address.
	return p.Device != "" || !p.FirstLook && p.ports != nil && (!p.readAt["addresses_at"].IsZero() || p.again)
}

func (s *switches) ownerPoll(p *polled) identity.Poll {
	return identity.Poll{
		Address: identity.AddrKey{Space: identity.SpaceID(p.Space), IP: p.Address}, Org: identity.OrgID(s.org), Device: identity.DeviceID(p.Device), MACs: p.macs,
		Space: identity.SpaceID(p.Space), Site: identity.SiteID(p.Site), At: p.answered, Reporter: p.ID, Baseline: p.baseline(p.answered),
	}
}

func (s *switches) enroll(ctx context.Context, p *polled, loader identity.Loader, claims *claimPlan) error {
	if !p.canEnroll() {
		return nil
	}
	poll := s.ownerPoll(p)
	listed, err := s.judged(ctx, p, &poll)
	if err != nil {
		return err
	}
	st, err := s.engine.LoadPoll(ctx, loader, poll)
	if err != nil {
		return err
	}
	device, ch, err := s.engine.ApplyPoll(st, poll, s.evidence.batch.Now)
	if err != nil {
		return err
	}
	// A concurrent merge or split can change another device as well.
	// Replan before letGo could touch an unreserved address.
	if claims != nil && (string(device) != p.Device || (len(ch.Devices) > 1) != (claims.early[p.Device] != nil)) {
		return identity.ErrBindingsChanged
	}
	if err := s.Write(ctx, ch); err != nil {
		return err
	}
	s.renamed = s.renamed || len(ch.Aliases) > 0 // what was somebody else's is its own now
	p.notOwn = p.notOwn[:0]
	for _, c := range ch.NotItsOwn {
		if id := string(c.Device); !slices.Contains(p.notOwn, id) {
			p.notOwn = append(p.notOwn, id)
		}
	}
	if err := s.noteClaims(ctx, p, device, ch.NotItsOwn); err != nil {
		return err
	}
	if err := s.askAbout(ctx, p, ch.NotItsOwn, listed); err != nil {
		return err
	}
	if p.Device != "" && len(ch.Devices) > 1 { // or the other way round
		s.renamed = true
		if claims != nil {
			if err := claims.early[p.Device].apply(ctx, s, earlyTargets, false, p.Device); err != nil {
				return err
			}
		} else if err := letGo(ctx, s.Tx, s.org, p.Device); err != nil {
			return err
		}
	}
	if p.Device == string(device) {
		return nil
	}
	p.enrolled = p.Device == ""
	p.Device = string(device)
	if _, err := s.Exec(ctx, `UPDATE infrastructure_devices SET device_id = $3 WHERE org_id = $1 AND infrastructure_device_id = $2`, s.org, p.ID, p.Device); err != nil {
		return fmt.Errorf("ingest: linking a polled device: %w", err)
	}
	for i := range s.net.devices {
		if s.net.devices[i].ID == p.ID {
			s.net.devices[i].Device = p.Device
		}
	}
	return nil
}

func (s *switches) storeState(ctx context.Context, p *polled) error {
	at := func(column string) *time.Time {
		if t, ok := p.readAt[column]; ok {
			return &t
		}
		return nil
	}
	if p.baselineUntil.IsZero() && at("interfaces_at") != nil && at("neighbors_at") != nil && at("forwarding_at") != nil {
		p.baselineUntil = slices.MaxFunc([]time.Time{*at("interfaces_at"), *at("neighbors_at"), *at("forwarding_at")}, time.Time.Compare).Add(s.evidence.cfg.FirstCycle)
	}
	var until *time.Time
	if !p.baselineUntil.IsZero() {
		until = &p.baselineUntil
	}
	type peer struct {
		Name string `json:"name"`
		IP   string `json:"ip"`
	}
	var peers []byte // NULL: not read this time
	if p.rewired {
		list := []peer{}
		for _, m := range p.ports.MLAGPeers {
			x := peer{Name: m.Name}
			if ip := ipOf(m.IP); ip.IsValid() {
				x.IP = ip.Unmap().String()
			}
			list = append(list, x)
		}
		var err error
		if peers, err = json.Marshal(list); err != nil {
			return fmt.Errorf("ingest: %w", err)
		}
	}
	var stpBridgeMAC, stpRootMAC *string
	if p.stp.read {
		if !p.stp.bridgeMAC.IsZero() {
			v := p.stp.bridgeMAC.String()
			stpBridgeMAC = &v
		}
		if !p.stp.rootMAC.IsZero() {
			v := p.stp.rootMAC.String()
			stpRootMAC = &v
		}
	}
	var stpRootPrio *int32
	var stpIsRoot, stpMulti bool
	var stpRootPort string
	var stpTCAt, stpReadAt, stpCheckedAt *time.Time
	var stpTCCount *int64
	if p.stp.read {
		stpRootPrio, stpIsRoot, stpRootPort = p.stp.rootPriority, p.stp.isRoot, p.stp.rootPort
		stpTCAt, stpTCCount, stpMulti, stpReadAt, stpCheckedAt = nilOr(p.stp.topologyChanged), p.stp.topologyChanges, p.stp.multipleTrees, nilOr(p.stp.readAt), nilOr(p.stp.checkedAt)
	} else if p.stp.skipped {
		stpCheckedAt = nilOr(p.stp.checkedAt)
	}
	var changed bool
	if err := s.QueryRow(ctx, `
		WITH old AS (SELECT * FROM infrastructure_state WHERE org_id = $1 AND infrastructure_device_id = $2),
		put AS (INSERT INTO infrastructure_state AS o (org_id, infrastructure_device_id, system_name, description, location, contact, object_id,
				system_at, interfaces_at, addresses_at, neighbors_at, forwarding_at, answered_at, read_here_at, mlag_peers, baseline_until, interfaces_first_at, interfaces_before, addresses_before,
				stp_bridge_mac, stp_root_mac, stp_root_priority, stp_is_root, stp_root_port, stp_topology_changed_at, stp_topology_changes, stp_multiple_trees, stp_read_at, stp_checked_at, neighbors_before)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $13, coalesce($14::jsonb, '[]'), $15, $16, $17, $18,
				$20::macaddr, $21::macaddr, $22, $23, $24, $25, $26, $27, $28, $30, $31)
			ON CONFLICT (org_id, infrastructure_device_id) DO UPDATE SET system_name = EXCLUDED.system_name, description = EXCLUDED.description,
				location = EXCLUDED.location, contact = EXCLUDED.contact, object_id = EXCLUDED.object_id, system_at = EXCLUDED.system_at,
				interfaces_at = EXCLUDED.interfaces_at, addresses_at = EXCLUDED.addresses_at, neighbors_at = EXCLUDED.neighbors_at, forwarding_at = EXCLUDED.forwarding_at,
				answered_at = greatest(o.answered_at, EXCLUDED.answered_at), read_here_at = greatest(o.read_here_at, EXCLUDED.read_here_at),
				mlag_peers = coalesce($14::jsonb, o.mlag_peers), baseline_until = EXCLUDED.baseline_until,
				interfaces_first_at = EXCLUDED.interfaces_first_at, interfaces_before = EXCLUDED.interfaces_before, addresses_before = EXCLUDED.addresses_before,
				neighbors_before = EXCLUDED.neighbors_before,
				stp_bridge_mac = CASE WHEN $19 THEN EXCLUDED.stp_bridge_mac ELSE o.stp_bridge_mac END,
				stp_root_mac = CASE WHEN $19 THEN EXCLUDED.stp_root_mac ELSE o.stp_root_mac END,
				stp_root_priority = CASE WHEN $19 THEN EXCLUDED.stp_root_priority ELSE o.stp_root_priority END,
				stp_is_root = CASE WHEN $19 THEN EXCLUDED.stp_is_root ELSE o.stp_is_root END,
				stp_root_port = CASE WHEN $19 THEN EXCLUDED.stp_root_port ELSE o.stp_root_port END,
				stp_topology_changed_at = CASE WHEN $19 THEN EXCLUDED.stp_topology_changed_at ELSE o.stp_topology_changed_at END,
				stp_topology_changes = CASE WHEN $19 THEN EXCLUDED.stp_topology_changes ELSE o.stp_topology_changes END,
				stp_multiple_trees = CASE WHEN $19 THEN EXCLUDED.stp_multiple_trees ELSE o.stp_multiple_trees END,
				stp_read_at = CASE WHEN $19 THEN EXCLUDED.stp_read_at ELSE o.stp_read_at END,
				stp_checked_at = CASE WHEN $29 THEN EXCLUDED.stp_checked_at ELSE o.stp_checked_at END
			RETURNING system_name, description, location, contact)
		SELECT (put.system_name, put.description, put.location, put.contact) IS DISTINCT FROM (old.system_name, old.description, old.location, old.contact)
		FROM put LEFT JOIN old ON true`,
		s.org, p.ID, p.system.Name, p.system.Description, p.system.Location, p.system.Contact, p.system.ObjectID,
		at("system_at"), at("interfaces_at"), at("addresses_at"), at("neighbors_at"), at("forwarding_at"), p.answered, peers, until, at("interfaces_first_at"), at("interfaces_before"), at("addresses_before"),
		p.stp.read, stpBridgeMAC, stpRootMAC, stpRootPrio, stpIsRoot, stpRootPort, stpTCAt, stpTCCount, stpMulti, stpReadAt,
		p.stp.read || p.stp.skipped, stpCheckedAt, at("neighbors_before")).Scan(&changed); err != nil {
		return fmt.Errorf("ingest: storing the state of a device: %w", err)
	}
	if changed && p.Device != "" {
		s.Touch(identity.DeviceID(p.Device))
	}
	return nil
}
