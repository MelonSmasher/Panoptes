package api

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/oui"
)

const (
	// answersCount is how long an answer to the question for an engine says that something is there. Eyes ask once a day.
	answersCount = 50 * time.Hour
	// longPassphrase is how many characters a passphrase needs that can't be found by trying.
	longPassphrase = 16
	// maxSilent is how often something is tried with each login if it doesn't answer once it gets one. After that, somebody has to press.
	maxSilent = 3
	// refusedAgain is for how long a refusal holds for gear that Panoptes took out of service itself. See triedAgain.
	refusedAgain = 24 * time.Hour
	// betweenTries is the least time between two tries at one address.
	betweenTries = 5 * time.Minute
	// changingAgain is the same while its login is being changed: as long as an eye waits with a new one, see newAnHour in snmp.
	changingAgain = time.Hour
)

// gearNetwork is a management network, with what it takes to say what can be read there.
type gearNetwork struct {
	round *gearRound
	*apiv1.ManagementNetwork
	cidr   netip.Prefix
	space  string
	logins []gearLogin
	// restored says that a backup was restored within the last hour, so nothing new gets a login by itself. Only a list knows that.
	restored bool
	// nil for explicit networks. For automatic ones each pair must already be in use.
	readers map[[2]string]bool
	plan    *plan
	now     time.Time
	// trusted is what openMarks are judged by. See inventory.TrustedAtFirst.
	trusted time.Time
	// letIn are its eyes that an administrator has let in, and ready those of them that say where they are.
	letIn, ready map[string]bool
	// asked says that an eye has asked all of it who's there, and unasked are the addresses that eyes are about to ask at once
	// for the first time. Gear that's only back, or silent, was asked before.
	asked   bool
	unasked map[netip.Addr]bool
	// atOnce says that eyes ask new addresses at once, and not only with all others once a day.
	atOnce bool
	// sendsV2C says that its community string is sent by itself to the gear that's found there.
	sendsV2C bool
	choices  map[string]gearChoice // by what they're about
	// wasThere is when a device last answered at an address where it's looked for now, or that it had when it went out of service by itself.
	wasThere map[netip.Addr]time.Time
	tries    map[netip.Addr][]gearTry
	// widened is when a login could last go somewhere new. Whoever has pressed for something before that hasn't seen it.
	widened time.Time
	// signed are the logins that each entry and each device of the inventory has signed with that's read, or was, because of a network.
	signed   map[string][]string
	usual    map[[2]string]int        // see usualIn
	changing map[string]*changingGear // see changingIn
	running  *runningTries
	// excluded are the addresses that somebody has excluded by themselves, of each device by its ID, and of what has
	// answered a first look, by where that was.
	excluded map[string][]netip.Addr
	// deleted is all gear that somebody has deleted, in any network.
	deleted []string
	// engines are those that have signed, with the device of each. The list fills them in.
	engines map[string]engineOwner
	// refusing is until when a login isn't tried on anything that hasn't signed with it, because so many have refused it within the hour.
	refusing map[string]time.Time
}

// gearRound is what's the same for all networks of an organization. A round goes through all of them, and reads it once.
type gearRound struct {
	// tending says that Panoptes looks what to do by itself, and doesn't answer a person.
	tending bool
	// lately says whether a backup was restored within the last hour. nil: nobody has looked.
	lately *bool
	// excluded are the addresses that somebody has excluded by themselves, by address space, and by whose they are.
	excluded map[string]map[string][]netip.Addr
	plan     *plan
	signed   map[string][]string
	usual    map[[2]string]int // see usualIn
	changing map[string]*changingGear
	running  *runningTries
	heard    []candidate
	hasHeard bool
	engines  map[string]engineOwner
	// deleted are the switches, routers and access points that somebody has deleted, by ID.
	deleted    []string
	hasDeleted bool
	// gone is what Panoptes took out of service itself, and what networks look for.
	gone    []goneGear
	hasGone bool
	// reads is how many devices each eye reads.
	reads map[string]int
	// unnamed says that nobody is shown what the devices are called. Finding that out takes longer than anything else about them.
	unnamed bool
	// refusing is gearNetwork.refusing for each network.
	refusing map[string]map[string]time.Time
}

// refusingIn returns until when each login isn't tried on anything that hasn't signed with it, by network. Unlike for a pause, everybody who has
// refused it within the hour counts, also those who have before, or five of them and five new ones would be ten within a minute.
func (e *gearRound) refusingIn(ctx context.Context, tx pgx.Tx, orgID string, now time.Time) (map[string]map[string]time.Time, error) {
	if e.refusing != nil {
		return e.refusing, nil
	}
	is := map[string]map[string]time.Time{}
	rows, _ := tx.Query(ctx, `SELECT r.management_network_id, r.login_id, host(r.ip), coalesce(r.mac::text, host(r.ip)), r.ended_at
		FROM gear_tries r JOIN snmp_logins l ON l.org_id = r.org_id AND l.login_id = r.login_id AND l.entered_at = r.login_entered_at
			-- Whoever has it tried again by hand means that too. A pause from a time when the clock was ahead says nothing.
			LEFT JOIN gear_pauses p ON p.org_id = r.org_id AND p.management_network_id = r.management_network_id AND p.login_id = r.login_id AND p.since <= $3
		WHERE `+aboutNewGear+` AND r.ended_at > $2 AND r.ended_at <= $3 AND r.ended_at > coalesce(p.until, 'epoch') ORDER BY r.ended_at DESC, r.try_id`, orgID, now.Add(-refusedWithin), now.Add(farAhead))
	var network, login, ip, mac string
	var at time.Time
	ips, macs := map[[3]string]bool{}, map[[3]string]bool{}
	many := map[[2]string][2]int{} // how many addresses and how many MAC addresses, the last ones first
	if _, err := pgx.ForEachRow(rows, []any{&network, &login, &ip, &mac, &at}, func() error {
		which, place, card := [2]string{network, login}, [3]string{network, login, ip}, [3]string{network, login, mac}
		if !is[network][login].IsZero() {
			return nil
		}
		c := many[which]
		if !ips[place] {
			ips[place], c[0] = true, c[0]+1
		}
		if !macs[card] {
			macs[card], c[1] = true, c[1]+1
		}
		if many[which] = c; min(c[0], c[1]) < refusedByMany {
			return nil
		}
		if is[network] == nil {
			is[network] = map[string]time.Time{}
		}
		is[network][login] = at.Add(refusedWithin)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("looking for logins that many refuse: %w", err)
	}
	e.refusing = is
	return is, nil
}

// readsIn returns how many devices each eye reads.
func (e *gearRound) readsIn(ctx context.Context, tx pgx.Tx, orgID string) (map[string]int, error) {
	if e.reads != nil {
		return e.reads, nil
	}
	is := map[string]int{}
	rows, _ := tx.Query(ctx, `SELECT poller_eye_id, count(*) FROM infrastructure_devices WHERE org_id = $1 AND poller_eye_id IS NOT NULL GROUP BY 1`, orgID)
	var eye string
	var n int
	if _, err := pgx.ForEachRow(rows, []any{&eye, &n}, func() error { is[eye] = n; return nil }); err != nil {
		return nil, fmt.Errorf("counting what each eye reads: %w", err)
	}
	e.reads = is
	return is, nil
}

// engineOwner is a device in service whose engine has signed, and where it's read.
type engineOwner struct {
	id, name, space string
	at              netip.Addr
	// since is when it last said which one it is, there where it's read. An answer from before that was its own, perhaps, from
	// where it was then. alive says that it still answers.
	since time.Time
	alive bool
}

// enginesIn returns who has signed with each engine ID. If several have, that says nothing.
func (e *gearRound) enginesIn(ctx context.Context, tx pgx.Tx, orgID string, now time.Time) (map[string]engineOwner, error) {
	if e.engines != nil {
		return e.engines, nil
	}
	is := map[string]engineOwner{}
	rows, _ := tx.Query(ctx, `SELECT DISTINCT h.engine_id, d.infrastructure_device_id, d.name, d.address_space_id, d.address,
			coalesce((SELECT max(l.identity_at) FROM infrastructure_hardware l WHERE l.org_id = $1 AND l.infrastructure_device_id = d.infrastructure_device_id), 'epoch'), `+inventory.AnswersNow("d", "$2")+`
		FROM infrastructure_hardware h JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
		WHERE h.org_id = $1 AND h.engine_id IS NOT NULL AND d.out_of_service_at IS NULL
			AND NOT EXISTS (SELECT 1 FROM infrastructure_hardware o JOIN infrastructure_devices x USING (org_id, infrastructure_device_id) WHERE o.org_id = $1 AND o.engine_id = h.engine_id AND o.infrastructure_device_id <> h.infrastructure_device_id AND x.out_of_service_at IS NULL)`, orgID, now)
	var engine []byte
	var o engineOwner
	if _, err := pgx.ForEachRow(rows, []any{&engine, &o.id, &o.name, &o.space, &o.at, &o.since, &o.alive}, func() error { o.at = o.at.Unmap(); is[string(engine)] = o; return nil }); err != nil {
		return nil, fmt.Errorf("reading which engines have signed: %w", err)
	}
	e.engines = is
	return is, nil
}

// deletedIn returns which gear somebody has deleted.
func (e *gearRound) deletedIn(ctx context.Context, tx pgx.Tx, orgID string) (_ []string, err error) {
	if !e.hasDeleted {
		rows, _ := tx.Query(ctx, `SELECT deleted_gear_id FROM deleted_gear WHERE org_id = $1 ORDER BY 1`, orgID)
		if e.deleted, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return nil, fmt.Errorf("reading which gear somebody has deleted: %w", err)
		}
		e.hasDeleted = true
	}
	return e.deleted, nil
}

// markDeleted says what in the list somebody has deleted, whatever network it was in then.
func (n *gearNetwork) markDeleted(ctx context.Context, tx pgx.Tx, orgID string, list []*find) error {
	if len(n.deleted) == 0 {
		return nil
	}
	fail := func(err error) error { return fmt.Errorf("looking what somebody has deleted: %w", err) }
	var is []int32
	var ips []netip.Addr
	var macs, traces, records []string
	var engines [][]byte
	in := map[string]*find{}
	for i, f := range list {
		if f.Record != nil && f.readAt.IsValid() {
			records, in[f.GetRecord().GetId()] = append(records, f.GetRecord().GetId()), f
		}
		ats := f.at
		if f.byHand != nil {
			ats = []netip.Addr{f.readAt} // that's where a hand-over would try the network's login
		} else if f.Record != nil {
			continue
		}
		// The MAC address of something in the settings is that one's. It only says that this was deleted if that one was, and a restore has
		// brought it back. The engine that has answered here still counts.
		mac, of := f.mac, ""
		if f.trace != nil {
			mac, of = "", f.trace.id
		}
		all := make([][]byte, 0, max(1, len(f.answers)))
		for _, a := range f.answers {
			all = append(all, a.engine)
		}
		if len(all) == 0 {
			all = append(all, nil)
		}
		for _, ip := range ats {
			for _, engine := range all {
				is, ips, macs, engines, traces = append(is, int32(i)), append(ips, ip), append(macs, mac), append(engines, engine), append(traces, of) //nolint:gosec // a /16 at most
			}
		}
	}
	add := func(f *find, id string) {
		if !slices.Contains(f.deleted, id) {
			f.deleted = append(f.deleted, id)
		}
	}
	rows, _ := tx.Query(ctx, `SELECT DISTINCT f.i, g FROM unnest($3::int[], $4::inet[], $5::text[], $6::bytea[], $7::text[]) f (i, ip, mac, engine, trace), gear_deleted($1, $2, f.ip, nullif(f.mac, '')::macaddr, f.engine, '{}', '{}', nullif(f.trace, '')) g ORDER BY 1, 2`,
		orgID, n.space, is, ips, macs, engines, traces)
	var i int32
	var id, record string
	if _, err := pgx.ForEachRow(rows, []any{&i, &id}, func() error { add(list[i], id); return nil }); err != nil {
		return fail(err)
	}
	// What the network looks after goes by the same as the eyes' configs.
	rows, _ = tx.Query(ctx, `SELECT d.infrastructure_device_id, g.id FROM infrastructure_devices d, `+mayuse.DeletedAt("d")+` g(id) WHERE d.org_id = $1 AND d.infrastructure_device_id = ANY ($2) AND d.by_network ORDER BY 1, 2`, orgID, records)
	if _, err := pgx.ForEachRow(rows, []any{&record, &id}, func() error { add(in[record], id); return nil }); err != nil {
		return fail(err)
	}
	// What somebody has set by hand can be a deleted switch itself, by what it has said with its own login.
	rows, _ = tx.Query(ctx, `SELECT d.infrastructure_device_id, g FROM infrastructure_devices d
			LEFT JOIN LATERAL (SELECT h.port_macs, h.serial_numbers, h.engine_id FROM infrastructure_hardware h WHERE h.org_id = $1 AND h.infrastructure_device_id = d.infrastructure_device_id ORDER BY h.first_at DESC LIMIT 1) h ON true,
			gear_deleted($1, d.address_space_id, NULL, NULL,
				h.engine_id, coalesce(h.port_macs, '{}'), coalesce(h.serial_numbers, '{}'), d.infrastructure_device_id) g
		WHERE d.org_id = $1 AND d.infrastructure_device_id = ANY ($2) AND NOT d.by_network ORDER BY 1, 2`, orgID, records)
	if _, err := pgx.ForEachRow(rows, []any{&record, &id}, func() error {
		add(in[record], id)
		in[record].deletedItself = append(in[record].deletedItself, id)
		return nil
	}); err != nil {
		return fail(err)
	}
	return nil
}

// runningTries are the tries that are being made now, in all networks.
type runningTries struct {
	// engines are those that are being looked at, with the last try of each.
	engines map[string]engineTry
	// traces are the devices that are read elsewhere, by when something with a MAC address of theirs was last tried that
	// hasn't answered yet.
	traces map[string]time.Time
	// all is how many there are, and in how many in each network, without those that have answered.
	all int
	in  map[string]int
}

func (e *gearRound) excludedIn(ctx context.Context, tx pgx.Tx, orgID, space string) (map[string][]netip.Addr, error) {
	if known, ok := e.excluded[space]; ok {
		return known, nil
	}
	whose := map[string][]netip.Addr{}
	rows, _ := tx.Query(ctx, `SELECT host(cidr)::inet FROM exclusions WHERE org_id = $1 AND (address_space_id IS NULL OR address_space_id = $2) AND masklen(cidr) = CASE family(cidr) WHEN 4 THEN 32 ELSE 128 END`, orgID, space)
	excluded, err := pgx.CollectRows(rows, pgx.RowTo[netip.Addr])
	if err != nil {
		return nil, fmt.Errorf("reading which addresses are excluded: %w", err)
	}
	if len(excluded) > 0 {
		rows, _ = tx.Query(ctx, `SELECT b.device_id, b.ip FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = $2 AND b.ip = ANY ($3::inet[]) AND b.device_id IS NOT NULL AND b.closed_at IS NULL
			UNION SELECT d.device_id, a.ip FROM infrastructure_addresses a JOIN infrastructure_devices d USING (org_id, infrastructure_device_id) WHERE a.org_id = $1 AND a.address_space_id = $2 AND a.ip = ANY ($3::inet[]) AND d.device_id IS NOT NULL
			UNION SELECT host(t.ip), o.ip FROM gear_tries t, unnest(t.own_addresses) o (ip) WHERE t.org_id = $1 AND t.address_space_id = $2 AND t.own_addresses && $3::inet[] AND o.ip = ANY ($3::inet[]) ORDER BY 1, 2`, orgID, space, excluded)
		var who string
		var ip netip.Addr
		if _, err := pgx.ForEachRow(rows, []any{&who, &ip}, func() error { whose[who] = append(whose[who], ip.Unmap()); return nil }); err != nil {
			return nil, fmt.Errorf("reading which gear somebody has excluded: %w", err)
		}
	}
	if e.excluded == nil {
		e.excluded = map[string]map[string][]netip.Addr{}
	}
	e.excluded[space] = whose
	return whose, nil
}

func (e *gearRound) planOf(ctx context.Context, tx pgx.Tx, orgID string) (_ *plan, err error) {
	if e.plan == nil {
		e.plan, err = loadPlan(ctx, tx, orgID)
	}
	return e.plan, err
}

func (e *gearRound) runningIn(ctx context.Context, tx pgx.Tx, orgID string) (*runningTries, error) {
	if e.running != nil {
		return e.running, nil
	}
	is := &runningTries{engines: map[string]engineTry{}, traces: map[string]time.Time{}, in: map[string]int{}}
	rows, _ := tx.Query(ctx, `SELECT engine_id, ip, made_at, management_network_id, answered_at IS NOT NULL, coalesce(trace_of, '') FROM gear_tries WHERE org_id = $1 AND state = 'trying' ORDER BY made_at`, orgID)
	var engine []byte
	var r engineTry
	var network, trace string
	var hasSigned bool
	if _, err := pgx.ForEachRow(rows, []any{&engine, &r.ip, &r.made, &network, &hasSigned, &trace}, func() error {
		is.engines[string(engine)] = engineTry{r.ip.Unmap(), r.made}
		if !hasSigned { // what's left to find out about one that has holds up nobody
			is.count(network, trace, r.made)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading what's being tried: %w", err)
	}
	e.running = is
	return is, nil
}

func (r *runningTries) count(network, trace string, made time.Time) {
	r.all++
	r.in[network]++
	if trace != "" {
		r.traces[trace] = made
	}
}

// changingGear is a device whose login is being changed, and that hasn't answered to the new one yet.
type changingGear struct {
	name, login string
	since       time.Time
	// alive says that it still answers where it's read, with the one that worked last.
	alive bool
}

// changingIn returns those, by what an address in the list can be known by: the record, the device, and where one is looked at anew.
func (e *gearRound) changingIn(ctx context.Context, tx pgx.Tx, orgID string, now time.Time) (map[string]*changingGear, error) {
	if e.changing != nil {
		return e.changing, nil
	}
	is := map[string]*changingGear{}
	rows, _ := tx.Query(ctx, `SELECT d.infrastructure_device_id, coalesce(d.device_id, ''), d.address_space_id, d.address, d.displaced_at IS NOT NULL, d.name, s.login_id, coalesce(s.login_changed_at, 'epoch'), s.engine_id, `+inventory.AnswersNow("d", "$2")+`
		FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
		WHERE d.org_id = $1 AND s.login_change_id IS NOT NULL AND s.login_id IS NOT NULL AND d.out_of_service_at IS NULL`, orgID, now)
	var id, device, space, name, login string
	var at netip.Addr
	var engine []byte
	var displaced, alive bool
	var since time.Time
	if _, err := pgx.ForEachRow(rows, []any{&id, &device, &space, &at, &displaced, &name, &login, &since, &engine, &alive}, func() error {
		c := &changingGear{name, login, since, alive && !displaced}
		is[id] = c
		if device != "" {
			is[device] = c
		}
		if displaced {
			is[homeAt(space, at)] = c
		}
		// Another one can have a copy of its configuration, and its engine ID with that. So that only counts once it's not where it was. One that's
		// made from an address is that of whoever has the address.
		if len(engine) > 0 && !ofAnAddress(engine) && !c.alive {
			is[ofEngine(engine)] = c
		}
		engine = nil
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading whose logins are being changed: %w", err)
	}
	e.changing = is
	return is, nil
}

func ofEngine(id []byte) string { return "engine " + hex.EncodeToString(id) }

func homeAt(space string, at netip.Addr) string { return space + " " + at.Unmap().String() }

// changingOf returns the device that something looks like, if its login is being changed and is one of the network's. nil: there's none.
func (n *gearNetwork) changingOf(f *find) *changingGear {
	keys := []string{f.GetDevice().GetId(), ofEngine(f.target.engine)}
	if f.trace != nil {
		keys = append(keys, f.trace.id)
	}
	if f.engineOf != nil {
		keys = append(keys, f.engineOf.id)
	}
	if f.home {
		keys = append(keys, homeAt(n.space, f.at[0]))
	}
	for _, key := range keys {
		if c := n.changing[key]; c != nil && slices.ContainsFunc(n.logins, func(l gearLogin) bool { return l.id == c.login && l.v3 }) {
			return c
		}
	}
	return nil
}

// signedIn returns the logins that gear has signed with, by its entry, and by its device if that's known. While a login is being changed, that was with the old one, which says nothing
// for the new one: a pause goes on for it.
func (e *gearRound) signedIn(ctx context.Context, tx pgx.Tx, orgID string) (map[string][]string, error) {
	if e.signed != nil {
		return e.signed, nil
	}
	is := map[string][]string{}
	rows, _ := tx.Query(ctx, `SELECT d.infrastructure_device_id, coalesce(d.device_id, ''), s.login_id FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
		WHERE d.org_id = $1 AND d.by_network AND s.engine_id IS NOT NULL AND s.login_id IS NOT NULL AND s.login_copy = s.credentials AND s.login_change_id IS NULL AND d.out_of_service_at IS NULL`, orgID)
	var id, device, login string
	if _, err := pgx.ForEachRow(rows, []any{&id, &device, &login}, func() error {
		is[id] = append(is[id], login)
		if device != "" {
			is[device] = append(is[device], login)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading which gear has signed: %w", err)
	}
	e.signed = is
	return is, nil
}

// usualIn returns how much gear that's read has signed with each login, by the number of who made its engine.
func (e *gearRound) usualIn(ctx context.Context, tx pgx.Tx, orgID string) (map[[2]string]int, error) {
	if e.usual != nil {
		return e.usual, nil
	}
	is := map[[2]string]int{}
	rows, _ := tx.Query(ctx, `SELECT substr(s.engine_id, 1, 4), s.login_id, count(*) FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
		WHERE d.org_id = $1 AND octet_length(s.engine_id) > 4 AND get_byte(s.engine_id, 0) > 127 AND s.version = 'v3' AND s.login_id IS NOT NULL AND s.login_copy = s.credentials AND s.login_change_id IS NULL AND d.out_of_service_at IS NULL GROUP BY 1, 2`, orgID)
	var maker []byte
	var login string
	var many int
	if _, err := pgx.ForEachRow(rows, []any{&maker, &login, &many}, func() error { is[[2]string{string(maker), login}] = many; return nil }); err != nil {
		return nil, fmt.Errorf("reading which login is usual for whose gear: %w", err)
	}
	e.usual = is
	return is, nil
}

// excludedOf returns the addresses of a device that somebody has excluded, and that it isn't read despite of.
func (n *gearNetwork) excludedOf(f *find, choice gearChoice) (list []netip.Addr) {
	keys := []string{f.GetDevice().GetId()}
	for _, ip := range f.at {
		keys = append(keys, ip.String())
	}
	for _, k := range keys {
		for _, ip := range n.excluded[k] {
			if k != "" && !slices.Contains(list, ip) && (choice.wanted != "read" || !slices.Contains(choice.despite, ip)) {
				list = append(list, ip)
			}
		}
	}
	slices.SortFunc(list, netip.Addr.Compare)
	return list
}

type engineTry struct {
	ip   netip.Addr
	made time.Time
}

// gearLogin is a login of the network, in the order in which they're tried.
type gearLogin struct {
	id, name                 string
	v3, v2c, short           bool // short: with a passphrase that can be guessed
	entered                  time.Time
	revision                 int // one more with each new login
	pausedSince, pausedUntil time.Time
	refusedBy                uint32
}

// hasV2C says whether it has a login for gear that can't do better.
func (n *gearNetwork) hasV2C() bool {
	return n.atOnce && slices.ContainsFunc(n.logins, func(l gearLogin) bool { return l.v2c })
}

// seesLittle says why gear with nothing but SNMPv2c may be missing in the list. It doesn't answer the question for its engine,
// so only a scan or a neighbor shows that it's there.
func (n *gearNetwork) seesLittle(ctx context.Context, tx pgx.Tx, orgID string) (string, error) {
	if !n.hasV2C() {
		return "", nil
	}
	var scanned bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM ranges WHERE org_id = $1 AND address_space_id = $2 AND cidr && $3::cidr)`, orgID, n.space, n.cidr).Scan(&scanned); err != nil {
		return "", fmt.Errorf("reading who scans a management network: %w", err)
	}
	if scanned {
		return "", nil
	}
	return "no eye scans this network, so gear with nothing but SNMPv2c is only listed if a neighbor names it. Add the network under Ranges to see all of it", nil
}

// paused says whether new gear has to wait for it. A pause that began while the server's clock was ahead doesn't count, or it would last until then.
func (l *gearLogin) paused(now time.Time) bool {
	return now.Before(l.pausedUntil) && !future(l.pausedSince, now)
}

// gearChoice is what somebody has said about something in the list.
type gearChoice struct {
	about, wanted string
	ip            netip.Addr // where it was then
	engine        []byte
	asNew         bool
	despite       []netip.Addr
	at            time.Time
}

// gearTry is a login that was tried on something, or is now.
type gearTry struct {
	id, login, eye, eyeName, state, mac, why string
	handOver                                 string // the device that it's about, if that's to be handed over
	entered, made                            time.Time
	ended                                    *time.Time
	looksLike                                *apiv1.Named
	inUse                                    bool      // and that's in service, and at its address
	signed                                   bool      // it has answered with this login
	signedAt                                 time.Time // when it last did
	engine                                   []byte    // which one was asked
	judgedAs                                 string    // if it was ended because that had become clear: as what
}

func (s infrastructureService) loadGearNetwork(ctx context.Context, tx pgx.Tx, orgID string, m *apiv1.ManagementNetwork, round *gearRound) (*gearNetwork, error) {
	id := m.GetManagementNetworkId()
	cidr, err := netip.ParsePrefix(m.GetSettings().GetCidr())
	if err != nil {
		return nil, fmt.Errorf("reading a management network: %w", err)
	}
	n := &gearNetwork{round: round, ManagementNetwork: m, cidr: cidr, now: s.now(), space: m.GetSettings().GetAddressSpaceId(), letIn: map[string]bool{}, ready: map[string]bool{}, choices: map[string]gearChoice{}, wasThere: map[netip.Addr]time.Time{}, tries: map[netip.Addr][]gearTry{}, unasked: map[netip.Addr]bool{}, atOnce: s.cfg.ReadsGear, sendsV2C: m.GetSettings().GetReadV2CByItself()}
	if n.trusted, err = s.cfg.trustedAtFirst(ctx, tx, n.now); err != nil {
		return nil, err
	}
	if n.plan, err = round.planOf(ctx, tx, orgID); err != nil {
		return nil, err
	}
	var automatic bool
	if err := tx.QueryRow(ctx, `SELECT by_itself, coalesce(widened_at, 'epoch') FROM management_networks WHERE org_id = $1 AND management_network_id = $2`, orgID, id).Scan(&automatic, &n.widened); err != nil {
		return nil, fmt.Errorf("reading when a management network was changed: %w", err)
	}
	if automatic {
		n.readers = map[[2]string]bool{}
		rows, _ := tx.Query(ctx, `SELECT p.* FROM management_networks m CROSS JOIN LATERAL (
            SELECT d.poller_eye_id,s.login_id `+mayuse.ReaderOfGear("$1")+`
        ) p WHERE m.org_id=$1 AND m.management_network_id=$2`, orgID, id)
		var pair [2]string
		if _, err := pgx.ForEachRow(rows, []any{&pair[0], &pair[1]}, func() error { n.readers[pair] = true; return nil }); err != nil {
			return nil, fmt.Errorf("reading which eye uses each login: %w", err)
		}
	}
	rows, _ := tx.Query(ctx, `SELECT l.login_id, x.name, x.version = 'v3', x.version = 'v2c', x.entered_at, coalesce(p.since, 'epoch'), coalesce(p.until, 'epoch'), coalesce(p.refused_by, 0), x.revision, x.credentials
		FROM management_network_logins l JOIN snmp_logins x USING (org_id, login_id) LEFT JOIN gear_pauses p USING (org_id, management_network_id, login_id)
		WHERE l.org_id = $1 AND l.management_network_id = $2 ORDER BY l.place`, orgID, id)
	if n.logins, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (l gearLogin, err error) {
		var sealed []byte
		if err := row.Scan(&l.id, &l.name, &l.v3, &l.v2c, &l.entered, &l.pausedSince, &l.pausedUntil, &l.refusedBy, &l.revision, &sealed); err != nil {
			return l, err
		}
		// If the server can't open it, it isn't sent anywhere either.
		if c, err := s.access.OpenLogin(sealed, orgID, l.id); err == nil && l.v3 {
			l.short = canBeGuessed(c)
		}
		return l, nil
	}); err != nil {
		return nil, fmt.Errorf("reading the logins of a management network: %w", err)
	}
	rows, _ = tx.Query(ctx, `SELECT e.eye_id, EXISTS (SELECT 1 FROM eye_keys k WHERE k.org_id = $1 AND k.eye_id = e.eye_id AND k.revoked_at IS NULL AND k.approved),
			EXISTS (SELECT 1 FROM eye_addresses a WHERE a.org_id = $1 AND a.eye_id = e.eye_id)
		FROM management_network_eyes e WHERE e.org_id = $1 AND e.management_network_id = $2 AND NOT `+mayuse.Elsewhere("$1", "e.eye_id"), orgID, id)
	var eye string
	var letIn, saysWhere bool
	if _, err := pgx.ForEachRow(rows, []any{&eye, &letIn, &saysWhere}, func() error {
		n.letIn[eye], n.ready[eye] = letIn, letIn && saysWhere
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading who could read gear: %w", err)
	}
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM collection_coverage WHERE org_id = $1 AND method = 'engine_discovery' AND target = $2 AND cidr = $3 AND last_ok_started_at IS NOT NULL)`, orgID, id, cidr).Scan(&n.asked); err != nil {
		return nil, fmt.Errorf("reading whether a network was asked: %w", err)
	}
	rows, _ = tx.Query(ctx, `SELECT ip FROM engine_looks WHERE org_id = $1 AND management_network_id = $2 AND kind IN ('new', 'freed') GROUP BY ip HAVING max(times) = 0`, orgID, id)
	var unasked netip.Addr
	if _, err := pgx.ForEachRow(rows, []any{&unasked}, func() error { n.unasked[unasked.Unmap()] = true; return nil }); err != nil {
		return nil, fmt.Errorf("reading who's about to be asked: %w", err)
	}
	// What's to be left alone still is once it's in another network. What somebody has said here counts more, so that comes last. Where it was
	// in the other one says nothing here.
	rows, _ = tx.Query(ctx, `SELECT about, wanted, CASE WHEN management_network_id = $2 THEN ip ELSE '0.0.0.0' END, engine_id, as_new, despite, chosen_at FROM gear_choices
		WHERE org_id = $1 AND (management_network_id = $2 OR wanted = 'leave' AND mac IS NOT NULL) ORDER BY management_network_id = $2, chosen_at, management_network_id COLLATE "C"`, orgID, id)
	var c gearChoice
	if _, err := pgx.ForEachRow(rows, []any{&c.about, &c.wanted, &c.ip, &c.engine, &c.asNew, &c.despite, &c.at}, func() error {
		// A first press has everything wait that it wasn't about. Where nobody has to press, nothing does.
		if c.wanted == "wait" && n.GetGoesOn() {
			c.engine, c.despite = nil, nil
			return nil
		}
		// A press that has lapsed, or that nobody has decided anything about it, doesn't undo that.
		if n.choices[c.about].wanted != "leave" || c.wanted == "leave" || c.wanted == "read" && c.at.After(n.widened) {
			n.choices[c.about] = c
		}
		c.engine, c.despite = nil, nil
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading what somebody has said about gear: %w", err)
	}
	rows, _ = tx.Query(ctx, `SELECT d.address, st.answered_at FROM infrastructure_devices d JOIN infrastructure_state st USING (org_id, infrastructure_device_id)
		WHERE d.org_id = $1 AND d.address_space_id = $2 AND `+inside("d.address", "$3")+` AND st.answered_at IS NOT NULL AND (d.retired_after IS NOT NULL AND d.out_of_service_at IS NOT NULL OR `+lookedFor("d", "$4")+`)`, orgID, n.space, cidr, n.now)
	var was netip.Addr
	var answered time.Time
	if _, err := pgx.ForEachRow(rows, []any{&was, &answered}, func() error {
		if was = was.Unmap(); answered.After(n.wasThere[was]) {
			n.wasThere[was] = answered
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading who was at an address: %w", err)
	}
	rows, _ = tx.Query(ctx, `SELECT t.ip, t.try_id, t.login_id, t.eye_id, e.name, t.state, coalesce(t.mac::text, ''), t.why, t.login_entered_at, t.made_at, t.ended_at, coalesce(t.hand_over, ''), d.infrastructure_device_id, d.name, coalesce(`+inventory.InService("d")+`, false), t.answered_at IS NOT NULL, coalesce(t.answered_at, 'epoch'), coalesce(t.judged_as, ''), t.engine_id
		FROM gear_tries t JOIN eyes e USING (org_id, eye_id) LEFT JOIN infrastructure_devices d ON d.org_id = t.org_id AND d.infrastructure_device_id = t.looks_like
		WHERE t.org_id = $1 AND t.management_network_id = $2 ORDER BY t.made_at DESC, t.try_id`, orgID, id)
	var ip netip.Addr
	var t gearTry
	var likeID, likeName *string
	if _, err := pgx.ForEachRow(rows, []any{&ip, &t.id, &t.login, &t.eye, &t.eyeName, &t.state, &t.mac, &t.why, &t.entered, &t.made, &t.ended, &t.handOver, &likeID, &likeName, &t.inUse, &t.signed, &t.signedAt, &t.judgedAs, &t.engine}, func() error {
		if t.looksLike = nil; likeID != nil {
			t.looksLike = &apiv1.Named{Id: *likeID, Name: *likeName}
		}
		n.tries[ip.Unmap()] = append(n.tries[ip.Unmap()], t)
		t.engine = nil
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading what was tried on gear: %w", err)
	}
	for _, all := range n.tries {
		slices.SortStableFunc(all, n.lastFirst)
	}
	if n.running, err = round.runningIn(ctx, tx, orgID); err != nil {
		return nil, err
	}
	if n.signed, err = round.signedIn(ctx, tx, orgID); err != nil {
		return nil, err
	}
	if n.usual, err = round.usualIn(ctx, tx, orgID); err != nil {
		return nil, err
	}
	if n.changing, err = round.changingIn(ctx, tx, orgID, n.now); err != nil {
		return nil, err
	}
	if n.excluded, err = round.excludedIn(ctx, tx, orgID, n.space); err != nil {
		return nil, err
	}
	if n.deleted, err = round.deletedIn(ctx, tx, orgID); err != nil {
		return nil, err
	}
	refusing, err := round.refusingIn(ctx, tx, orgID, n.now)
	if err != nil {
		return nil, err
	}
	n.refusing = refusing[id]
	return n, nil
}

// revision says which network somebody has looked at: where its logins go, by whom, which credentials those are, and what
// has been said about its gear. Otherwise somebody with an older list would undo without a word what another one has said.
func (n *gearNetwork) revision() string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s|%s|%s", n.GetManagementNetworkId(), n.space, n.cidr)
	if n.sendsV2C {
		_, _ = h.Write([]byte("|true"))
	}
	if n.GetLeftAloneAt() != nil {
		_, _ = fmt.Fprint(h, "|left alone")
	}
	for _, l := range n.logins {
		_, _ = fmt.Fprintf(h, "|%s %d", l.id, l.entered.UnixMicro())
		// Two can be entered at the same time by the clock. One that was never changed is as it was in lists from before this.
		if l.revision > 1 {
			_, _ = fmt.Fprintf(h, " %d", l.revision)
		}
	}
	for _, e := range n.GetSettings().GetEyeIds() {
		_, _ = fmt.Fprintf(h, "|%s", e)
	}
	for _, about := range slices.Sorted(maps.Keys(n.choices)) {
		_, _ = fmt.Fprintf(h, "|%q %s %d", about, n.choices[about].wanted, n.choices[about].at.UnixMicro())
	}
	for _, id := range n.deleted {
		_, _ = fmt.Fprintf(h, "|deleted %s", id)
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// answers returns who has answered in the network lately when an eye of it asked for the engine, by address: first the eye
// that reads gear there best. It has got an answer in any case. Being attached to the network comes next, and then who
// has the least to read.
func (n *gearNetwork) answers(ctx context.Context, tx pgx.Tx, orgID string) (map[netip.Addr][]engineAnswer, error) {
	reads, err := n.round.readsIn(ctx, tx, orgID)
	if err != nil {
		return nil, err
	}
	rows, _ := tx.Query(ctx, `SELECT a.ip, a.eye_id, y.name, a.engine_id, a.boots, a.started_at, a.answered_at,
			EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = $1 AND r.eye_id = a.eye_id AND r.address_space_id = $2 AND r.kind = 'attached' AND r.cidr >>= a.ip)
		FROM engine_answers a JOIN eyes y USING (org_id, eye_id) JOIN management_network_eyes e ON e.org_id = $1 AND e.management_network_id = $4 AND e.eye_id = a.eye_id
		WHERE a.org_id = $1 AND a.address_space_id = $2 AND `+inside("a.ip", "$3")+` AND a.answered_at > $5`, orgID, n.space, n.cidr, n.GetManagementNetworkId(), n.now.Add(-answersCount))
	all := map[netip.Addr][]engineAnswer{}
	var a engineAnswer
	if _, err := pgx.ForEachRow(rows, []any{&a.ip, &a.eye, &a.eyeName, &a.engine, &a.boots, &a.started, &a.at, &a.attached}, func() error {
		a.reads = reads[a.eye]
		a.ip = a.ip.Unmap()
		all[a.ip] = append(all[a.ip], a)
		a.engine = nil
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading who answers over SNMPv3: %w", err)
	}
	for _, list := range all {
		slices.SortFunc(list, n.better)
	}
	return all, nil
}

func (n *gearNetwork) better(a, b engineAnswer) int {
	first := func(x bool) int {
		if x {
			return 0
		}
		return 1
	}
	return cmp.Or(first(n.ready[a.eye])-first(n.ready[b.eye]), first(a.attached)-first(b.attached), a.reads-b.reads, a.ip.Compare(b.ip), strings.Compare(a.eye, b.eye))
}

// gearMaker is who makes the device with a MAC address, if they make switches, routers or access points, or "".
func gearMaker(mac string) string {
	m, err := identity.ParseMAC(mac)
	if err != nil {
		return ""
	}
	if v := oui.Embedded().Lookup(m); classify.MakesNetworkGear(v.Registered) {
		return v.Name
	}
	return ""
}

// registeredTo is whom a MAC address is registered to, whatever they make, or "".
func registeredTo(mac string) string {
	m, err := identity.ParseMAC(mac)
	if err != nil {
		return ""
	}
	return oui.Embedded().Lookup(m).Name
}

// registration is the name under which the block of a MAC address is registered, or "".
func registration(mac string) string {
	m, err := identity.ParseMAC(mac)
	if err != nil {
		return ""
	}
	return oui.Embedded().Lookup(m).Registered
}

// engineMaker is the same for the ID of an SNMPv3 engine, which mostly begins with its maker's number (RFC 3411).
func engineMaker(id []byte) string {
	if len(id) < 5 || id[0]&0x80 == 0 {
		return ""
	}
	return classify.GearMakerByNumber(int(id[0]&0x7f)<<24 | int(id[1])<<16 | int(id[2])<<8 | int(id[3]))
}

// openMarks is for how long an address stays marked where nobody could tell who has signed. Somebody else can have it after
// that.
const openMarks = 7 * 24 * time.Hour

// openTry is the last try at an address that has come to anything, if something has signed there and it isn't settled which device that is.
func (n *gearNetwork) openTry(ip netip.Addr) *gearTry {
	// If somebody else has been there since, or a person has said that it's to be left alone, there's nothing open any more. That nobody has
	// answered, or that we've ended a try before anybody has, says nothing about who's there.
	i := slices.IndexFunc(n.tries[ip], func(t gearTry) bool {
		return t.handOver == "" && (t.signed || t.state != "trying" && t.state != "silent" && t.state != "dropped")
	})
	if i < 0 {
		return nil
	}
	t := &n.tries[ip][i]
	for _, c := range n.choices {
		// It can have been said at another address of the same device.
		if c.wanted == "leave" && (c.ip.Unmap() == ip || t.mac != "" && c.about == t.mac) && c.at.After(t.made) {
			return nil
		}
	}
	if t.looksLike == nil || t.state != "unclear" && t.state != "trying" && t.state != "dropped" {
		return nil
	}
	return t
}

// isOpen says that whoever has an address now has signed there and isn't known, because it may be a device that's known. So it's gear, and the
// network's login may go there again. mac is who has the address, or "", and answers are what answers there. If an eye sees that it's the same
// one, that holds as long as it's there. Otherwise only its engine says so, if that isn't made from the address, and not for long.
func (n *gearNetwork) isOpen(ip netip.Addr, mac string, answers []engineAnswer) bool {
	t := n.openTry(ip)
	switch {
	case t == nil:
		return false
	case mac != "" && t.mac != "":
		return mac == t.mac
	case len(answers) == 0 || ofAnAddress(t.engine) || slices.ContainsFunc(answers, func(a engineAnswer) bool { return !bytes.Equal(a.engine, t.engine) }):
		return false
	}
	return t.ended == nil || n.trusted.Sub(t.signedAt) < openMarks
}

// wasOpen says that something has signed at an address lately that isn't known, whoever has it now. That can still be the same one, so nothing
// goes there that anybody could read, and it's in the list.
func (n *gearNetwork) wasOpen(ip netip.Addr) bool {
	t := n.openTry(ip)
	return t != nil && (t.ended == nil || n.trusted.Sub(*t.ended) < openMarks)
}

// ofAnAddress says that an SNMPv3 engine ID is made from an IP address (RFC 3411, section 5, formats 1 and 2). Whoever gets the address next has
// the same one, if it's of the same maker. The eye goes by the same rule.
func ofAnAddress(engine []byte) bool {
	return len(engine) >= 5 && engine[0]&0x80 != 0 && (engine[4] == 1 && len(engine) == 9 || engine[4] == 2 && len(engine) == 21)
}

// about is what a choice about it is remembered by: its MAC address if that's known, otherwise its address. The MAC
// address of a device that's read elsewhere is that one's, and so is what somebody says about it.
func (f *find) about() string {
	if f.trace != nil {
		return f.at[0].String()
	}
	return or(f.mac, f.at[0].String())
}

// choice is what somebody has said about it, or nothing. If a login can go somewhere now that it couldn't go when
// somebody pressed for it, they haven't said that it may. What's to be left alone still is.
//
// Whoever leaves a part of something alone means all of it, also what a person has made one with it since. That it's to be
// read is said of one address only, and holds there unless somebody has left another part alone since, wherever that was.
func (n *gearNetwork) choice(f *find) gearChoice {
	if len(f.deleted) > 0 {
		return gearChoice{wanted: "leave"}
	}
	c := n.chosen(f)
	if c.wanted == "read" && !c.at.After(n.widened) {
		c = gearChoice{}
	}
	for _, about := range f.parts {
		if o := n.choices[about]; o.wanted == "leave" && c.wanted != "leave" && (c.wanted != "read" || o.at.After(c.at)) {
			c = o
		}
	}
	return c
}

// chosen is what somebody has said about just this entry, whenever that was.
func (n *gearNetwork) chosen(f *find) gearChoice {
	if c, ok := n.choices[f.mac]; ok && f.trace != nil && c.wanted == "leave" {
		return c
	}
	if c, ok := n.choices[f.mac]; ok && f.mac != "" && f.trace == nil {
		return c
	}
	for _, at := range f.at {
		// Its MAC address wasn't known then. The choice stays with the address until somebody says otherwise. But that it's to be read was said of
		// whoever was there, and once that one has answered and is looked for, or has gone, it doesn't go for whoever has come since.
		if c, ok := n.choices[at.String()]; ok && c.wanted == "read" && f.standsIn && c.at.Before(f.since) {
			continue // that was for whoever was there then
		} else if ok && (c.wanted != "read" || f.home || !f.goneSince.IsZero() || !n.wasThere[at].After(c.at)) {
			return c
		}
	}
	return gearChoice{}
}

// judgeGear says of what isn't read whether it could be, what has been tried, and what comes next.
func (s infrastructureService) judgeGear(ctx context.Context, tx pgx.Tx, orgID string, n *gearNetwork, list []*find) error {
	if err := n.markDeleted(ctx, tx, orgID, list); err != nil {
		return err
	}
	if err := n.handOver(ctx, tx, orgID, list); err != nil {
		return err
	}
	// What should be read, and whose login isn't sent, whoever has set it up.
	for _, f := range list {
		if f.GetState() != apiv1.GearState_GEAR_STATE_READ {
			continue
		}
		if len(f.deleted) > 0 && f.byHand == nil && f.withheld != mayuse.NotLetIn && f.withheld != mayuse.Unreachable && f.withheld != mayuse.Excluded {
			// Its login goes nowhere until somebody ticks it, like that of any other that was deleted. One that's read over SNMPv2c has
			// another place for that, see waitAgain.
			f.State, f.Why, f.Help = apiv1.GearState_GEAR_STATE_NOT_WANTED, mayuse.Deleted.Because(f.saying), "have it read after all"
			if !f.saying.V2C {
				f.Group, f.target.ip = apiv1.GearGroup_GEAR_GROUP_MAYBE, f.readAt
				f.Key = n.key(f)
			}
			continue
		}
		if f.withheld == mayuse.Yes {
			continue
		}
		if f.withheld == mayuse.Excluded && f.byHand == nil && f.withOther(n) {
			continue
		}
		if excluded := n.excludedOf(f, n.choice(f)); f.withheld == mayuse.ExcludedOther && len(excluded) > 0 {
			f.Group, f.saying.Excluded, f.saying.At = apiv1.GearGroup_GEAR_GROUP_MAYBE, excluded[0], f.readAt
			f.despite, f.target.ip = excluded, f.readAt
			f.Key = n.key(f)
		}
		f.State, f.Why, f.Help = apiv1.GearState_GEAR_STATE_LEFT_ALONE, f.withheld.Because(f.saying), f.withheld.Help(f.saying)
	}
	var ips []netip.Addr
	for _, f := range list {
		ips = append(ips, f.at...)
	}
	about, err := mayuse.AtAddresses(ctx, tx, orgID, n.space, ips)
	if err != nil {
		return err
	}
	anyReady, anyLetIn := false, false
	for eye, in := range n.letIn {
		anyLetIn, anyReady = anyLetIn || in, anyReady || n.ready[eye]
	}
	v3 := slices.ContainsFunc(n.logins, func(l gearLogin) bool { return l.v3 })
	for _, f := range list {
		if f.GetState() == apiv1.GearState_GEAR_STATE_UNSPECIFIED {
			n.judge(f, about, v3, anyReady, anyLetIn)
		}
	}
	return nil
}

// withOther is for gear that's excluded at the address where it's read, and has another one here where an eye gets an
// answer. That one is offered, with a press. Once somebody has pressed, it's tried there like something new, and it's true
// that nobody knows its state yet; when it has answered, it's the same device at another address. See tender.place.
func (f *find) withOther(n *gearNetwork) bool {
	i := slices.IndexFunc(f.answers, func(a engineAnswer) bool {
		return a.ip != f.readAt && n.ready[a.eye] && !slices.ContainsFunc(n.excluded[f.GetDevice().GetId()], func(x netip.Addr) bool { return x == a.ip })
	})
	if i < 0 {
		return false
	}
	choice := n.choice(f)
	if choice.wanted == "read" && slices.Contains(choice.despite, f.readAt) {
		f.State = apiv1.GearState_GEAR_STATE_UNSPECIFIED
		return true
	}
	f.target, f.despite = f.answers[i], []netip.Addr{f.readAt}
	f.State, f.Group = apiv1.GearState_GEAR_STATE_LEFT_ALONE, apiv1.GearGroup_GEAR_GROUP_MAYBE
	about := mayuse.About{Excluded: f.readAt, At: f.target.ip}
	f.Why, f.Help = mayuse.ExcludedOther.Because(about), mayuse.ExcludedOther.Help(about)
	f.Key = n.key(f)
	return true
}

func (n *gearNetwork) judge(f *find, about map[netip.Addr]mayuse.Asked, v3, anyReady, anyLetIn bool) {
	// Where could it be read, if somebody wanted that? One address is enough. If there's none, the first one's reason is
	// as good as any.
	may := func(ip netip.Addr, eye string) mayuse.Reason {
		a := about[ip]
		a.Login, a.Port, a.Marked = mayuse.V2C, mayuse.Port, true
		if v3 {
			a.Login = mayuse.V3
		}
		if a.EyeLetIn, a.EyeSaysWhere = anyLetIn, anyReady; eye != "" {
			a.EyeLetIn, a.EyeSaysWhere = n.letIn[eye], n.ready[eye]
			a.Unreachable = n.plan.unreadable(eye, ip, n.space, n.GetAddressSpace().GetName())
		}
		a.Network = &mayuse.Network{HasLogin: true, HasEye: true}
		return mayuse.May(a)
	}
	slices.SortStableFunc(f.answers, n.better)
	for _, a := range f.answers {
		if !slices.ContainsFunc(f.Answered, func(e *apiv1.Named) bool { return e.GetId() == a.eye }) {
			f.Answered = append(f.Answered, &apiv1.Named{Id: a.eye, Name: a.eyeName})
		}
		if a.at.After(f.GetAnsweredAt().AsTime()) {
			f.AnsweredAt = timestamp(&a.at)
		}
		if f.target.eye == "" && may(a.ip, a.eye) == mayuse.Yes {
			f.target = a
		}
	}
	why := mayuse.Yes
	for i, ip := range f.at {
		if is := may(ip, ""); i == 0 || is == mayuse.Yes || is == mayuse.V2CWaits {
			why = is
		}
		if why == mayuse.Yes || why == mayuse.V2CWaits {
			break
		}
	}

	choice, last := n.choice(f), n.lastTry(f)
	excluded := n.excludedOf(f, choice)
	if last != nil {
		f.TriedBy, f.TriedAddress, f.TriedAt = &apiv1.Named{Id: last.eye, Name: last.eyeName}, last.ip.String(), timestamp(&last.made)
	}
	// What came of a try holds until somebody presses for it again: gear that's excluded where it's read is had at another
	// address that way, and its first try is long done.
	pressedSince := last != nil && choice.wanted == "read" && last.made.Before(choice.at)
	if last != nil && !pressedSince && (last.state == "done" || last.state == "joined") && last.looksLike != nil && last.inUse {
		// It's an address of a device that's read at another one, by its own word or by a person's.
		f.State, f.Record = apiv1.GearState_GEAR_STATE_READ, last.looksLike
		if f.BothAnswer = last.state == "joined"; f.BothAnswer {
			f.LooksLike = last.looksLike
			f.Why, f.Help = bothAnswer(last.looksLike.GetName())
		}
		return
	}
	say := func(state apiv1.GearState, group apiv1.GearGroup, why, help string) {
		f.State, f.Group, f.Why, f.Help = state, group, why, help
	}
	const waits, notNow = apiv1.GearState_GEAR_STATE_WAITS, apiv1.GearGroup_GEAR_GROUP_NOT_NOW
	switch {
	case last != nil && last.state == "trying" && last.looksLike == nil:
		say(apiv1.GearState_GEAR_STATE_TRYING, apiv1.GearGroup_GEAR_GROUP_UNSPECIFIED, last.why, "")
		return
	case len(excluded) > 0 && why == mayuse.Yes && f.target.eye != "":
		// One of its addresses is excluded, and it's found at another one. That means the whole device, until somebody who
		// has seen this has it read all the same.
		f.despite = excluded
		about := mayuse.About{Excluded: excluded[0], At: f.target.ip}
		say(apiv1.GearState_GEAR_STATE_LEFT_ALONE, apiv1.GearGroup_GEAR_GROUP_MAYBE, mayuse.ExcludedOther.Because(about), mayuse.ExcludedOther.Help(about))
	case why == mayuse.V2CWaits:
		say(waits, notNow, why.Because(mayuse.About{V2C: true}), why.Help(mayuse.About{V2C: true}))
	case why != mayuse.Yes:
		say(apiv1.GearState_GEAR_STATE_LEFT_ALONE, notNow, why.Because(mayuse.About{V2C: !v3}), why.Help(mayuse.About{V2C: !v3}))
	case n.notAsked(f):
		why, help := n.waitsForEyes()
		say(waits, notNow, why, help)
	case len(f.answers) == 0:
		say(apiv1.GearState_GEAR_STATE_UNREACHABLE, notNow, "it hasn't answered over SNMPv3", "turn on SNMPv3 on the device, and let the eye's address in if it only answers certain ones")
	case f.target.eye == "":
		// It has answered, and no login may go there through the eye that it has answered. So nothing has failed.
		say(apiv1.GearState_GEAR_STATE_LEFT_ALONE, notNow, "no eye that may read it gets there", mayuse.Unreachable.Help(mayuse.About{}))
	default:
		n.next(f, choice, last)
	}
	if choice.wanted == "leave" {
		f.State, f.Why, f.Help = apiv1.GearState_GEAR_STATE_NOT_WANTED, "somebody has said that it isn't to be read", "have it read after all"
		f.GaveUp, f.NextTryAt = false, nil // it isn't asked again
		if f.login = ""; len(f.deleted) > 0 {
			f.Why = mayuse.Deleted.Because(mayuse.About{})
		}
	}
	if f.GetGroup() != notNow {
		f.Key = n.key(f)
		f.Ticked = f.GetGroup() == apiv1.GearGroup_GEAR_GROUP_SURE && f.GetState() == waits
	}
}

// notAsked says that nobody knows yet whether it answers, because no eye has asked it.
func (n *gearNetwork) notAsked(f *find) bool {
	return len(f.answers) == 0 && (!n.asked || slices.ContainsFunc(f.at, func(ip netip.Addr) bool { return n.unasked[ip] }))
}

// waitsForEyes says so of something that no eye has asked yet.
func (n *gearNetwork) waitsForEyes() (why, help string) {
	help = "wait for the eyes of the network, which ask all of its addresses once a day"
	if n.atOnce {
		help = "wait for the eyes of the network, which ask each new address within minutes, and all of them once a day"
	}
	return "nobody has asked it yet whether it answers over SNMPv3", help
}

func (n *gearNetwork) allows(eye, login string) bool {
	return n.readers == nil || n.readers[[2]string{eye, login}]
}

// gets says whether something may get a login of the network at all. While the login of the device that it looks like is being changed, that's
// the only one.
func (n *gearNetwork) gets(f *find, l *gearLogin) bool {
	changing := n.changingOf(f)
	return l.v3 && n.allows(f.target.eye, l.id) && (changing == nil || l.id == changing.login)
}

func (n *gearNetwork) getsAny(f *find) bool {
	return slices.ContainsFunc(n.logins, func(l gearLogin) bool { return n.gets(f, &l) })
}

// inTurn returns the logins of the network in the order in which an engine gets them: first the one that most gear of its maker has signed with. The
// first four bytes of an engine ID are the number of who made it, if its first bit is set. See engineMaker.
func (n *gearNetwork) inTurn(engine []byte) []*gearLogin {
	var all []*gearLogin
	for i := range n.logins {
		all = append(all, &n.logins[i])
	}
	if len(engine) > 4 && engine[0]&0x80 != 0 {
		slices.SortStableFunc(all, func(a, b *gearLogin) int {
			return cmp.Compare(n.usual[[2]string{string(engine[:4]), b.id}], n.usual[[2]string{string(engine[:4]), a.id}])
		})
	}
	return all
}

// asEntered says that a login still is what it was at a try. If somebody has entered it anew since, that try says nothing about it.
func (n *gearNetwork) asEntered(t gearTry) bool {
	return slices.ContainsFunc(n.logins, func(l gearLogin) bool { return l.id == t.login && l.entered.Equal(t.entered) })
}

// named are the logins of the network that something was tried with, for people.
func (n *gearNetwork) named(tried map[string]int) string {
	var names []string
	for _, l := range n.logins {
		if tried[l.id] > 0 {
			names = append(names, l.name)
		}
	}
	switch k := len(names); k {
	case 0:
		return "the network's login"
	case 1:
		return "the login " + names[0]
	default:
		return "the logins " + strings.Join(names[:k-1], ", ") + " and " + names[k-1]
	}
}

// withinAMinute is only true of what's Scheduled. See notDue.
const withinAMinute = "it's looked at within a minute"

// withoutReader says why nothing new gets a login in a network that was made because of gear that's set up by hand, if none of that is read
// with it by that eye.
func (n *gearNetwork) withoutReader() (why, help string) {
	if len(n.GetBecause()) == 0 {
		return "what was set up by hand in this network isn't read any more, so nothing new gets its login", "edit the network to have gear looked for all the same"
	}
	var names []string
	for _, d := range n.GetBecause() {
		names = append(names, d.GetName())
	}
	if len(names) > 3 {
		names = append(names[:2], fmt.Sprintf("%d others", len(names)-2))
	}
	return "nothing new gets the login before " + strings.Join(names, " or ") + " is read with it", "find out why that one isn't read"
}

// notDue says something else of what could be read now, and isn't: only listing gear is all that Panoptes does here, or it's a visitor's.
func (n *gearNetwork) notDue(f *find) {
	if f.GetScheduled() || f.GetWhy() != withinAMinute {
		return
	}
	if f.Why = ""; n.atOnce && n.GetReadsByItselfSince() != nil && !n.restored {
		f.Why, f.Help = "it's in a network for visitors, or belongs to one, so it doesn't get a login by itself", "have it read if it's yours"
		f.Group, f.Ticked = apiv1.GearGroup_GEAR_GROUP_MAYBE, false
	}
}

// needsPerson says whether something doesn't get any further by itself. What somebody has decided is no reason to look at it again.
func (n *gearNetwork) needsPerson(f *find) bool {
	switch {
	case f.GetState() == apiv1.GearState_GEAR_STATE_REFUSED, f.GetGaveUp():
		return true // it's tried again now and then, but only a person can mend that
	case f.GetState() == apiv1.GearState_GEAR_STATE_UNREACHABLE && n.silentTwice(f):
		return true // it's asked once a week, and only a person can find out why it doesn't answer
	case f.GetScheduled(), n.atOnce && f.GetNextTryAt() != nil:
		return false
	}
	switch f.GetState() {
	case apiv1.GearState_GEAR_STATE_UNREACHABLE, apiv1.GearState_GEAR_STATE_UNCLEAR:
		return true
	case apiv1.GearState_GEAR_STATE_LEFT_ALONE:
		return f.GetGroup() != apiv1.GearGroup_GEAR_GROUP_MAYBE // that one is excluded at another address
	case apiv1.GearState_GEAR_STATE_WAITS:
		switch {
		case f.inPlaceOf != "" && !f.strong:
			return true // or nobody would look for the one that was there
		case f.GetGroup() == apiv1.GearGroup_GEAR_GROUP_MAYBE, n.notAsked(f):
			return false
		case !n.atOnce:
			return true // nobody but a person reads anything
		case n.GetGoesOn() && n.GetReadsByItselfSince() == nil:
			return false // the hour after a restore
		}
		return f.login == "" // otherwise it's its turn as soon as others are through
	}
	return false
}

// repeatsAt is when something is tried again that has gone wrong so many times in vain, or zero if it hasn't: after a day, and then once a week.
// in are those tries, the last one first. again is false if that isn't done at all: only what's gear by itself is asked again, and only if it's
// still the same engine. For anything else, a person has to press.
func (n *gearNetwork) repeatsAt(f *find, in []triedAt, most int) (next time.Time, again bool) {
	if len(in) < most {
		return time.Time{}, true
	}
	if !f.strong || !bytes.Equal(in[0].engine, f.target.engine) {
		return time.Time{}, false
	}
	wait := stillSilent
	if len(in) == most {
		wait = silentAgain
	}
	next = in[0].ended.Add(wait)
	if n.now.Sub(next) < overdue {
		return next, true
	}
	// Nobody has done that when it was due: it's from before Panoptes did, or it was away. All of those would be asked at once, so each has a
	// time of the week for it.
	h := fnv.New64a()
	_, _ = h.Write([]byte(f.about()))
	mine := time.Duration(h.Sum64()%uint64(stillSilent/time.Second)) * time.Second
	since := time.Duration(n.now.Unix()%int64(stillSilent/time.Second)) * time.Second
	if late := (since - mine + stillSilent) % stillSilent; late >= itsTurn {
		return n.now.Add(stillSilent - late).Truncate(time.Second), true
	}
	return next, true
}

// overdue is how long after its time something that has refused counts as forgotten, and itsTurn is how long its time of the week lasts then.
const overdue, itsTurn = 24 * time.Hour, 6 * time.Hour

// triedInVain says that a login of the network, as it's entered now, was tried on it before and hasn't worked. So it isn't new if that's so again.
func (n *gearNetwork) triedInVain(f *find) bool {
	return slices.ContainsFunc(n.triesOf(f), func(t triedAt) bool { return (t.state == "refused" || t.state == "silent") && n.asEntered(t.gearTry) })
}

// pressed says that somebody has pressed for something, and that nothing has come of that yet with this login. It's for one try of each: whoever has the
// address months later isn't who somebody has pressed for. So it's also only for the engine that answered then, unless it was for a MAC address.
func (n *gearNetwork) pressed(f *find, choice gearChoice, l *gearLogin) bool {
	if choice.wanted != "read" || choice.about != f.mac && len(choice.engine) > 0 && !bytes.Equal(choice.engine, f.target.engine) {
		return false
	}
	return !slices.ContainsFunc(n.triesOf(f), func(t triedAt) bool {
		return t.login == l.id && t.entered.Equal(l.entered) && !t.made.Before(choice.at) && (t.state == "refused" || t.state == "silent" || t.state == "other")
	})
}

// next says what comes next for something that could be read: which login is tried on it, or what it waits for.
func (n *gearNetwork) next(f *find, choice gearChoice, last *triedAt) {
	const waits, sure = apiv1.GearState_GEAR_STATE_WAITS, apiv1.GearGroup_GEAR_GROUP_SURE
	f.Group, f.State, f.wanted = sure, waits, choice.wanted == "read"
	f.pressed = slices.ContainsFunc(n.logins, func(l gearLogin) bool { return n.gets(f, &l) && n.pressed(f, choice, &l) }) // with any of them, until one is chosen
	if !f.strong {
		f.Group = apiv1.GearGroup_GEAR_GROUP_MAYBE
	}
	// Something that looks like a device whose login is being changed may not have the new one yet, and nobody finds it before it does. So
	// that one is tried once an hour for as long as the change lasts, like on every device that's read. See also handOver. A press from
	// before the change stands for the gear, and says nothing about that login.
	changing := n.changingOf(f)
	// It's for one try.
	wanted := changing != nil && f.wanted && !choice.at.Before(changing.since) && (last == nil || last.made.Before(choice.at))
	// What nobody can tell has the new one, and is only asked again once something has changed. See settle.
	over := func(t *triedAt) bool {
		return changing != nil && t.ended != nil && t.state != "unclear" && (future(*t.ended, n.now) || n.now.Sub(*t.ended) >= changingAgain)
	}
	if last != nil && over(last) {
		// If the clock was set back, one that was made after it can be running.
		all := n.triesOf(f)
		if i := slices.IndexFunc(all, func(t triedAt) bool { return !over(&t) }); i >= 0 {
			last = &all[i]
		} else {
			last = nil
		}
	}
	// What was tried counts from the last press on, and only for the device that was there, with each login by itself, the last one first. Many say
	// nothing at all to a login that isn't theirs, such as one with another encryption. So silence is no refusal, but it's the next login's turn then.
	turnedDown, silences, inVain := map[string][]triedAt{}, map[string][]triedAt{}, 0
	// A pause is for what nobody knows yet. Whoever has signed with a login has it.
	signed := map[string]bool{}
	known := f.GetDevice().GetId()
	if f.trace != nil {
		known = f.trace.id
	}
	if f.trace == nil || f.trace.gone { // anybody can show the MAC address of one that's still where it was
		for _, l := range n.signed[known] {
			signed[l] = true
		}
	}
	for _, t := range n.triesOf(f) {
		// With what the login was before somebody changed it, it says nothing for the new one.
		signed[t.login] = signed[t.login] || t.signed && n.asEntered(t.gearTry) && (t.mac != "" || !t.made.Before(f.since))
	}
	for _, t := range n.triesOf(f) {
		if t.made.Before(choice.at) && choice.wanted == "read" || t.made.Before(f.goneSince) || over(&t) {
			continue
		}
		switch t.state {
		case "refused", "silent", "other":
			inVain++
		case "dropped":
			if t.signed && t.judgedAs == "" { // what it was dropped for otherwise is that it's asked again, see settle
				inVain++
			}
		}
		switch t.state { // the last one first. What was written while the clock was ahead would hold it up for as long as that
		case "refused":
			if n.triedAgain(f, t) {
				continue
			}
			if t.ended != nil && !future(*t.ended, n.now) && n.asEntered(t.gearTry) {
				turnedDown[t.login] = append(turnedDown[t.login], t)
			}
		case "silent":
			if t.ended != nil && !future(*t.ended, n.now) && n.asEntered(t.gearTry) {
				silences[t.login] = append(silences[t.login], t)
			}
		}
	}
	silent := map[string]int{}
	for id, all := range silences {
		silent[id] = len(all)
	}
	// ended is when a login was last met with silence there, or with back as 1 the time before that.
	ended := func(id string, back int) (at time.Time) {
		if all := silences[id]; len(all) > back {
			at = *all[back].ended
		}
		return at
	}
	first := func(at **time.Time, other time.Time) {
		if *at == nil || other.Before(**at) {
			*at = &other
		}
	}
	var login, owed *gearLogin // owed is one that it hasn't had yet, because that's paused or held back until owedAt
	var owedAt time.Time
	owedOnce := ""
	owes := func(l *gearLogin, until time.Time, once string) {
		if len(turnedDown[l.id]) == 0 && len(silences[l.id]) == 0 && (owed == nil || until.Before(owedAt)) {
			owed, owedAt, owedOnce = l, until, once
		}
	}
	var spent bool                                 // with one of them, it was silent often enough
	several := 0                                   // how many of them it can get
	var pausedUntil, heldUntil, againAt *time.Time // for all of its logins, until the first of them goes on
	for _, l := range n.inTurn(f.target.engine) {
		if !n.gets(f, l) {
			continue
		}
		several++
		// Somebody can have mended it on the device, and nobody has to say so here: it's tried again after a day, and then once a week.
		if all := turnedDown[l.id]; len(all) > 0 {
			if next, again := n.repeatsAt(f, all, 1); !again {
				continue
			} else if n.now.Before(next) {
				first(&againAt, next)
				continue
			}
		}
		if all := silences[l.id]; len(all) >= maxSilent && !f.isBack() { // what Panoptes took out of service itself has to come back without anybody
			if next, again := n.repeatsAt(f, all, maxSilent); !again || n.now.Before(next) {
				if spent = true; again {
					first(&againAt, next)
				}
				continue
			}
		}
		// Neither does a press from before somebody changed the login.
		mayGoOn := signed[l.id] || n.pressed(f, choice, l) && !choice.at.Before(l.entered)
		if l.paused(n.now) && !mayGoOn {
			first(&pausedUntil, l.pausedUntil)
			owes(l, l.pausedUntil, "once that isn't paused any more")
			continue
		}
		// Some directories lock an account after a few wrong passphrases, whoever they come from.
		if held := n.refusing[l.id]; n.now.Before(held) && !mayGoOn {
			first(&heldUntil, held)
			owes(l, held, "within an hour")
			continue
		}
		if login == nil || ended(l.id, 0).Before(ended(login.id, 0)) {
			login = l
		}
	}
	if login != nil {
		f.pressed = n.pressed(f, choice, login)
	}
	open := last != nil && (!f.wanted || !last.made.Before(choice.at)) // what came of it still stands
	switch {
	case open && (last.state == "unclear" || last.state == "trying"):
		f.State, f.Why, f.LooksLike = apiv1.GearState_GEAR_STATE_UNCLEAR, last.why, last.looksLike
		f.Help = "if it's a device of its own, have it read. Otherwise, look at the settings of the one that it looks like"
		return
	case changing != nil && changing.alive && !wanted:
		f.Why = "it looks like " + changing.name + ", whose login is being changed. It's looked at after that"
		return
	case changing != nil && n.getsAny(f) && open && last.ended != nil && (last.state != "dropped" || !last.signed): // or it has the new one, see settle
		next := last.ended.Add(changingAgain)
		f.Why, f.NextTryAt = "it looks like "+changing.name+", whose login is being changed, and it hasn't taken the new one yet", timestamp(&next)
		return
	case f.trace != nil && f.trace.alive && inVain > 0:
		// Anybody can show a MAC address. That's worth one try, as long as the real one answers where it is.
		f.Group = apiv1.GearGroup_GEAR_GROUP_MAYBE
		f.Why = "it shows a MAC address of " + f.trace.name + ", which still answers at its own address, and it hasn't proved with the network's login that it's that one"
		f.Help = "find out what's there, or try it again"
		return
	case !n.getsAny(f):
		// It hasn't refused anything: it never gets the login.
		f.State, f.Group = apiv1.GearState_GEAR_STATE_LEFT_ALONE, apiv1.GearGroup_GEAR_GROUP_NOT_NOW
		if f.Why, f.Help = n.withoutReader(); changing != nil {
			f.Why = "it looks like " + changing.name + ", whose login is being changed, and nothing here is read with the new one yet"
			f.Help = "if it's that one, enter this address in its settings"
		}
		return
	case login == nil && pausedUntil != nil:
		f.NextTryAt = timestamp(pausedUntil)
		f.Why, f.Help = "too many devices have refused the network's login lately, so nothing new gets it for now", "check the login"
		return
	case login == nil && heldUntil != nil && owed == nil && len(turnedDown) > 0:
		f.State, f.NextTryAt = apiv1.GearState_GEAR_STATE_REFUSED, timestamp(heldUntil)
		f.Why, f.Help = "it hasn't taken the network's login, and neither have others lately", "check the user name and the passphrases on the device, and try it again"
		return
	case login == nil && heldUntil != nil:
		// It still waits: a community string only follows once it has had all of these.
		f.NextTryAt = timestamp(heldUntil)
		f.Why, f.Help = "others have refused the network's login within the last hour, so it's asked after that", ""
		return
	case login == nil && spent:
		f.GaveUp, f.NextTryAt = true, timestamp(againAt)
		f.State, f.Why, f.Help = apiv1.GearState_GEAR_STATE_UNREACHABLE, "it answers when it's asked who it is, and not once it gets "+n.named(silent), "check on the device whether that user may read it, with encryption, and try it again"
		return
	case login == nil:
		f.NextTryAt = timestamp(againAt)
		f.State, f.Why, f.Help = apiv1.GearState_GEAR_STATE_REFUSED, "it refused every login of the network"+f.said(last), "check the user name and the passphrases on the device, and try it again"
		return
	case !f.strong && !f.pressed && len(silences) > 0:
		// Somebody has pressed for it, and that was for one try of each login.
		f.State, f.Why, f.Help = apiv1.GearState_GEAR_STATE_UNREACHABLE, "it hasn't answered with "+n.named(silent), "check on the device whether that user may read it, with encryption, and try it again"
		return
	case choice.wanted == "wait":
		f.Why, f.Help = "it was there when somebody chose what to read, and wasn't in the list like this", "have it read"
		return
	case f.single && !f.pressed:
		f.Why = "it has answered as a printer, a battery backup or a storage box"
		f.Help = "have it read if it's to be read as a switch, a router or an access point all the same"
		return
	case !f.strong && !f.pressed && f.somebodyElse && f.saysItsGear():
		f.Why, f.Help = somethingElse, somethingElseHelp
		return
	case !f.strong && !f.pressed && f.engineOf != nil:
		f.Why = "it answers with the SNMPv3 engine ID of " + f.engineOf.name + ", and no eye sees its MAC address. It can be that one, or have a copy of its configuration"
		f.Help, f.LooksLike = "have it read here", &apiv1.Named{Id: f.engineOf.id, Name: f.engineOf.name}
		return
	case !f.strong && !f.pressed && f.inPlaceOf != "":
		f.Why, f.Help = "it answers where "+f.inPlaceOf+" was read, with another MAC address, so it can be something else", "have it read if it's that one, or what has replaced it"
		return
	case !f.strong && !f.pressed:
		f.Why, f.Help = mayuse.NotMarked.Because(mayuse.About{}), mayuse.NotMarked.Help(mayuse.About{})
		return
	}
	switch {
	case last == nil || !open || last.state != "silent" && (last.state != "refused" || len(silent) == 0):
	case silent[login.id] == 0 && len(silent) > 0:
		// It still waits: a community string only follows once it has had all of these.
		f.Why = "it hasn't answered with " + n.named(silent) + ", so " + login.name + " is next"
	case owed != nil:
		f.Why = "it hasn't answered with " + n.named(silent) + ", so " + owed.name + " is next " + owedOnce
	default:
		f.State, f.Why = apiv1.GearState_GEAR_STATE_UNREACHABLE, "it hasn't answered with "+n.named(silent)
		f.Help = "check on the device whether that user may read it, with encryption"
		if silent[login.id] >= maxSilent {
			f.Why = "it answers when it's asked who it is, and not once it gets " + n.named(silent)
		}
	}
	f.login = login.id
	// The next answer to the question for its engine shows that it's still there, and which engine it has now. One is good for a turn of each login.
	if last != nil && open && last.ended != nil && !future(*last.ended, n.now) {
		if next := last.ended.Add(n.untilNext(f, last)); n.now.Before(next) {
			f.login, f.NextTryAt = "", timestamp(&next)
		} else if next := ended(login.id, 1).Add(24 * time.Hour); several > 1 && n.now.Before(next) {
			// Several eyes can get an answer on one day, and each would be good for a turn of all logins. They can be of one user, and some gear
			// locks that one after a few in vain.
			f.login, f.NextTryAt = "", timestamp(&next)
		} else if last.state == "other" && !f.target.at.After(*last.ended) || (last.state == "silent" || last.state == "refused") && silent[login.id] > 0 && !f.target.at.After(ended(login.id, 0)) {
			f.login = ""
			next = f.target.at.Add(24 * time.Hour)
			f.NextTryAt = timestamp(&next)
		}
	}
	if owed != nil && f.login == "" && (f.NextTryAt == nil || owedAt.Before(f.GetNextTryAt().AsTime())) {
		f.NextTryAt = timestamp(&owedAt)
	}
	if n.GetReadsByItselfSince() == nil && !f.pressed {
		f.login = ""
		if f.trace != nil && f.GetWhy() == "" {
			f.Why = "it shows a MAC address of " + f.trace.name + ", which is read at another address, so it can be that one"
		}
	}
	if f.login != "" && n.now.Before(f.heldUntil) && !n.itsEngine(f) {
		// The engine that has answered can be that of a computer, and then the login would go there.
		f.login, f.State, f.NextTryAt = "", waits, timestamp(&f.heldUntil)
		f.Why, f.Help = twoHere, ""
		return
	}
	if f.login == "" || f.GetState() != waits {
		return
	}
	// It's its turn, and it says so. Whatever isn't read says why.
	id := n.GetManagementNetworkId()
	switch first, same := n.running.engines[string(f.target.engine)]; {
	case f.trace != nil && n.now.Sub(n.running.traces[f.trace.id]) < oneAtATime:
		f.Why = "something else with a MAC address of " + f.trace.name + " is being looked at first"
	case same && first.ip != f.target.ip && n.now.Sub(first.made) < oneAtATime:
		f.Why = fmt.Sprintf("%s has the same SNMPv3 engine ID and is being looked at first. It can be the same device, or a copy of its configuration", first.ip)
		next := first.made.Add(oneAtATime)
		f.NextTryAt = timestamp(&next)
	case n.running.in[id] >= triesInNetwork:
		f.Why = fmt.Sprintf("%d others in this network are being looked at first", n.running.in[id])
	case n.running.all >= triesAtOnce:
		f.Why = fmt.Sprintf("%d others are being looked at first", n.running.all)
	default:
		f.Why = withinAMinute
	}
}

// twoHere is why nothing is tried where gear was seen, and somebody else has the address.
const twoHere = "two devices have this address, so it isn't asked yet"

// itsEngine says that the engine that has answered is one that has signed for the device whose MAC address was seen there. Then it's that one, whoever
// else is seen: a switch can have two MAC addresses at one address, and the second one needn't be known.
func (n *gearNetwork) itsEngine(f *find) bool {
	return f.trace != nil && n.engines[string(f.target.engine)].id == f.trace.id && !ofAnAddress(f.target.engine)
}

// said is what a device answered that has turned down a login, as the eye puts it.
func (f *find) said(last *triedAt) string {
	if last == nil || last.state != "refused" || last.why == "" {
		return ""
	}
	return ": " + last.why
}

type triedAt struct {
	gearTry
	ip netip.Addr
}

// triesOf returns what was tried on it, the last one first. Another device had the address if it had another MAC.
func (n *gearNetwork) triesOf(f *find) (all []triedAt) {
	for _, ip := range f.at {
		for _, t := range n.tries[ip] {
			if t.handOver == "" && (t.mac == "" || f.mac == "" || t.mac == f.mac) {
				all = append(all, triedAt{t, ip})
			}
		}
	}
	slices.SortStableFunc(all, func(a, b triedAt) int { return n.lastFirst(a.gearTry, b.gearTry) })
	return all
}

// untilNext is how long to wait after a try. What looks like gear that's out of service, and isn't all of it, can be a stack that's
// still starting. After a few times it only gets one try an hour: each one writes a new config for its eye.
func (n *gearNetwork) untilNext(f *find, last *triedAt) time.Duration {
	if !last.partOfRetired() {
		return betweenTries
	}
	lately := 0
	for _, t := range n.triesOf(f) {
		if t.partOfRetired() && n.now.Sub(t.made) < askPeopleAfter {
			lately++
		}
	}
	if lately > quickParts {
		return partAgain
	}
	return betweenTries
}

// isBack says that this is what Panoptes took out of service itself, by its SNMPv3 engine, or by its MAC address if it has none. At its old address,
// it can also be something else. What counts is the engine that gets a login. While that's being tried, it's any that has answered.
func (f *find) isBack() bool {
	if f.goneSince.IsZero() || f.goneEngine == "" || f.target.eye != "" {
		return !f.goneSince.IsZero() && (f.goneEngine == "" || f.goneEngine == string(f.target.engine))
	}
	return slices.ContainsFunc(f.answers, func(a engineAnswer) bool { return string(a.engine) == f.goneEngine })
}

// keepsSilent says that this is what Panoptes took out of service itself, and that it hasn't answered to the login maxSilent times since. It's tried
// again all the same, and people hear of it once.
func (n *gearNetwork) keepsSilent(f *find) bool {
	silent := 0
	for _, t := range n.triesOf(f) {
		if t.state == "silent" && t.made.After(f.goneSince) {
			silent++
		}
	}
	return f.isBack() && silent >= maxSilent
}

// triedAgain says that a refusal doesn't count any more, because what has turned the login down is gear that Panoptes took out of service itself, by its
// engine, and that was a day ago: it can have been reset, and somebody has entered the login since.
func (n *gearNetwork) triedAgain(f *find, t triedAt) bool {
	return f.goneEngine != "" && string(f.target.engine) == f.goneEngine && t.ended != nil && (future(*t.ended, n.now) || n.trusted.Sub(*t.ended) >= refusedAgain)
}

// partOfRetired says that a try has ended because something looked like gear that's out of service, and wasn't surely all of it. What settle has asked
// again says what for.
func (t gearTry) partOfRetired() bool {
	return t.state == "dropped" && t.looksLike != nil && !t.inUse && t.judgedAs == ""
}

// lastFirst puts what was tried last first. What's from the future was written while the clock was wrong. Nobody knows when that was, so
// whatever has been tried since comes before it.
func (n *gearNetwork) lastFirst(a, b gearTry) int {
	if x, y := future(a.made, n.now), future(b.made, n.now); x != y {
		if x {
			return 1
		}
		return -1
	}
	return b.made.Compare(a.made)
}

// answersNow says that a try was made with a login that the network has, as it's entered now, and by one of its eyes that still may use it.
func (n *gearNetwork) answersNow(t *triedAt) bool {
	return n.allows(t.eye, t.login) && slices.Contains(n.GetSettings().GetEyeIds(), t.eye) && slices.ContainsFunc(n.logins, func(l gearLogin) bool { return l.id == t.login && l.entered.Equal(t.entered) })
}

func (n *gearNetwork) lastTry(f *find) *triedAt {
	if all := n.triesOf(f); len(all) > 0 {
		return &all[0]
	}
	return nil
}

// key is what somebody has looked at who ticks it: who has the address, which engine answers there, and how sure it is.
func (n *gearNetwork) key(f *find) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s|%s|%s|%x|%v|%v|%v", n.GetManagementNetworkId(), f.target.ip, f.mac, f.target.engine, f.GetGroup(), f.GetState() == apiv1.GearState_GEAR_STATE_UNCLEAR, f.despite)
	return hex.EncodeToString(h.Sum(nil)[:16])
}
