package ingest

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/absence"
	"github.com/melonsmasher/panoptes/internal/classify/devices"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/single"
)

// delivery is a message on its way through ingest.
type delivery struct {
	*message
	// refused is why nothing was made of it, if that's how it went.
	refused error
}

var errPendingVisitors = errors.New("visitor networks need review")

// apply works a batch of one organization's messages into the database. If a message can't be used, its delivery says so, and the
// others count all the same.
func (i *Ingest) apply(ctx context.Context, org string, list []*delivery) error {
	var rest, singles []*delivery
	for _, d := range list {
		if d.snapshot.GetSingle() != nil {
			singles = append(singles, d)
		} else {
			rest = append(rest, d)
		}
	}
	if len(rest) > 0 || len(singles) == 0 {
		if err := i.applyBatch(ctx, org, rest, nil); err != nil {
			return err
		}
	}
	if len(singles) == 0 {
		return nil
	}
	return i.applySingles(ctx, org, singles)
}

// applyBatch works everything into the inventory that says something about it, in one transaction.
//
// A timed release has no new delivery. It uses the same transaction, deletion checks,
// accounting and identity work as the table that would have completed the reading.
func (i *Ingest) applyBatch(ctx context.Context, org string, list []*delivery, due *dueVLANs) error {
	var ignored map[string]int
	var claimed []identity.AddrKey
	var tips []tip
	polls := due != nil || slices.ContainsFunc(list, func(d *delivery) bool { return d.snapshot.GetHeader().GetTarget().GetDevice() != nil })
	var waitFor []string
	var closing *busyClosure
	var busy *inventory.BusyDevice
	tries := 0
	attempt := func(ctx context.Context, tx *inventory.Tx) error {
		defer func() { claimed = tx.Claimed() }()
		// Somebody can have deleted a device in the middle of the first try. While they go on with others, that could happen each time.
		if tries++; tries > 1 {
			if err := noDeletions(ctx, tx, org); err != nil {
				return err
			}
		}
		now := i.cfg.Now()
		if polls {
			if err := lockSwitches(ctx, tx, org); err != nil {
				return err
			}
		}
		if len(waitFor) > 0 {
			if err := waitForContacts(ctx, tx, org, waitFor); err != nil {
				return err
			}
			waitFor = nil
		}
		if closing != nil {
			if err := closing.wait(ctx, tx, org); err != nil {
				return err
			}
			closing = nil
		}
		if busy != nil {
			if err := busy.Wait(ctx, tx); err != nil {
				return err
			}
			busy = nil
		}
		if err := lockLooks(ctx, tx, org, list); err != nil {
			return err
		}
		n, err := loadNetwork(ctx, tx, org)
		if err != nil {
			return err
		}
		if n.pending {
			return errPendingVisitors
		}
		n.caps = i.cfg.caps
		proxies, reflectors, err := loadResponders(ctx, tx, org, now)
		if err != nil {
			return err
		}
		t := &taking{Tx: tx, net: n, rules: i.rules, evidence: newEvidence(org, now, n, &i.cfg, proxies), passive: map[segment]*passiveState{}, received: map[string]time.Time{}, told: map[string][]time.Time{}}
		if err := t.evidence.lookForDeletions(ctx, tx); err != nil {
			return err
		}
		for _, d := range list {
			d.refused = nil
			m := d.message
			// Filtering a recently deleted device removes its rows in
			// place. Keep these inputs intact for a contact replay so the
			// committed attempt counts the ignored rows exactly once.
			if !polls && t.evidence.deletions && m.snapshot != nil {
				local := *m
				local.snapshot = proto.CloneOf(m.snapshot)
				m = &local
			}
			if err := t.take(ctx, m); reasonOf(err) != "" {
				d.refused = err
			} else if err != nil {
				return err
			}
		}
		var sw *switches
		var received time.Time
		if len(t.polls) > 0 || due != nil {
			sw = newSwitches(tx, org, n, i.engineFor(n), t.evidence)
			sw.hasAbsence = len(t.runs) > 0
			if due != nil {
				received, err = sw.releaseVLANs(ctx, due)
				if err != nil || received.IsZero() {
					return err
				}
			}
			if err := sw.work(ctx, t.polls); err != nil {
				return err
			}
		}
		// Device polls hold the switches lock. Other deliveries can meet
		// a poll that has the owner and now needs one of our addresses.
		t.evidence.yieldToPolls = !polls && len(n.devices) > 0
		if err := i.correlate(ctx, tx, t.evidence, reflectors); err != nil {
			if errors.As(err, &busy) {
				return inventory.ErrConflict
			}
			return err
		}
		if sw != nil {
			for id, p := range sw.devices {
				if !p.unclear.IsZero() {
					c := t.contact(id)
					c.maybe = latestOf(c.maybe, p.unclear)
					c.tried = latestOf(c.tried, p.unclear)
				}
			}
			if err := sw.announce(ctx); err != nil {
				return err
			}
		}
		if len(t.runs) > 0 {
			if err := i.decideAbsence(ctx, tx, tx.Absence(now), org, now, t.runs); err != nil {
				if errors.As(err, &closing) {
					return inventory.ErrConflict
				}
				return err
			}
		}
		slices.SortStableFunc(t.sweeps, func(a, b *run) int { return cmp.Or(cmp.Compare(a.rng.ID, b.rng.ID), a.started.Compare(b.started)) })
		for _, r := range t.sweeps {
			if err := learnWhoIsAround(ctx, tx, i.log, r, func(m identity.MAC) bool { return t.evidence.proxies[place{r.rng.Space, m}] }); err != nil {
				return err
			}
		}
		for _, r := range t.looks {
			if err := noteLook(ctx, tx, r); err != nil {
				return err
			}
		}
		if err := t.notePassive(ctx); err != nil {
			return err
		}
		for _, eye := range slices.Sorted(maps.Keys(t.told)) {
			o := origin{org: org, eye: eye}
			for _, at := range stepsOf(t.told[eye], i.cfg.watchStep()) {
				if err := recordReception(ctx, tx, o, t.received[eye], at, t.evidence.ahead[eye]); err != nil {
					return err
				}
				if err := extendWatches(ctx, tx, o, at, i.cfg.watchStep()); err != nil {
					return err
				}
			}
		}
		ignored, tips = t.evidence.ignored, t.tips
		for _, d := range list {
			received = latestOf(received, d.received)
		}
		if err := i.pay(ctx, tx, t.evidence, received); err != nil {
			return err
		}
		if err := t.writeContacts(ctx, org, !polls); err != nil {
			if errors.Is(err, errBusyParent) {
				// Give up the addresses before waiting on their parents.
				waitFor = slices.Sorted(maps.Keys(t.contacts))
				return inventory.ErrConflict
			}
			return err
		}
		return t.evidence.deletedSince(ctx, tx)
	}
	// Release the share locks before reviewing, then read the marks again.
	var err error
	for {
		err = i.store.Update(ctx, identity.OrgID(org), attempt)
		if !errors.Is(err, errPendingVisitors) {
			break
		}
		if err = i.reviewVisitors(ctx, org, i.cfg.Now()); err != nil {
			return err
		}
	}
	if err != nil {
		return &failure{err, claimed}
	}
	i.counters.add(ignored)
	i.passOn(tips)
	return nil
}

// taking is the first half of the work: recording what arrived, and reading its evidence.
type taking struct {
	*inventory.Tx
	net      *network
	evidence *evidence
	rules    *absence.Rules
	passive  map[segment]*passiveState
	// received is when the bus took the last message of each eye, and told how far their messages
	// go.
	received map[string]time.Time
	told     map[string][]time.Time
	// runs are the ones that finished in this batch, for the absence rules.
	runs []absence.Run
	// polls are the complete snapshots of polled devices.
	polls []*run
	// looks are the ones at single addresses. What they're worth is only known after the sightings that came with them.
	looks []*run
	// sweeps are the complete ones that eyes have done with ARP, to learn from once the inventory is written.
	sweeps []*run
	// tips are for the eyes that poll what others have just swept.
	tips []tip
	// contacts are what it says about getting through to polled devices, by their IDs.
	contacts map[string]*contact
}

// stepsOf thins out the times at which an eye was heard from. A batch can be the backlog of
// hours, so its last time alone would look like a long silence before it.
func stepsOf(times []time.Time, step time.Duration) []time.Time {
	times = slices.SortedFunc(slices.Values(times), time.Time.Compare)
	var out []time.Time
	for n, t := range times {
		if len(out) == 0 || n == len(times)-1 || t.Sub(out[len(out)-1]) >= step {
			out = append(out, t)
		}
	}
	return out
}

// applySingles takes in what was read from single devices, in a transaction of its own. A change of the inventory can end an approval,
// and marks its eye. Whoever writes that eye's config has the approvals before the eye, so they can't be taken after that.
//
// handle gives every snapshot a transaction anyway, so a reading that fails here comes again alone. Its sequence says whether it's been
// here before.
func (i *Ingest) applySingles(ctx context.Context, org string, list []*delivery) error {
	of := func(d *delivery) string { return d.snapshot.GetHeader().GetTarget().GetSingle().GetDeviceId() }
	devices := make([]string, len(list))
	for n, d := range list {
		devices[n] = of(d)
	}
	// Those of one device stay in the order in which they came.
	slices.SortStableFunc(list, func(a, b *delivery) int { return strings.Compare(of(a), of(b)) })
	return i.store.Update(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) error {
		if err := single.LockAll(ctx, tx, org, devices); err != nil {
			return err
		}
		t := &taking{Tx: tx}
		for _, d := range list {
			d.refused = nil
			if err := t.takeSingle(ctx, d.message, i.cfg.caps, i.cfg.Now()); reasonOf(err) != "" {
				d.refused = err
			} else if err != nil {
				return err
			}
		}
		return nil
	})
}

func (t *taking) takeSingle(ctx context.Context, m *message, c caps, now time.Time) error {
	ok, err := single.Lock(ctx, t.Tx, m.org, m.site, m.eye, m.snapshot.GetHeader().GetTarget().GetSingle(), m.snapshot.GetSingle().GetSequence())
	if err != nil {
		return err
	}
	if !ok {
		return reject(Reason("single_approval"), "single-device reading refused")
	}
	ok, err = t.allowedUnderConfig(ctx, newRun(m.origin, m.configVersion, m.received, m.snapshot))
	if err != nil {
		return err
	}
	if !ok {
		return reject(Reason("single_scope"), "single-device reading refused")
	}
	r, err := takeChunk(ctx, t.Tx, m, c)
	if err != nil || r == nil {
		return err
	}
	err = single.Accept(ctx, t.Tx, r.org, r.eye, r.rows, r.received, now)
	var why single.Refusal
	if errors.As(err, &why) {
		return reject(Reason("single_"+string(why)), "single-device reading refused")
	}
	return err
}

// take takes in one message. A rejection is about that message alone.
func (t *taking) take(ctx context.Context, m *message) error {
	if _, ok := t.net.eyes[m.eye]; !ok {
		return reject(ReasonUnknownEye, "there's no eye %q", m.eye)
	}
	if m.gap == nil { // a marker goes ahead of what was collected before it was made
		t.received[m.eye] = latestOf(t.received[m.eye], m.received)
		t.told[m.eye] = append(t.told[m.eye], m.told)
	}
	switch {
	case m.snapshot != nil:
		if m.snapshot.GetChunkCount() > 1 {
			h := m.snapshot.GetHeader()
			started, _ := hold(h.GetStartedAt().AsTime(), m.received)
			finished, _ := hold(h.GetCompletedAt().AsTime(), m.received)
			if err := t.evidence.dropDeleted(ctx, t.Tx, m.snapshot, t.chunkSpace(m), started, finished, m.received); err != nil {
				return err
			}
		}
		r, err := takeChunk(ctx, t.Tx, m, t.net.caps)
		if r == nil || err != nil {
			return err
		}
		return t.takeRun(ctx, r)
	case m.gap != nil:
		return recordGap(ctx, t.Tx, m, t.net.caps)
	}
	if m.passive.GetObservedAt().AsTime().Before(m.received.Add(-longestWait - clockTolerance)) {
		// As for a run (see takeRun): the eye's clock is set back, and so nobody knows when that was.
		return recordOrExtendGap(ctx, t.Tx, t.net.caps.runs, m.origin, "event "+clean(m.id), reasonClockBehind,
			m.received.Add(-clockTolerance), m.received, []byte("[]"), m.received)
	}
	if gone, err := t.evidence.aboutDeleted(ctx, t.Tx, m.passive, m.received); err != nil || gone {
		return err
	}
	i := m.passive.GetInterface()
	if i.GetAddressSpaceId() == "" {
		t.evidence.addEvent(m, false)
		return nil
	}
	if err := t.net.watches(m.origin, i); err != nil {
		return err
	}
	baseline, err := t.passiveBaseline(ctx, m)
	if err != nil {
		return err
	}
	t.evidence.addEvent(m, baseline)
	return nil
}

// chunkSpace resolves the address space of an incoming snapshot chunk from the loaded network config so
// dropDeleted can strip deleted devices before a multi-chunk snapshot is stored in snapshot_chunks.
func (t *taking) chunkSpace(m *message) string {
	switch target := m.snapshot.GetHeader().GetTarget().GetTarget().(type) {
	case *envelopev1.Target_Range:
		for _, r := range t.net.ranges {
			if r.ID == target.Range.GetRangeId() {
				return r.Space
			}
		}
		return target.Range.GetAddressSpaceId()
	case *envelopev1.Target_Interface: // as target has it, once all of the list is there
		return target.Interface.GetAddressSpaceId()
	case *envelopev1.Target_Addresses:
		return target.Addresses.GetAddressSpaceId()
	case *envelopev1.Target_Device:
		for _, d := range t.net.devices {
			if d.ID == target.Device.GetInfrastructureDeviceId() {
				if vrf := target.Device.GetContext().GetVrf(); vrf != "" {
					if s := d.VRFs[vrf]; s != "" {
						return s
					}
				}
				return d.Space
			}
		}
	}
	return ""
}

// allowedUnderConfig reports whether the config the eye had when it collected the run, by the version
// it states, allowed the method on this target. A version with no scope kept, from before this was
// recorded or now gone, falls back to the current assignment check, so an upgrade loses nothing. The
// eye picks the version, so it can still name an old one that allowed this while that scope is kept.
func (t *taking) allowedUnderConfig(ctx context.Context, r *run) (bool, error) {
	if r.configVersion == 0 {
		return r.rows.GetSingle() == nil, nil // the eye didn't say which config this was under
	}
	var raw []byte
	err := t.QueryRow(ctx, `SELECT scope FROM eye_config_scopes WHERE org_id = $1 AND eye_id = $2 AND version <= $3 ORDER BY version DESC LIMIT 1`,
		r.org, r.eye, int64(r.configVersion)).Scan(&raw) //nolint:gosec // versions count up from 1
	if errors.Is(err, pgx.ErrNoRows) {
		return r.rows.GetSingle() == nil, nil // no scope kept for that version
	}
	if err != nil {
		return false, fmt.Errorf("ingest: reading the config scope: %w", err)
	}
	var scope enrollv1.EyeConfig
	if err := proto.Unmarshal(raw, &scope); err != nil {
		return false, fmt.Errorf("ingest: reading the config scope: %w", err)
	}
	return enroll.Allows(&scope, r.header.GetMethod(), r.header.GetTarget()), nil
}

func (t *taking) takeRun(ctx context.Context, r *run) error {
	if err := r.checkAssignment(t.net); err != nil {
		return err
	}
	if r.started.Before(r.received.Add(-longestWait - clockTolerance)) {
		// No outbox keeps a message this long, so the eye's clock is set back. Its times can't be
		// trusted, so the run isn't applied or stored; a gap says nothing counts as gone for it here.
		return recordOrExtendGap(ctx, t.Tx, t.net.caps.runs, r.origin, "run "+r.header.GetSnapshotId(),
			reasonClockBehind, r.received.Add(-clockTolerance), r.received, []byte("[]"), r.received)
	}
	if ok, err := t.allowedUnderConfig(ctx, r); err != nil {
		return err
	} else if !ok {
		// The config the eye had when it collected this, by its own version, didn't allow the method on
		// this target. Its evidence isn't trusted, and a gap says so, as for a clock that's wrong.
		return recordOrExtendGap(ctx, t.Tx, t.net.caps.runs, r.origin, "run "+r.header.GetSnapshotId(),
			reasonWrongConfig, r.received.Add(-clockTolerance), r.received, []byte("[]"), r.received)
	}
	if r.header.GetMethod() == envelopev1.Method_METHOD_ENGINE_DISCOVERY {
		if err := t.noteAnswers(ctx, r); err != nil {
			return err
		}
		if r.header.GetTarget().GetAddresses() != nil {
			t.looks = append(t.looks, r) // it's no run of the network, so it isn't recorded as one
			return t.lookForGear(ctx, r)
		}
		if err := t.lookForGear(ctx, r); err != nil {
			return err
		}
		return r.record(ctx, t.Tx, t.net)
	}
	kind, target, space, prefix := r.target()
	if t.evidence.tooOld(r.started) {
		return nil
	}
	if kind != "device" {
		if err := t.evidence.dropDeleted(ctx, t.Tx, r.rows, space, r.started, r.finished, r.received); err != nil {
			return err
		}
	}
	if kind == "device" {
		if r.ahead > 0 {
			t.evidence.ahead[r.eye] = max(t.evidence.ahead[r.eye], r.ahead)
		}
		if try, is := t.net.tries[target]; is {
			if try.Daily {
				return noteDaily(ctx, t.Tx, r, try)
			}
			if err := noteTry(ctx, t.Tx, r, try); err != nil {
				return err
			}
			return r.record(ctx, t.Tx, t.net)
		}
		t.noteContact(r)
		if r.header.GetComplete() {
			t.polls = append(t.polls, r)
		}
		return r.record(ctx, t.Tx, t.net)
	}
	state, err := loadCoverage(ctx, t.Tx, r.origin, r.method(), kind, target, prefix)
	if err != nil {
		return err
	}
	if err := t.evidence.findProxies(ctx, t.Tx, r); err != nil {
		return err
	}
	if err := t.evidence.findOwn(ctx, t.Tx, r); err != nil {
		return err
	}
	t.evidence.addRun(r, state.baseline(r.started))
	if err := noteProbes(ctx, t.Tx, r); err != nil {
		return err
	}
	if a, ok := r.forAbsence(t.rules); ok {
		t.runs = append(t.runs, a)
	}
	if err := t.noteSweep(ctx, r); err != nil {
		return err
	}
	if err := t.noteLookedAt(ctx, r); err != nil {
		return err
	}
	if r.header.GetMethod() == envelopev1.Method_METHOD_ARP_SWEEP && r.header.GetComplete() {
		t.sweeps = append(t.sweeps, r)
	}
	if err := t.lookForGear(ctx, r); err != nil {
		return err
	}
	return r.record(ctx, t.Tx, t.net)
}

// loader reads through the transaction, and adds the addresses that only the services are
// about, each as of the earliest time that matters there. The engine doesn't know about
// those: it only sees who sent the announcements, and not even that if it ignores the sender.
type loader struct {
	*inventory.Tx
	extra map[identity.AddrKey]time.Time
	// read counts the bindings at each address, by who reported them.
	read map[openedBy]int
}

type yieldingLoader struct {
	loader
	addresses bool
}

func (l *yieldingLoader) Addresses(ctx context.Context, keys identity.Keys) ([]identity.Address, error) {
	rows, err := l.loader.Addresses(ctx, keys)
	// A sweep can lock rows that are then filtered out of the result.
	l.addresses = len(rows) != 0 || len(keys.Sweeps) != 0
	return rows, err
}

func (l *yieldingLoader) Devices(ctx context.Context, org identity.OrgID, macs []identity.MAC, ids []identity.DeviceID) ([]identity.Device, error) {
	if !l.addresses {
		return l.Tx.Devices(ctx, org, macs, ids)
	}
	return l.Tx.SweepDevices(ctx, org, macs, ids)
}

func (l loader) Addresses(ctx context.Context, keys identity.Keys) ([]identity.Address, error) {
	keys.Addrs = slices.AppendSeq(slices.Clone(keys.Addrs), maps.Keys(l.extra))
	slices.SortFunc(keys.Addrs, identity.AddrKey.Compare)
	keys.Addrs = slices.Compact(keys.Addrs)
	if rows, planned, err := l.Tx.PlannedLookups(ctx, keys); planned {
		return rows, err
	}
	return l.Tx.Addresses(ctx, keys)
}

func (l loader) BindingsAt(ctx context.Context, addrs []identity.AddrSince) ([]identity.Binding, error) {
	addrs = slices.Clone(addrs)
	for n, a := range addrs {
		if at, ok := l.extra[a.Addr]; ok && at.Before(a.Since) {
			addrs[n].Since = at
		}
	}
	list, err := l.Tx.BindingsAt(ctx, addrs)
	for _, b := range list {
		l.read[openedBy{b.Addr, b.Blame.Opened}]++
	}
	return list, err
}

// correlate runs the engine on the evidence and writes what follows, then everything that
// depends on who is who.
func (i *Ingest) correlate(ctx context.Context, tx *inventory.Tx, e *evidence, reflectors map[place]bool) error {
	for _, settle := range []func(context.Context, pgx.Tx) error{e.settleChassis, e.dropRefused, e.settleAskers, e.settleGrants, e.settleLinks, e.thinUsers, e.admitNew, e.checkClaims, e.knowGears} {
		if err := settle(ctx, tx); err != nil {
			return err
		}
	}
	e.settleHearsay()
	if err := noteSightings(ctx, tx, e); err != nil {
		return err
	}
	for _, ev := range e.events {
		tx.Event(ev)
	}
	if err := e.nameHosts(ctx, tx, reflectors); err != nil {
		return err
	}
	if err := e.thinNames(ctx, tx); err != nil {
		return err
	}
	if err := e.recollect(ctx, tx, reflectors); err != nil {
		return err
	}
	b := e.batch
	var said []devices.Announcement
	if len(b.Observations)+len(b.Lookups)+len(b.Names)+len(b.Sweeps)+len(b.CachePolls)+len(b.Chances)+len(e.services) > 0 {
		engine := i.engineFor(e.net)
		e.read, e.reread = map[openedBy]int{}, map[pool]int{}
		base := loader{tx, e.addressKeys(), e.read}
		var from identity.Loader = base
		if e.yieldToPolls {
			from = &yieldingLoader{loader: base}
		}
		st, err := engine.Load(ctx, from, b)
		if err != nil {
			return err
		}
		ch, err := engine.Apply(st, b)
		if err != nil {
			return err
		}
		if err := tx.Write(ctx, ch); err != nil {
			return err
		}
		e.note(ch)
		e.changed(ch)
		e.readAgain()
		if err := e.writeServices(ctx, tx, st); err != nil {
			return err
		}
		said = e.ownWords(st, reflectors)
	}
	if err := e.noteSigns(ctx, tx); err != nil {
		return err
	}
	for _, note := range []func(context.Context, pgx.Tx) error{e.noteAnswers, e.noteAskers, e.noteDHCPGateways, e.noteReached, e.noteStated} {
		if err := note(ctx, tx); err != nil {
			return err
		}
	}
	if err := e.noteGateways(ctx, tx); err != nil {
		return err
	}
	if err := devices.Note(ctx, tx.Tx, b.Org, said); err != nil {
		return err
	}
	for _, c := range e.clients {
		if err := c.write(ctx, tx); err != nil {
			return err
		}
	}
	for _, s := range e.servers {
		if err := s.write(ctx, tx, e.net, e.cfg); err != nil {
			return err
		}
	}
	if err := e.writeNamedDNS(ctx, tx); err != nil {
		return err
	}
	if err := e.noteGiven(ctx, tx); err != nil {
		return err
	}
	return e.writeNeighbors(ctx, tx)
}

// note takes over what the engine noticed about the evidence itself.
func (e *evidence) note(ch *identity.Changes) {
	for _, s := range ch.Skewed {
		e.ahead[s.Reporter] = max(e.ahead[s.Reporter], s.Ahead)
	}
	for _, list := range [][]identity.Drop{ch.Dropped, ch.DroppedNames, ch.DroppedLookups, ch.DroppedPolls} {
		for _, d := range list {
			e.ignore(string(d.Reason))
		}
	}
}

// ---------------------------------------------------------------- baseline of passive events

// segment is an interface of an eye.
type segment struct{ eye, iface string }

// passiveState is what's known of listening on one segment.
type passiveState struct {
	origin
	space string
	// until is when the segment's baseline ends: what's heard after that is news.
	until time.Time
	// first and last are the times of the events in this batch.
	first, last time.Time
}

// listeningIsNew is how long a segment that never completes a first cycle stays in its
// baseline.
const listeningIsNew = 24 * time.Hour

// passiveBaseline reports whether an event is from the first complete cycle of new coverage:
// from before every range on its interface had been swept once. Where nothing is swept, the
// first complete run on the interface counts.
func (t *taking) passiveBaseline(ctx context.Context, m *message) (bool, error) {
	i := m.passive.GetInterface()
	at, _ := hold(m.passive.GetObservedAt().AsTime(), m.received)
	k := segment{m.eye, i.GetName()}
	s := t.passive[k]
	if s == nil {
		s = &passiveState{origin: m.origin, space: i.GetAddressSpaceId(), first: at, last: at}
		if err := s.load(ctx, t.Tx, t.net, i.GetName()); err != nil {
			return false, err
		}
		t.passive[k] = s
	}
	if at.Before(s.first) {
		s.first = at
	}
	if at.After(s.last) {
		s.last = at
	}
	return !at.After(s.until), nil
}

// load works out when the segment's baseline ends.
func (s *passiveState) load(ctx context.Context, tx pgx.Tx, n *network, iface string) error {
	var ranges []string
	for _, r := range n.ranges {
		if r.Eye == s.eye && r.Interface == iface && n.rangeEvery(r.ID, "arp_sweep") > 0 {
			ranges = append(ranges, r.ID)
		}
	}
	// swept is NULL if one of the ranges hasn't been swept yet, and covered if no run on the
	// interface has been complete.
	var since, swept, covered *time.Time
	if err := tx.QueryRow(ctx, `SELECT
			(SELECT since FROM collection_coverage WHERE org_id = $1 AND eye_id = $2 AND method = 'passive' AND target_kind = 'interface' AND target = $3),
			(SELECT CASE WHEN count(c.first_ok_completed_at) = count(*) THEN max(c.first_ok_completed_at) END
				FROM ranges r LEFT JOIN collection_coverage c ON c.org_id = r.org_id AND c.eye_id = r.eye_id AND c.method = 'arp_sweep'
					AND c.target_kind = 'range' AND c.target = r.range_id AND c.cidr = r.cidr
				WHERE r.org_id = $1 AND r.range_id = ANY($4)),
			(SELECT min(first_ok_completed_at) FROM collection_coverage
				WHERE org_id = $1 AND eye_id = $2 AND target_kind = 'interface' AND target = $3)`,
		s.org, s.eye, iface, ranges).Scan(&since, &swept, &covered); err != nil {
		return fmt.Errorf("ingest: reading a segment's coverage: %w", err)
	}
	if since == nil {
		since = &s.first
	}
	s.until = since.Add(listeningIsNew)
	done := swept
	if len(ranges) == 0 {
		done = covered
	}
	if done != nil && done.Before(s.until) {
		s.until = *done
	}
	return nil
}

// notePassive records that the segments are being listened to.
func (t *taking) notePassive(ctx context.Context) error {
	for _, k := range slices.SortedFunc(maps.Keys(t.passive), func(a, b segment) int {
		return slices.Compare([]string{a.eye, a.iface}, []string{b.eye, b.iface})
	}) {
		s := t.passive[k]
		if !t.net.knownInterface(k.eye, k.iface) {
			if room, err := roomForUnknownInterface(ctx, t.Tx, s.org, k.eye, k.iface, t.net.caps.interfaces); err != nil {
				return err
			} else if !room {
				continue
			}
		}
		if _, err := t.Exec(ctx, `INSERT INTO collection_coverage AS c (org_id, eye_id, method, target_kind, target, address_space_id,
				since, last_started_at, last_completed_at, last_ok)
			VALUES ($1, $2, 'passive', 'interface', $3, $4, $5, $5, $6, true)
			ON CONFLICT (org_id, eye_id, method, target_kind, target) DO UPDATE SET address_space_id = EXCLUDED.address_space_id,
				since = least(c.since, EXCLUDED.since), last_started_at = least(c.last_started_at, EXCLUDED.last_started_at),
				last_completed_at = greatest(c.last_completed_at, EXCLUDED.last_completed_at)`,
			s.org, s.eye, k.iface, s.space, s.first, s.last); err != nil {
			return fmt.Errorf("ingest: recording what was listened to: %w", err)
		}
	}
	return nil
}
