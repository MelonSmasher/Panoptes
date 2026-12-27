//go:build integration

package results

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
	"github.com/melonsmasher/panoptes/internal/enrich/profile"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// simKind is how a machine of the simulation behaves.
type simKind string

const (
	simServer     simKind = "server"
	simPhone      simKind = "phone"      // sleeps, also in the middle of a block
	simFragile    simKind = "fragile"    // hangs after 2,000 connections, until somebody pulls the plug
	simLate       simKind = "late"       // the same from the 12th day on, after a whole round that went well
	simPrinter    simKind = "printer"    //
	simController simKind = "controller" // refuses its own port while somebody else is connected
	simNeighbor   simKind = "neighbor"   // in the controllers' range
	simGuarded    simKind = "guarded"    // a security system refuses everything in its name after a block
	simTakesAll   simKind = "takes all"
	simDrops      simKind = "drops all" // answers nobody but its eye
)

// simMachine is a thing on the network, whatever Panoptes takes it for.
type simMachine struct {
	kind simKind
	ip   string
	id   string // the device it was first
	// open says since when and until when each port is open. The zero time is for good.
	open map[uint16][2]time.Time
	// hungUntil and banned are when it comes back.
	hungUntil, bannedUntil time.Time
	hungAt                 []time.Time
	// kept is the block that was given back the last time, and how far it was finished. The next one mustn't begin before that.
	kept               *simGo
	tried              [65536]bool // in blocks and in ordinary scans, by a worker that reached it
	goes               []simGo
	undo               func()
	mac                string
	named              bool // it's one of those that try it out
	days               [31]int
	looked             string // the device it was when a scan with the longer list had got to its end
	jobs, asked, extra int    // the usual scans that were sent for it, the TCP ports in them, and how many of those are more than today
}

// simGo is what a worker really tried in one go of a block, and whether the machine was there then.
type simGo struct {
	from, to int
	at       time.Time
	there    bool
}

// went reports whether these ports were tried between two times, by going through what was really done. unseen says that it only holds
// with goes during which the machine wasn't there.
func (m *simMachine) went(first, last int, from, until time.Time) (all, unseen bool) {
	next := first
	for progress := true; progress && next <= last; {
		progress = false
		for _, there := range []bool{true, false} {
			for _, g := range m.goes {
				if g.there == there && !g.at.Before(from) && !g.at.After(until) && g.from <= next && g.to >= next {
					next, unseen, progress = g.to+1, unseen || !there, true
				}
			}
		}
	}
	return next > last, unseen
}

func (m *simMachine) isOpen(port uint16, at time.Time) bool {
	span, is := m.open[port]
	return is && !at.Before(span[0]) && (span[1].IsZero() || at.Before(span[1]))
}

type simulation struct {
	*world
	ctx      context.Context // says who may get blocks
	trial    *simTrial       // nil: everybody may
	rnd      *rand.Rand
	machines []*simMachine
	start    time.Time
	out      map[string]*simJob
	// restarts, cancels, moves and merges are how many of them there were, and backs how many blocks were given back.
	restarts, cancels, moves, merges, blocks, ordinary, backs int
	wrong                                                     []string
	restartedUntil                                            time.Time
	engine                                                    *identity.Engine
	by                                                        string // the worker whose job it is
	vouched                                                   int    // ports that only an eye vouches for, though the machine wasn't there
}

// simTrial is a month in which only a few devices get blocks, by their place among the machines of the network. Without any, the
// setting names somebody who isn't there.
type simTrial struct {
	names []int
	today bool // the setting is empty, so that nobody gets any, as today
}

func (s *simulation) issue() []*enrichv1.Job {
	s.t.Helper()
	list := s.issueAs(s.ctx)
	slices.SortFunc(list, func(a, b *enrichv1.Job) int { return strings.Compare(a.GetDeviceId(), b.GetDeviceId()) })
	return list
}

func (s *simulation) clean() {
	s.t.Helper()
	if err := s.r.clean(s.ctx); err != nil {
		s.t.Fatal(err)
	}
}

func (s *simulation) everyPort(device string) error {
	return pgx.BeginFunc(s.ctx, dbtest.AppOf(s.pool), func(tx pgx.Tx) error {
		return RequestAllPorts(s.ctx, tx, "acme", identity.DeviceID(device), s.now)
	})
}

func (s *simulation) progress(device string) BlockStatus {
	s.t.Helper()
	st, err := BlockProgress(s.ctx, s.pool, "acme", identity.DeviceID(device), "lan", s.now)
	if err != nil {
		s.t.Fatal(err)
	}
	return st
}

// likeToday compares a job with what its device would get in a version that has blocks for nobody. A device that isn't named never gets a
// block, and its usual scan is the same, port by port. Only one that shares a range with a named one is also asked whether it's a machine, until
// it has said so once.
func (s *simulation) likeToday(j *enrichv1.Job) {
	s.t.Helper()
	if len(j.GetTargets()) == 0 {
		return
	}
	ip, _ := contract.Addr(j.GetTargets()[0].GetIp())
	m := s.at(ip.String())
	if m == nil {
		s.complain("a job for %v, where nobody is", ip)
		return
	}
	// By the device's ID, and not by the machine: once a named one is merged with another, nobody has agreed to that.
	named := slices.ContainsFunc(s.trial.names, func(i int) bool { return s.machines[i].id == j.GetDeviceId() })
	if j.GetBlock() != nil && !named {
		s.complain("a block for %s, which nobody named", j.GetDeviceId())
	}
	if j.GetBlock().GetOnly() {
		return
	}
	nobody := ofThisVersion(s.t.Context())
	today := &enrichv1.Job{OrgId: j.GetOrgId(), Reason: j.GetReason(), DeviceId: j.GetDeviceId(), AddressSpaceId: j.GetAddressSpaceId(), Targets: j.GetTargets(), Profile: profile.Default()}
	if err := addPorts(nobody, s.pool, today, s.now); err != nil {
		s.t.Fatal(err)
	}
	profile.Allow(today.GetProfile(), len(contract.Targets(today)))
	list := func(j *enrichv1.Job) *contract.PortSet {
		ports, err := contract.PortsIn(j.GetProfile().GetTcpPorts())
		if err != nil {
			s.t.Fatal(err)
		}
		return ports
	}
	was, is := list(today), list(j)
	m.jobs++
	m.days[int(s.now.Sub(s.start)/day)]++
	m.asked += len(is.List())
	near := slices.ContainsFunc(s.trial.names, func(i int) bool {
		return path.Dir(strings.ReplaceAll(s.machines[i].ip, ".", "/")) == path.Dir(strings.ReplaceAll(m.ip, ".", "/"))
	})
	for _, p := range is.List() {
		if was.Has(p) {
			continue
		}
		m.extra++
		if m.looked == j.GetDeviceId() && !named {
			s.complain("port %d of %s is asked, and it has already been looked at whether that's a machine", p, m.looked)
		}
		if !near || !dial.ReadOnly(p) {
			s.complain("port %d of %s is asked, which wouldn't be today", p, j.GetDeviceId())
		}
	}
	if a, b := today.GetProfile(), proto.CloneOf(j.GetProfile()); !near {
		b.TcpPorts = a.GetTcpPorts() // compared above, and their order isn't always the same
		if !proto.Equal(a, b) {
			s.complain("the scan of %s isn't today's: %v instead of %v", j.GetDeviceId(), b, a)
		}
	}
}

type simJob struct {
	job    *enrichv1.Job
	issued time.Time
	// cancel says that somebody has cancelled it, and late that the worker only hears of that once its first phase is over.
	cancel, late bool
}

func (s *simulation) complain(format string, args ...any) {
	if len(s.wrong) < 20 {
		s.wrong = append(s.wrong, fmt.Sprintf("day %.1f: ", s.now.Sub(s.start).Hours()/24)+fmt.Sprintf(format, args...))
	}
}

func (s *simulation) at(ip string) *simMachine {
	for _, m := range s.machines {
		if m.ip == ip {
			return m
		}
	}
	return nil
}

func (s *simulation) add(n int, kind simKind, net string, ports ...uint16) {
	for range n {
		m := &simMachine{kind: kind, ip: fmt.Sprintf("%s.%d", net, len(s.machines)%250+1), id: fmt.Sprintf("%s-%03d", kind[:4], len(s.machines)), open: map[uint16][2]time.Time{}}
		for _, p := range ports {
			m.open[p] = [2]time.Time{}
		}
		s.machines = append(s.machines, m)
		s.device(m.id)
		s.arrives(m.id, true)
		m.mac = fmt.Sprintf("02:00:5e:00:%02x:%02x", len(s.machines)/256, len(s.machines)%256)
		s.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, $2)`, m.mac, m.id)
		s.has(m)
	}
}

// has gives a machine's device its address.
func (s *simulation) has(m *simMachine) {
	id := s.one(`SELECT device_id FROM device_macs WHERE mac = $1::text::macaddr`, m.mac)
	s.bind(id, "lan", m.ip)
	s.exec(`UPDATE bindings SET mac = $1::text::macaddr, last_bound = opened_at WHERE closed_at IS NULL AND host(ip) = $2`, m.mac, m.ip)
}

// awake reports whether a machine answers.
func (s *simulation) awake(m *simMachine) bool {
	if s.now.Before(m.hungUntil) {
		return false
	}
	if m.kind == simPhone {
		return (s.now.Unix()/3600+int64(m.ip[len(m.ip)-1])*5)%24 < 15
	}
	return true
}

// service is what a port says, or nil if it isn't open right now.
func (s *simulation) service(m *simMachine, port uint16) *enrichv1.Service {
	if !m.isOpen(port, s.now) || m.kind == simController && port == 502 && int(s.now.Sub(s.start)/day)%3 != 0 {
		return nil
	}
	v := &enrichv1.Service{Port: uint32(port), Transport: enrichv1.Transport_TRANSPORT_TCP, ObservedAt: timestamppb.New(s.now)}
	switch {
	case port == 22:
		v.Protocol, v.Product = "ssh", "OpenSSH"
	case !dial.ReadOnly(port):
		v.Protocol = "http"
	}
	return v
}

func (s *simulation) result(j *enrichv1.Job, run string, part uint32, outcome enrichv1.JobOutcome, targets ...*enrichv1.TargetResult) *contract.Result {
	return &contract.Result{Worker: contract.Worker{OrgID: "acme", AddressSpaceID: "lan", WorkerID: s.by}, SentAt: s.now,
		Result: &enrichv1.Result{JobId: j.GetJobId(), DeviceId: j.GetDeviceId(), RunId: run, Part: part, Outcome: outcome, Targets: targets}}
}

func (s *simulation) found(target *enrichv1.Target) *enrichv1.TargetResult {
	return &enrichv1.TargetResult{Ip: target.GetIp(), Generation: target.GetGeneration(), StartedAt: timestamppb.New(s.now), FinishedAt: timestamppb.New(s.now), Udp: &enrichv1.Attempts{}}
}

// scans is an ordinary scan, as a worker does it. It returns whether a block may follow.
func (s *simulation) scans(j *enrichv1.Job, back bool) (list []*contract.Result, answered bool) {
	target := j.GetTargets()[0]
	ip, _ := contract.Addr(target.GetIp())
	m, t := s.at(ip.String()), s.found(target)
	ports, err := contract.PortsIn(j.GetProfile().GetTcpPorts())
	if err != nil {
		s.t.Fatal(err)
	}
	outcome := complete
	if back {
		ports, outcome = &contract.PortSet{}, cutShort
	}
	closed := &contract.PortSet{}
	switch {
	case m == nil || !s.awake(m) || m.kind == simDrops:
	case s.now.Before(m.bannedUntil):
		closed = ports
	default:
		for _, p := range ports.List() {
			m.tried[p] = true
			if v := s.service(m, p); v != nil {
				t.Services = append(t.Services, v)
			} else {
				closed.Add(p)
			}
		}
	}
	t.Responded = len(t.Services)+len(closed.List()) > 0
	t.Tcp = &enrichv1.Attempts{Attempted: ports.Ranges(), Closed: closed.Ranges()}
	res := s.result(j, db.NewID(), 0, outcome, t)
	res.GivenBack = back
	return []*contract.Result{res}, t.GetResponded()
}

// tries is a block, as a worker does it: 250 ports at a time, and a sign of life after each of them.
func (s *simulation) tries(j *enrichv1.Job, answered bool) []*contract.Result {
	b, run, target := j.GetBlock(), db.NewID(), j.GetTargets()[0]
	end := func(outcome enrichv1.JobOutcome, change func(*enrichv1.Result), t *enrichv1.TargetResult) []*contract.Result {
		list := []*contract.Result{s.result(j, run, 0, more, t), s.result(j, run, 1, outcome)}
		switch {
		case t == nil:
			list = []*contract.Result{s.result(j, run, 0, outcome)}
		case s.rnd.IntN(4) > 0: // most of them fit into one part
			list = []*contract.Result{s.result(j, run, 0, outcome, t)}
		}
		for _, r := range list {
			r.Block, r.BlockNumber, r.BlockIp = true, b.GetNumber(), target.GetIp()
			if change != nil {
				change(r.Result)
			}
		}
		return list
	}
	ip, _ := contract.Addr(target.GetIp())
	m := s.at(ip.String())
	alive := m != nil && s.awake(m) && m.kind != simDrops
	if b.GetOnly() {
		answered = alive && !s.now.Before(m.bannedUntil)
	}
	if !answered && !b.GetEyeSaw() || m == nil {
		return end(refused, nil, nil)
	}
	s.blocks++
	if m.kind == simPrinter || m.kind == simController || m.kind == simNeighbor {
		s.complain("a block on a %s", m.kind)
	}
	t := s.found(target)
	if !alive {
		to := min(b.GetStartPort()+249, b.GetEndPort())
		m.goes = append(m.goes, simGo{int(b.GetStartPort()), int(to), s.now, m.kind == simDrops && s.awake(m)})
		if m.kind == simDrops {
			for p := b.GetStartPort(); p <= to; p++ {
				m.tried[p] = true
			}
		}
		t.Tcp = &enrichv1.Attempts{Attempted: []*enrichv1.PortRange{{First: b.GetStartPort(), Last: to}}}
		return end(cutShort, func(r *enrichv1.Result) { r.BlockTriedTo = to }, t)
	}
	if m.kind == simTakesAll {
		t.Responded, t.Tcp = true, &enrichv1.Attempts{}
		return end(cutShort, func(r *enrichv1.Result) { r.BlockTakesEverything = true }, t)
	}
	hangsAt, sleepsAt, bannedAt := 1<<30, 1<<30, 1<<30
	if s.now.Before(s.restartedUntil) {
		sleepsAt = 0 // nothing gets through, whoever it is
	}
	if m.kind == simFragile || m.kind == simLate && s.now.Sub(s.start) > 12*day {
		hangsAt = 2000
	}
	if m.kind == simPhone && s.rnd.IntN(3) == 0 {
		sleepsAt = min(sleepsAt, s.rnd.IntN(9000))
	}
	if m.kind == simGuarded && s.rnd.IntN(3) == 0 {
		bannedAt = s.rnd.IntN(9000)
	}
	stopsAt, back := 1<<30, false // the worker
	if s.rnd.IntN(12) == 0 {
		stopsAt = s.rnd.IntN(9000)
	}
	covered, tried := uint32(0), 0
	attempted, closed := &contract.PortSet{}, &contract.PortSet{}
	for first := b.GetStartPort(); first <= b.GetEndPort(); first += 250 {
		last := min(first+249, b.GetEndPort())
		if tried += int(last - first + 1); tried >= min(hangsAt, sleepsAt, bannedAt) {
			t.StoppedAnswering = true
			switch {
			case tried >= hangsAt:
				m.hungAt = append(m.hungAt, s.now)
				if m.hungUntil = s.now.Add(time.Duration(12+s.rnd.IntN(60)) * time.Hour); s.rnd.IntN(3) == 0 {
					m.hungUntil = s.now.Add(10 * time.Minute) // it starts again by itself
				}
			case tried >= bannedAt:
				m.bannedUntil = s.now.Add(time.Duration(2+s.rnd.IntN(60)) * time.Hour)
			}
			break
		}
		if tried >= stopsAt {
			back = true
			for p := first; p < first+(last-first)/2; p++ { // these are on their way, and nobody hears of them
				m.tried[p] = true
			}
			break
		}
		for p := first; p <= last; p++ {
			m.tried[p] = true
			attempted.Add(uint16(p))
			if v := s.service(m, uint16(p)); v != nil {
				t.Services = append(t.Services, v)
			} else {
				closed.Add(uint16(p))
			}
		}
		covered = last
	}
	if covered > 0 {
		m.goes = append(m.goes, simGo{int(b.GetStartPort()), int(covered), s.now, true})
	}
	t.Responded, t.Tcp = covered > 0, &enrichv1.Attempts{Attempted: attempted.Ranges(), Closed: closed.Ranges()}
	outcome := complete
	if t.GetStoppedAnswering() {
		outcome = cutShort
	}
	if back {
		s.backs++
		outcome = cutShort
		if covered > 0 && s.holder(m.ip) == j.GetDeviceId() {
			m.kept = &simGo{from: int(b.GetNumber()), to: int(covered)}
		}
	}
	return end(outcome, func(r *enrichv1.Result) {
		r.BlockCoveredTo, r.Delivery = covered, 1
		r.GivenBack = back && r.GetOutcome() != more
	}, t)
}

// does is all that a worker sends for a job, and sometimes it's stopped in between.
func (s *simulation) does(o *simJob) (list []*contract.Result) {
	j := o.job
	answered := false
	s.by = []string{"w1", "w2"}[s.rnd.IntN(2)]
	if !j.GetBlock().GetOnly() {
		if s.rnd.IntN(30) == 0 {
			s.restarts++
			back, _ := s.scans(j, true)
			list = append(list, back...)
		}
		var phase []*contract.Result
		phase, answered = s.scans(j, false)
		if o.cancel && !o.late {
			phase[0].Outcome = cutShort
			return append(list, phase...)
		}
		list = append(list, phase...)
		s.ordinary++
		if ip, _ := contract.Addr(j.GetTargets()[0].GetIp()); answered && triesReadOnly(j) {
			if m := s.at(ip.String()); !s.now.Before(m.bannedUntil) {
				m.looked = j.GetDeviceId()
			}
		}
	}
	if j.GetBlock() != nil && !o.cancel {
		tries := s.tries(j, answered)
		list = append(list, tries...)
		if tries[len(tries)-1].GetGivenBack() || s.rnd.IntN(30) == 0 { // or the bus never heard that it was done
			s.restarts++
			if !j.GetBlock().GetOnly() && s.rnd.IntN(4) == 0 { // it's more than an hour later, so all of it is refused
				r := s.result(j, db.NewID(), 0, refused)
				r.Looks, r.Delivery = &enrichv1.Looks{}, 2
				return append(list, r)
			}
			if !j.GetBlock().GetOnly() {
				phase, _ := s.scans(j, false)
				phase[0].Delivery = 2
				list = append(list, phase...)
			}
			// Only the first delivery of a job has a block. The worker refuses it from then on.
			r := s.result(j, db.NewID(), 0, refused)
			r.Block, r.BlockNumber, r.Delivery = true, j.GetBlock().GetNumber(), 2
			list = append(list, r)
		}
	} else if o.cancel && j.GetBlock() != nil {
		r := s.result(j, db.NewID(), 0, cutShort)
		r.Block, r.BlockNumber = true, j.GetBlock().GetNumber()
		list = append(list, r)
	}
	return list
}

// swap changes addresses: one machine takes the address of another, which gets a new one.
func (s *simulation) swap(a, b *simMachine) {
	s.moves++
	old, fresh := a.ip, fmt.Sprintf("192.0.2.%d", 251+s.moves%4)
	if s.at(fresh) != nil {
		return
	}
	ids := map[*simMachine]string{a: s.holder(a.ip), b: s.holder(b.ip)}
	s.unbind("lan", b.ip)
	s.unbind("lan", old)
	a.kept, b.kept = nil, nil // what was tried at an address that isn't theirs any more may not count
	a.ip, b.ip = fresh, old
	for _, m := range []*simMachine{a, b} {
		s.has(m)
		s.exec(`UPDATE enrichment_schedule s SET due_at = CASE WHEN `+issued+` THEN s.due_at ELSE $2 END, reason = 'address_changed', asked_at = `+askedNow("$2")+` WHERE device_id = $1`, ids[m], s.now)
	}
}

func (s *simulation) holder(ip string) string {
	return s.one(`SELECT device_id FROM bindings WHERE ip = $1 AND closed_at IS NULL`, ip)
}

// merge has a device turn out to be another one that nobody has scanned, and returns what undoes that. It's what the API does for a person.
func (s *simulation) merge(m *simMachine) (undo func()) {
	s.t.Helper()
	from, into := identity.DeviceID(m.id), identity.DeviceID(m.id+"-now")
	s.device(string(into))
	// It's the same thing by its other network card, which isn't plugged in.
	s.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, $2)`, strings.Replace(m.mac, "02:00:5e:00", "02:00:5e:01", 1), string(into))
	update := func(f func(ctx context.Context, tx *inventory.Tx) error) {
		s.t.Helper()
		if err := s.r.store.Update(s.t.Context(), "acme", f); err != nil {
			s.t.Fatal(err)
		}
	}
	var rec *inventory.Record
	var past identity.Past
	var had identity.SplitOff
	mergedAt := s.now
	s.merges++
	update(func(ctx context.Context, tx *inventory.Tx) error {
		st, err := s.engine.LoadDevices(ctx, tx, "acme", into, from)
		if err != nil {
			return err
		}
		list, err := tx.Devices(ctx, "acme", nil, []identity.DeviceID{into, from})
		if err != nil {
			return err
		}
		if list[0].ID != into {
			list[0], list[1] = list[1], list[0]
		}
		past, had = list[0].Past(&list[1]), identity.SplitOff{}
		for _, m := range list[1].MACs {
			had.MACs = append(had.MACs, identity.OwnedMAC{MAC: m.MAC, Space: m.Space})
		}
		if rec, err = tx.Record(ctx, into, from); err != nil {
			return err
		}
		for _, b := range rec.Held {
			if b.Device == from && b.MAC.IsZero() && !slices.Contains(had.Addrs, b.Addr) {
				had.Addrs = append(had.Addrs, b.Addr)
			}
		}
		ch, err := s.engine.Merge(st, from, into, s.now)
		if err != nil {
			return err
		}
		return tx.Write(ctx, ch)
	})
	return func() {
		s.merges++
		update(func(ctx context.Context, tx *inventory.Tx) error {
			was := past
			was.Record = rec.Engine()
			st, err := s.engine.LoadUnmerge(ctx, tx, "acme", into, from, was.Record, mergedAt)
			if err != nil {
				return err
			}
			ch, err := s.engine.Unmerge(st, from, had, was, s.now)
			if err != nil {
				return err
			}
			return tx.Write(ctx, ch)
		})
	}
}

// audit goes through what counts as covered on each machine, block by block and for the last whole go and the one that's underway by itself, and
// compares that with what was really tried.
func (s *simulation) audit() {
	s.vouched = 0
	for _, m := range s.machines {
		id := s.holder(m.ip)
		have, err := loadCoverage(s.t.Context(), s.pool, "acme", "lan", id)
		if err != nil {
			s.t.Fatal(err)
		}
		for n, c := range have {
			first, last := profile.BlockBounds(n)
			check := func(what string, to int, from, until *time.Time, unchecked bool) {
				if from == nil || until == nil {
					s.complain("%s of block %d of %s has no time", what, n, id)
					return
				}
				switch all, unseen := m.went(int(first), to, *from, *until); {
				case !all:
					s.complain("%s of block %d of %s counts as tried up to %d between %v and %v, and wasn't", what, n, id, to, *from, *until)
				case unseen && !unchecked:
					s.complain("%s of block %d of %s counts as checked, and the machine wasn't there", what, n, id)
				case unseen:
					s.vouched++
				}
			}
			if c.to > 0 {
				check("this go", c.to, c.began, c.at, c.unchecked)
			}
			if c.full != nil {
				check("the last whole go", int(last), c.fullBegan, c.full, c.fullUnchecked)
			}
		}
	}
}

// simMix is how many of each kind there are in one network.
type simMix struct{ places, servers, phones, fragile, late, single, guarded, takesAll, drops, printers, controllers, neighbors int }

func (m simMix) all() int {
	return m.servers + m.phones + m.fragile + m.late + m.single + m.guarded + m.takesAll + m.drops + m.printers + m.controllers + m.neighbors
}

// simSum is what came of all machines of a kind.
type simSum struct{ n, ports, whole, off, hung, most int }

// simAsked is what the usual scans of some machines asked, and how many blocks they got.
type simAsked struct {
	n, jobs, ports, extra, goes, hung int
	days                              [31]int // the usual scans of each day
}

func (a *simAsked) add(m *simMachine) {
	for i, n := range m.days {
		a.days[i] += n
	}
	a.n, a.jobs, a.ports, a.extra, a.goes, a.hung = a.n+1, a.jobs+m.jobs, a.ports+m.asked, a.extra+m.extra, a.goes+len(m.goes), a.hung+len(m.hungAt)
}

func (a simAsked) String() string {
	return fmt.Sprintf("%d devices: %d usual scans of %d TCP ports, %d of those not today; %d goes of blocks, %d hangs; scans by day %v", a.n, a.jobs, a.ports, a.extra, a.goes, a.hung, a.days)
}

// simTotal is what came of all networks.
type simTotal struct {
	mu                                                         sync.Mutex
	kinds                                                      map[simKind]*simSum
	named, near, far                                           simAsked
	ordinary, blocks, restarts, cancels, moves, merges, stops  int
	backs                                                      int
	trueClosed, falseTold, falseQuiet, missing, stale, unfound int
	busyTold, busyQuiet, vouched                               int
}

// 200 devices for 30 days, through issue and apply themselves. The worker, the network and the people are made up, and do
// what they do in real life: things hang, sleep, move and are pulled out, and a security system has had enough.
//
// They're in four networks, each with two workers of its own, so that they can go on at the same time. The worker has too few places
// in three of them. In the last one it has more, a tenth of the devices hang, and one night the router in between is restarted. Usually there's
// only one network with 15 devices.
// PANOPTES_LOAD_BLOCKS=200 is for all of them, which takes some minutes: without -race, and with a Postgres of its own.
func TestIntegrationBlocksAMonth(t *testing.T) {
	t.Parallel()
	mixes, all := simMixes()
	total, devices := &simTotal{kinds: map[simKind]*simSum{}}, 0
	began := time.Now()
	t.Run("networks", func(t *testing.T) {
		for i, mix := range mixes {
			devices += mix.all()
			t.Run(fmt.Sprint(i+1), func(t *testing.T) {
				t.Parallel()
				simulate(t, uint64(i), mix, total, nil)
			})
		}
	})
	if all && devices != 200 {
		t.Fatalf("%d devices", devices)
	}
	t.Logf("%v: %d ordinary scans, %d blocks, %d restarts, %d blocks given back, %d cancels, %d moves, %d merges and undoings, %d networks stopped",
		time.Since(began).Round(time.Second), total.ordinary, total.blocks, total.restarts, total.backs, total.cancels, total.moves, total.merges, total.stops)
	t.Logf("closings: %d true, %d false that people heard of, %d false for a moment that nobody heard of; at the end %d missing, %d still there though closed, %d hidden not found yet",
		total.trueClosed, total.falseTold, total.falseQuiet, total.missing, total.stale, total.unfound)
	t.Logf("and port 502 of controllers, which refuse it while somebody else is connected: %d closings that people heard of, %d that nobody did", total.busyTold, total.busyQuiet)
	t.Logf("%d stretches at the end that only an eye vouches for, though the machine wasn't there; the page says that they're unchecked", total.vouched)
	for _, kind := range slices.Sorted(maps.Keys(total.kinds)) {
		k := total.kinds[kind]
		t.Logf("%-10s %3d devices, %5.1f%% of all ports, %3d with a whole round, %2d off, %2d hangs, %d at most for one", kind, k.n, 100*float64(k.ports)/float64(k.n)/65535, k.whole, k.off, k.hung, k.most)
	}
	if total.trueClosed == 0 || total.restarts == 0 || total.backs == 0 || total.moves == 0 || total.merges == 0 || all && (total.cancels == 0 || total.stops == 0) {
		t.Error("something didn't happen that was to be tried")
	}
	for _, kind := range []simKind{simFragile, simLate} {
		if k := total.kinds[kind]; k == nil || k.hung == 0 {
			t.Errorf("nothing of the kind %q hung", kind)
		}
	}
}

// simMixes returns the networks, and whether they're all there.
func simMixes() (mixes []simMix, all bool) {
	mixes = []simMix{
		{places: 3, servers: 16, phones: 9, fragile: 1, late: 2, single: 10, guarded: 3, takesAll: 1, drops: 1, printers: 2, controllers: 3, neighbors: 2},
		{places: 3, servers: 16, phones: 9, fragile: 2, late: 1, single: 10, guarded: 3, takesAll: 1, drops: 1, printers: 2, controllers: 2, neighbors: 3},
		{places: 3, servers: 16, phones: 9, fragile: 2, late: 1, single: 10, guarded: 2, takesAll: 1, drops: 1, printers: 3, controllers: 2, neighbors: 3},
		{places: 8, servers: 12, phones: 8, fragile: 5, late: 1, single: 10, guarded: 2, takesAll: 2, drops: 2, printers: 3, controllers: 3, neighbors: 2},
	}
	all = os.Getenv("PANOPTES_LOAD_BLOCKS") != ""
	if !all {
		mixes = []simMix{{places: 3, servers: 4, phones: 2, fragile: 1, late: 1, single: 1, guarded: 1, takesAll: 1, drops: 1, printers: 1, controllers: 1, neighbors: 1}}
	}
	return mixes, all
}

// Ten of the 200 are named, five each in two of the networks, and the 190 others aren't. In the other two, the setting names somebody who isn't
// there. Then the same month again without any names, to see how often everybody is scanned today.
func TestIntegrationBlocksAMonthOfTheTrial(t *testing.T) {
	t.Parallel()
	mixes, all := simMixes()
	var months [2]*simTotal
	for i := range months {
		months[i] = &simTotal{kinds: map[simKind]*simSum{}}
	}
	t.Run("networks", func(t *testing.T) {
		for i, mix := range mixes {
			trial := &simTrial{}
			if i < 2 { // three servers, one of which is merged for a while, a phone, and one that hangs
				trial.names = []int{0, 1, 2, mix.servers + mix.single, mix.servers + mix.single + mix.phones}
			}
			for k, c := range []*simTrial{trial, {today: true}} {
				if k == 1 && !all {
					break
				}
				t.Run(fmt.Sprint([]string{"trial ", "today "}[k], i+1), func(t *testing.T) {
					t.Parallel()
					simulate(t, uint64(i), mix, months[k], c)
				})
			}
		}
	})
	got, today := months[0], months[1]
	t.Logf("named, %v", got.named)
	t.Logf("in a range with one that's named, %v", got.near)
	t.Logf("elsewhere, %v", got.far)
	t.Logf("everybody, in a month without names, %v", today.far)
	t.Logf("closings: %d true, %d false that people heard of, and %d of port 502; today, it's %d, %d and %d", got.trueClosed, got.falseTold, got.busyTold, today.trueClosed, today.falseTold, today.busyTold)
	if got.named.goes == 0 {
		t.Error("nobody got a block")
	}
	if others := got.near.goes + got.far.goes; others > 0 || got.near.hung+got.far.hung > 0 || got.far.extra > 0 {
		t.Errorf("those that nobody named got %d goes of blocks, and %d ports more than today", others, got.far.extra)
	}
	if all && (got.named.n != 10 || got.near.n+got.far.n != 190) {
		t.Errorf("%d and %d devices", got.named.n, got.near.n+got.far.n)
	}
}

// simulate is a month in one network.
func simulate(t *testing.T, seed uint64, mix simMix, total *simTotal, trial *simTrial) {
	const every, days = 30 * time.Minute, 30
	places := mix.places
	const aDay, anHour = int(day / every), int(time.Hour / every)
	s := &simulation{world: blocksWorld(t, true), ctx: t.Context(), trial: trial, rnd: rand.New(rand.NewPCG(20261224, seed)), out: map[string]*simJob{}}
	s.start = s.now
	var err error
	if s.engine, err = identity.New(identity.Config{NewID: db.NewID}); err != nil {
		t.Fatal(err)
	}
	s.places("w1", places-1)
	s.exec(`UPDATE workers SET places = 1, checked_at = 'infinity', supports_blocks = true WHERE worker_id = 'w2'`)
	s.exec(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', 'w2', 'lan')`)
	s.exec(`INSERT INTO worker_keys (org_id, worker_id, nkey) VALUES ('acme', 'w2', 'U' || repeat('B', 55))`)
	s.exec(`UPDATE workers SET checked_at = 'infinity' WHERE worker_id = 'w1'`)
	s.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'r2', 'hq', 'lan', 'e1', 'attached', '198.51.100.0/24', 'eth1')`)
	s.add(mix.servers, simServer, "192.0.2", 22, 80)
	s.add(mix.single, simServer, "192.0.2", 443)
	s.add(mix.phones, simPhone, "192.0.2", 62078)
	s.add(mix.fragile, simFragile, "192.0.2", 80)
	s.add(mix.late, simLate, "192.0.2", 80)
	s.add(mix.guarded, simGuarded, "192.0.2", 22, 443)
	s.add(mix.takesAll, simTakesAll, "192.0.2", 80)
	s.add(mix.drops, simDrops, "192.0.2")
	s.add(mix.printers, simPrinter, "203.0.113", 80, 9100)
	s.add(mix.controllers, simController, "198.51.100", 80, 502)
	s.add(mix.neighbors, simNeighbor, "198.51.100", 22, 80)
	if trial != nil {
		var names []string
		if !trial.today {
			names = append(names, "nobody")
		}
		for _, i := range trial.names {
			s.machines[i].named = true
			names = append(names, s.machines[i].id)
		}
		s.ctx = ofThisVersion(t.Context(), names...)
		s.agreed(names...)
	}
	hidden := []uint16{11888, 15222, 19443, 22445, 26789, 31415, 35123, 38123, 41235, 44445, 48123, 52010, 55888, 59999, 63123}
	for i := range 4 {
		if n := int(seed)*4 + i; n < len(hidden) && i*3 < mix.servers+mix.single {
			s.machines[i*3].open[hidden[n]] = [2]time.Time{}
		}
	}
	for i := range 3 { // these really close
		if i*3+1 >= mix.servers {
			break
		}
		s.machines[i*3+1].open[80] = [2]time.Time{{}, s.start.Add(15*day + time.Duration(i)*7*time.Hour)}
	}
	// The only port of this one closes, so that it refuses everything from then on.
	only := s.machines[mix.servers]
	only.open[443] = [2]time.Time{{}, s.start.Add(4 * day)}
	delete(only.open, hidden[min(int(seed)*4+mix.servers/3, len(hidden)-1)])
	sleepers, plugs := mix.servers+mix.single, mix.servers+mix.single+mix.phones
	merged := []*simMachine{s.machines[2], s.machines[plugs]}

	began, spent := time.Now(), map[string]time.Duration{}
	lap := func(what string, do func()) {
		from := time.Now()
		do()
		spent[what] += time.Since(from)
	}
	for s.now = s.start; s.now.Before(s.start.Add(days * day)); s.step(every) {
		n := int(s.now.Sub(s.start) / every)
		// The eye hears everybody who isn't asleep or hung. What only it hears, it hears all the time.
		var heard []string
		for _, m := range s.machines {
			if s.awake(m) && (n%anHour == 0 || m.kind == simDrops) {
				heard = append(heard, m.ip)
			}
		}
		lap("eye", func() {
			s.exec(`WITH b AS (UPDATE bindings SET last_confirmed_alive = $1 WHERE closed_at IS NULL AND ip = ANY ($2::text[]::inet[]) RETURNING device_id)
				UPDATE devices d SET last_seen = $1 FROM b WHERE b.device_id = d.device_id`, s.now, heard)
		})

		// What was issued the last time is done by now, except for a few.
		var results [][]*contract.Result
		for _, id := range slices.Sorted(maps.Keys(s.out)) {
			o := s.out[id]
			if s.rnd.IntN(10) == 0 && s.now.Sub(o.issued) < 2*time.Hour {
				continue
			}
			results = append(results, s.does(o))
			delete(s.out, id)
		}
		var wg sync.WaitGroup
		errs := make([]error, len(results))
		for i, list := range results {
			wg.Go(func() {
				for _, res := range list {
					if err := contract.CheckResult(res.Result); err != nil {
						errs[i] = err
						return
					}
					if err := s.r.apply(s.ctx, res, s.now); err != nil {
						errs[i] = err
						return
					}
				}
			})
		}
		lap("apply", wg.Wait)
		if err := errors.Join(errs...); err != nil {
			t.Fatal(err)
		}
		if n%(4*anHour) == 1 || n%aDay == 3 {
			lap("clean", s.clean)
		}

		if n%aDay == 0 {
			lap("analyze", func() { s.exec(`ANALYZE`) })
			if n/aDay%10 == 0 {
				t.Logf("day %d after %v: %v", n/aDay, time.Since(began).Round(time.Second), spent)
			}
		}
		if n%aDay == aDay/2 {
			s.swap(s.machines[s.rnd.IntN(sleepers)], s.machines[sleepers+s.rnd.IntN(mix.phones)])
		}
		if s.now.Equal(s.start.Add(10 * day)) { // the worker is shut out everywhere for more than a day
			for _, m := range s.machines {
				m.bannedUntil = s.now.Add(30 * time.Hour)
			}
		}
		if mix.places > 3 && s.now.Equal(s.start.Add(8*day)) {
			s.restartedUntil = s.now.Add(3 * every)
		}
		for i, m := range merged {
			switch n {
			case (6 + i) * aDay:
				m.undo, m.kept = s.merge(m), nil
			case (11 + i) * aDay:
				m.undo()
				m.kept = nil
			}
		}
		if n%(5*aDay) == 5*aDay-1 {
			s.audit()
		}
		if n%200 == 199 { // somebody wants every port of one now
			_ = s.everyPort(s.holder(s.machines[s.rnd.IntN(plugs)].ip))
		}

		var jobs []*enrichv1.Job
		lap("issue", func() { jobs = s.issue() })
		for _, j := range jobs {
			for _, o := range s.out {
				if o.job.GetDeviceId() == j.GetDeviceId() {
					s.complain("two jobs at once for %s", j.GetDeviceId())
				}
			}
			s.out[j.GetJobId()] = &simJob{job: j, issued: s.now}
			if ip, _ := contract.Addr(j.GetTargets()[0].GetIp()); j.GetBlock() != nil {
				if m := s.at(ip.String()); m != nil && m.kept != nil && m.kept.from == int(j.GetBlock().GetNumber()) {
					if start := int(j.GetBlock().GetStartPort()); start <= m.kept.to {
						s.complain("block %d of %s was given back at port %d, and begins at %d again", m.kept.from, m.id, m.kept.to, start)
					}
					m.kept = nil
				}
			}
			if trial != nil {
				s.likeToday(j)
			}
		}
		if len(s.out) > places {
			s.complain("%d jobs for %d places", len(s.out), places)
		}
		for _, id := range slices.Sorted(maps.Keys(s.out)) {
			if o := s.out[id]; s.rnd.IntN(150) == 0 && !o.cancel {
				o.cancel, o.late = s.cancel(identity.DeviceID(o.job.GetDeviceId())), s.rnd.IntN(2) == 0
				s.cancels++
			}
		}
	}
	took := time.Since(began)

	// Which of the closings that people heard of weren't true.
	s.tellClosings()
	rows, _ := s.pool.Query(t.Context(), `SELECT h.device_id, h.port, h.ended_at, host(h.ip) FROM active_service_history h WHERE h.end_reason = 'closed' ORDER BY 3, 1, 2`)
	falseTold, falseQuiet, trueClosed, busyTold, busyQuiet := 0, 0, 0, 0, 0
	type closing struct {
		ip   string
		port int
		at   int64
	}
	heardOf := map[closing]bool{}
	for _, ev := range s.allToldOf("service.closed") {
		c := ev.GetServiceClosed()
		ip, _ := contract.Addr(c.GetIp())
		heardOf[closing{ip.String(), int(c.GetPort()), ev.GetOccurredAt().AsTime().Unix()}] = true
	}
	machines := map[string]*simMachine{}
	for _, m := range s.machines {
		machines[m.id], machines[m.id+"-now"] = m, m
	}
	for rows.Next() {
		var id string
		var port int
		var at time.Time
		var ip string
		if err := rows.Scan(&id, &port, &at, &ip); err != nil {
			t.Fatal(err)
		}
		m, told := machines[id], heardOf[closing{ip, port, at.Unix()}]
		switch {
		case !m.isOpen(uint16(port), at):
			trueClosed++
		case m.kind == simController && port == 502 && told:
			busyTold++
		case m.kind == simController && port == 502:
			busyQuiet++
		case told:
			falseTold++
			if trial != nil && trial.today {
				continue // that's how it is without the switch, if a worker is shut out
			}
			s.complain("people heard that port %d of %s closed at %v, and it was open", port, id, at)
		default:
			falseQuiet++
		}
	}
	// What's missing at the end, though it's open, and what's there, though it isn't.
	missing, stale, unfound := 0, 0, 0
	for _, m := range s.machines {
		for port := range m.open {
			there := s.one(`SELECT count(*) FROM active_services WHERE port = $1 AND host(ip) = $2`, port, m.ip) != "0"
			switch open := m.isOpen(port, s.now); {
			case open && !there && m.kind == simServer && m.tried[port]:
				missing++
				s.complain("port %d of %s is open, and not in the inventory", port, m.id)
			case open && !there && m.kind == simServer:
				unfound++
			case !open && there:
				stale++
			}
		}
	}

	s.audit()
	total.mu.Lock()
	defer total.mu.Unlock()
	// Coverage has to be true, and the ones that hang have to be left alone.
	for _, m := range s.machines {
		k := total.kinds[m.kind]
		if k == nil {
			k = &simSum{}
			total.kinds[m.kind] = k
		}
		if trial != nil {
			who := &total.far
			switch {
			case m.named:
				who = &total.named
			case strings.HasPrefix(m.ip, "192.0.2.") && len(trial.names) > 0:
				who = &total.near
			}
			who.add(m)
		}
		id := s.holder(m.ip)
		st := s.progress(id)
		k.n++
		k.ports += st.TriedPorts
		k.hung += len(m.hungAt)
		k.most = max(k.most, len(m.hungAt))
		if st.Complete {
			k.whole++
		} else if m.kind == simServer && m != only && (trial == nil || m.named) {
			s.complain("%s hasn't had a whole round: %d ports, %q", m.id, st.TriedPorts, st.WhyNot)
		}
		if st.WhyNot == BlockWhyHarmSuspected {
			k.off++
		}
		if len(m.hungAt) > 3 {
			s.complain("%s hung %d times: %v", m.id, len(m.hungAt), m.hungAt)
		}
	}
	stops := 0
	if err := s.pool.QueryRow(t.Context(), `SELECT count(*) FROM block_stops`).Scan(&stops); err != nil {
		t.Fatal(err)
	}
	t.Logf("%v: %v", took.Round(time.Second), spent)
	total.ordinary, total.blocks, total.restarts, total.cancels = total.ordinary+s.ordinary, total.blocks+s.blocks, total.restarts+s.restarts, total.cancels+s.cancels
	total.backs += s.backs
	total.moves, total.merges, total.stops = total.moves+s.moves, total.merges+s.merges, total.stops+stops
	total.trueClosed, total.falseTold, total.falseQuiet = total.trueClosed+trueClosed, total.falseTold+falseTold, total.falseQuiet+falseQuiet
	total.busyTold, total.busyQuiet, total.vouched = total.busyTold+busyTold, total.busyQuiet+busyQuiet, total.vouched+s.vouched
	total.missing, total.stale, total.unfound = total.missing+missing, total.stale+stale, total.unfound+unfound
	for _, w := range s.wrong {
		t.Error(w)
	}
}

// allToldOf returns all events of a type.
func (w *world) allToldOf(typ string) (list []*eventsv1.Event) {
	w.t.Helper()
	rows, _ := w.pool.Query(w.t.Context(), `SELECT event FROM events WHERE type = $1`, typ)
	var b []byte
	if _, err := pgx.ForEachRow(rows, []any{&b}, func() error {
		ev := &eventsv1.Event{}
		list = append(list, ev)
		return proto.Unmarshal(b, ev)
	}); err != nil {
		w.t.Fatal(err)
	}
	return list
}
