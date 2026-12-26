package snmp

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Reading can be too much for a switch: its tables take ever longer, or its CPU has nothing left for what it's there for. Then the eye
// reads less there, and finds back by itself. All others go on, and what the switch is goes on being read, so nobody takes it for gone.
const (
	// A table that takes longer than this is too much, if the switch is slow to answer. A large one that answers fast may take its time.
	// The first time after a start, it's twice that. So it is each time that a table was too slow, up to maxRun: from then on it's as if nobody
	// looked at the time, and a slow table arrives in the end. The pauses of a gentle reading don't count.
	tableTime     = 45 * time.Second
	interfaceTime = 90 * time.Second
	// slowAnswer is what an answer takes on average on a switch that's slow, going by at least enoughAnswers.
	slowAnswer    = 250 * time.Millisecond
	enoughAnswers = 20

	// Reading is what makes a CPU busy if it's raisedBy points more than right before the table, and more than its limit. Whatever it was
	// before, there's an end at fullLoad. All of these are averages of the last minute, so they lag: nobody looks before firstLookAt, and
	// a table that's through by then is only judged by how long the answers took. From then on, it's every lookEvery.
	mostLoad    = 70
	carefulLoad = 50
	raisedBy    = 15
	fullLoad    = 95
	firstLookAt = 30 * time.Second
	lookEvery   = 15 * time.Second
	// For the same reason, the last table is still in the value before the next one. So the lowest one of roundFor counts as that.
	roundFor = 5 * time.Minute
	// lookAfter is when the CPU is looked at once more after a table was cut off. If it hasn't lost half of what it had gained by then,
	// although nobody reads, it was something else, and that counts against nobody.
	lookAfter = 90 * time.Second
	// A switch that's busier than it usually is before a table gets that one at the next round, but it isn't put off more often than this.
	// What's usual counts from usualAfter looks on. A CPU that's always at senseless or more says nothing.
	maxPutOff  = 2
	usualAfter = 3
	senseless  = 90
	// Reading gently is a pause after each answer, for as long as that took, within these bounds. Fewer rows at once would only take longer.
	// If the CPU gets too busy all the same, it's twice as long each time, up to longerPauses times. So a long table gets through in the end.
	leastGentle  = 50 * time.Millisecond
	mostGentle   = time.Second
	longerPauses = 3
	// The pauses of a run are longer until they've taken maxRun together, or longPauses if they're four or eight times as long. After that,
	// they're as long as the answers again, and never none.
	longPauses = time.Hour
	// justStarted is how long a switch has enough to do with itself after a start, or when another member of a stack took over. Nothing
	// counts against it then.
	justStarted = 10 * time.Minute
	// forNothing is how often in a row a table is cut off, and that counts against nobody. Then it's read to its end for a day, with pauses.
	forNothing = 2
	// afterCut is the least time until a table is tried again that was too much.
	afterCut = 10 * time.Minute

	// strikesOut is how often in a row a table has to be too much to wait: firstHold, and if it was the CPU, twice as long each time. After goodAgain
	// runs that went well, that's forgiven. If it's too much again within a day of that, it's read gently for a day, then two, and so on.
	strikesOut = 2
	goodAgain  = 3
	mostAgain  = 4 // times twice as long
	// slowFor is how long the file remembers that a table takes its time. Otherwise it would have to find that out again after a restart.
	slowFor = 30 * 24 * time.Hour
	// inPause is how often what the switch is is read while nothing else is.
	inPause = 10 * time.Minute

	// If tooMany switches get busy within together, it may be the eye. It begins no table for calmFor, and then reads the tables of one
	// switch at a time for oneByOne.
	tooMany  = 3
	together = 10 * time.Minute
	calmFor  = 10 * time.Minute
	oneByOne = time.Hour
	askAgain = 2 * time.Second // whose turn it is
)

// oldEXOS is the first version that isn't taken for an old one.
var oldEXOS = exosVersion{30}

// Where a device says how busy it is: averages of the last minute, by slot, member or processor. They're single values that are asked for
// by name, so nothing is walked. Those that a device doesn't have aren't asked for again.
//
// EXOS also has a value for the whole switch. That's a momentary one, and can be 50 on a switch that's idle.
var (
	extremeLoad = numbered("1.3.6.1.4.1.1916.1.32.1.4.1.8", 1, 14)
	ciscoLoad   = append(numbered("1.3.6.1.4.1.9.9.109.1.1.1.1.7", 1, 8), oid.MustParse("1.3.6.1.4.1.9.2.1.57.0"))
	// The processors of HOST-RESOURCES-MIB. Net-SNMP numbers them from 196608 on.
	hostLoad = append(numbered("1.3.6.1.2.1.25.3.3.1.2", 1, 4), numbered("1.3.6.1.2.1.25.3.3.1.2", 196608, 4)...)
)

func numbered(column string, first uint32, n int) (out []oid.OID) {
	under := oid.MustParse(column)
	for i := range n {
		out = append(out, under.Append(first+uint32(i))) //nolint:gosec // a few
	}
	return out
}

func isTable(m envelopev1.Method) bool { return m != envelopev1.Method_METHOD_SNMP_SYSTEM }

// loads are how busy the slots of a device are, by what they were asked for.
type loads map[string]float64

// glance is one look at that.
type glance struct {
	at    time.Time
	loads loads
	up    uint64 // the device's uptime then, in hundredths of a second, or 0
}

// meter is how busy a device is. It belongs to the device's goroutine.
type meter struct {
	have   []oid.OID // what it has answered to, once that's known
	since  time.Time // when that was found out
	up     uint64    // the device's uptime at the last look
	nones  int       // how often in a row it has said that it has none of them
	none   time.Time // since when that's clear
	recent []glance
	usual  loads
	looks  int
	// always is whether it's busy whether or not anybody reads. d.mu guards it, because people hear of it.
	always bool
	// momentary is whether its values aren't averages. Then a single one says little.
	momentary bool
}

// load asks how busy the device is, with a single GET. It returns false if that isn't known now: the device may not say at all, or not
// answer, or not have an average yet. An error is about the whole device, such as a login that's refused. Then nothing else may be asked
// either, or it would be refused twice.
func (s *session) load(ctx context.Context, m *meter, back place) (l glance, ok bool, err error) {
	if !m.none.IsZero() && time.Since(m.none) < relearn {
		return glance{}, false, nil
	}
	m.momentary = s.limits.enterprise == penMikroTik
	names := m.have
	all := len(names) == 0 || time.Since(m.since) >= relearn // a stack can have got another member
	if all {
		switch s.limits.enterprise {
		case penExtreme:
			names = extremeLoad
		case penCisco:
			names = ciscoLoad
		default:
			names = hostLoad
		}
	}
	tries, watching := s.tries, s.strain
	s.tries, s.strain = 1, nil
	s.enter(place{})
	defer func() {
		s.tries, s.strain = tries, watching
		s.enter(back)
	}()
	vars, err := s.get(ctx, append([]oid.OID{sysUpTime}, names...)...)
	if f := (*failure)(nil); errors.As(err, &f) && f.wholeDevice {
		return glance{}, false, err
	}
	if silent(err) && !s.answered {
		s.unheard++
	}
	if err != nil {
		return glance{}, false, nil // that's just when it may be in trouble, so it's asked again at the next table
	}
	l = glance{at: time.Now(), loads: loads{}}
	l.up, _ = vars[0].value.uint64()
	again := l.up < m.up || l.up > 0 && l.up < uint64(justStarted/tick) // its members come back one by one
	m.up = l.up
	var have []oid.OID
	for i, v := range vars[1:] {
		if v.value.missing() {
			continue
		}
		have = append(have, names[i])
		if n, is := v.value.percent(); is { // or it's "n/a", which it is right after a start
			l.loads[names[i].String()] = n
		}
	}
	if len(have) == 0 {
		// One that has just answered to some of them may have lost a member.
		if m.nones++; m.nones >= 2 {
			m.none, m.nones = time.Now(), 0
		}
		m.have = nil
		return glance{}, false, nil
	}
	m.nones, m.none = 0, time.Time{}
	if all { // one that's missing later can come back
		m.have, m.since = have, l.at
	}
	if again {
		m.have = nil
	}
	return l, len(l.loads) > 0, nil
}

// percent is a number from 0 to 100, or a text with one, such as "7.3".
func (v value) percent() (float64, bool) {
	if n, ok := v.uint64(); ok {
		return float64(n), n <= 100
	}
	text, ok := v.text()
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(text), "%")), 64)
	return n, err == nil && n >= 0 && n <= 100
}

// before is how busy each slot was when nobody read, as far as that's known: the lowest of the last few minutes.
func (m *meter) before(now glance) loads {
	m.recent = append(slices.DeleteFunc(m.recent, func(l glance) bool { return now.at.Sub(l.at) > roundFor }), now)
	out := loads{}
	for slot, n := range now.loads {
		for _, l := range m.recent {
			if was, ok := l.loads[slot]; ok {
				n = min(n, was)
			}
		}
		out[slot] = n
	}
	return out
}

// learn has the meter know what's usual.
func (m *meter) learn(l loads) {
	if m.looks++; m.usual == nil {
		m.usual = loads{}
	}
	for slot, n := range l {
		if was, ok := m.usual[slot]; ok {
			m.usual[slot] = was + (n-was)/5
		} else {
			m.usual[slot] = n
		}
	}
	most := 0.0
	for slot := range l {
		most = max(most, m.usual[slot])
	}
	// What people hear shouldn't change with each round, so it takes less to stay busy.
	m.always = m.looks >= usualAfter && (most >= carefulLoad || m.always && most >= carefulLoad-raisedBy)
}

// alwaysBusy is what people hear about a device whose CPU is, whoever reads. It has no numbers, which would change all the time.
const alwaysBusy = "its CPU is always busy, so it's read gently"

// strain watches what a run does to its device. It belongs to the run.
type strain struct {
	what   string // what's read, for people
	most   time.Duration
	limit  float64
	before loads
	up     uint64 // the uptime before
	says   bool   // whether the device says how busy it is
	meter  *meter
	looked time.Time
	// gentle has it asked with pauses, longer is how often those were doubled, and paused is how long all of them took.
	gentle bool
	longer int
	paused time.Duration

	answers int
	took    time.Duration // all of them together, each from the first time that it was asked for
	last    time.Duration
	silence int // how many requests in a row got no answer, at most

	high map[string]bool // the slots that were too busy at the last look
	cut  *failure        // why the run was cut off
	slot string          // because of whose CPU, or "" if it was the time
	load float64         // how busy that was
	// toEnd is whether it isn't cut off, whatever it does to the device. See forNothing.
	toEnd bool
}

// pause is how long the device is left alone before the next request, if it's asked gently.
func (t *strain) pause() time.Duration {
	most := maxRun
	if t.longer >= 2 {
		most = longPauses
	}
	pause := min(max(t.last, leastGentle), mostGentle)
	if t.paused < most {
		pause <<= t.longer
	}
	return pause
}

// ease makes a pause before the next request. That's none of the time that the run may take.
func (r *reading) ease() {
	t := r.session.strain
	if t == nil || !t.gentle || t.answers == 0 {
		return
	}
	began := time.Now()
	timer := time.NewTimer(t.pause())
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-r.ctx.Done():
	}
	took := time.Since(began)
	t.paused += took
	r.session.rested(took)
}

// tooMuch is why a run doesn't go on, or nil. It's asked between two requests.
func (r *reading) tooMuch() error {
	t := r.session.strain
	if t == nil || t.toEnd {
		return nil
	}
	if t.cut != nil {
		return t.cut
	}
	took := time.Since(r.session.began) - r.session.waited - r.session.paused
	if t.says && took+t.paused+r.session.paused >= firstLookAt && time.Since(t.looked) >= lookEvery {
		t.looked = time.Now()
		now, ok, err := r.session.load(r.ctx, t.meter, r.place)
		if err != nil {
			r.stopped = err
			return err
		}
		if ok {
			if slot, n := t.raised(now.loads); slot != "" {
				t.slot, t.load = slot, n
				t.cut = cutOff(fmt.Sprintf("its CPU went from %.0f to %.0f %% while %s was read", t.before[slot], n, t.what))
				if now.up > 0 && now.up < t.up {
					t.silence = maxSilence // it has started anew
				}
				return t.cut
			}
		}
	}
	if t.most < maxRun && took > t.most && t.answers >= enoughAnswers && t.took/time.Duration(t.answers) > slowAnswer {
		t.cut = cutOff(fmt.Sprintf("%s took longer than %v, and each answer %v", t.what, t.most, (t.took / time.Duration(t.answers)).Round(10*time.Millisecond)))
		return t.cut
	}
	return nil
}

// raised returns the slot that has got busy since before, with how busy it is. Each is compared with itself. A momentary value has to be too
// high at two looks in a row, unless nothing is left.
func (t *strain) raised(now loads) (slot string, load float64) {
	high := map[string]bool{}
	for s, n := range now {
		was, known := t.before[s]
		if high[s] = known && (n > t.limit && n > was+raisedBy || n >= fullLoad && was < fullLoad); !high[s] {
			continue
		}
		if n > load && (!t.meter.momentary || t.high[s] || n >= fullLoad) {
			slot, load = s, n
		}
	}
	t.high = high
	return slot, load
}

// maxSilence is how many answers in a row a switch can owe before it wasn't there for a while. Then it may have got another master, or have
// started anew, and what's different after that has nothing to do with being read.
const maxSilence = 3

// cutHere is how it begins if the eye has stopped a run because it was too much for the device.
const cutHere = "The eye stopped reading this, because it was too much: "

func cutOff(why string) *failure {
	return &failure{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, msg: cutHere + why}
}

func isCut(e *envelopev1.SnapshotError) bool { return strings.HasPrefix(e.GetMessage(), cutHere) }

// ReadLess is how it begins if a device is read less because reading was too much for it.
const ReadLess = "Read less for now: "

var readsWhat = map[envelopev1.Method]string{
	envelopev1.Method_METHOD_SNMP_INTERFACES: "its list of ports", envelopev1.Method_METHOD_SNMP_ADDRESSES: "its list of addresses",
	envelopev1.Method_METHOD_SNMP_LLDP: "its list of neighbors", envelopev1.Method_METHOD_SNMP_CDP: "its list of neighbors", envelopev1.Method_METHOD_SNMP_EDP: "its list of neighbors",
	envelopev1.Method_METHOD_SNMP_FDB: "its MAC table", envelopev1.Method_METHOD_SNMP_NEIGHBORS: "its ARP table",
}

// lookBefore gets ready to see what a run does to the device. It returns false if this is a bad moment for the device, and the table comes at
// the next round. An error is why the device can't be read at all.
func (d *polled) lookBefore(ctx context.Context, s *session, m envelopev1.Method) (may bool, err error) {
	s.strain = nil
	if !isTable(m) || d.device.FirstLook || d.poller.opts.unwatched {
		return true, nil
	}
	t := &strain{what: readsWhat[m], most: tableTime, limit: mostLoad, meter: &d.meter, looked: time.Now()}
	if m == envelopev1.Method_METHOD_SNMP_INTERFACES || m == envelopev1.Method_METHOD_SNMP_ADDRESSES {
		t.most = interfaceTime
	}
	now, says, err := s.load(ctx, t.meter, place{})
	if err != nil {
		return false, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	j := d.jobs[m]
	if j.fresh {
		t.most *= 2
	}
	if d.careful() {
		t.limit = carefulLoad
	}
	if says && now.up > 0 && now.up < uint64(justStarted/tick) {
		d.started = now.at.Add(-time.Duration(now.up) * tick) //nolint:gosec // a few minutes
	}
	before := d.poller.holds.of(d.device.ID, m)
	t.most = min(t.most<<min(before.Slow, 10), maxRun)
	t.gentle, t.longer = before.gentle(), min(max(before.Hot-1, 0), longerPauses)
	if time.Since(j.nothingAt) >= relearn {
		j.nothing = 0
	}
	t.toEnd = j.nothing >= forNothing
	t.gentle = t.gentle || t.toEnd
	s.strain = t
	if !says {
		t.meter.always = t.meter.always && t.meter.none.IsZero()
		t.gentle = t.gentle || t.meter.always
		return true, nil
	}
	t.says, t.up, t.before = true, now.up, t.meter.before(now)
	known, usual := t.meter.looks >= usualAfter, maps.Clone(t.meter.usual)
	t.meter.learn(t.before)
	busy, unusual := false, false
	for slot, n := range t.before {
		busy = busy || n >= carefulLoad
		was, usually := usual[slot]
		if usually = usually && known; usually && was >= senseless {
			delete(t.before, slot) // it always is, so that's no sign of anything
			continue
		}
		unusual = unusual || n >= t.limit && usually && n > was+raisedBy || n >= fullLoad
	}
	t.gentle = t.gentle || busy || t.meter.always
	if !unusual || j.putOff >= maxPutOff || d.hurries(j) {
		j.putOff = 0
		return true, nil
	}
	j.putOff++
	j.since, j.again = time.Time{}, false
	j.due = time.Now().Add(d.interval(m))
	return false, nil
}

// hurries is whether a table comes before all that waits, because somebody wants it now. If they want everything that the eye reads, and it
// may be the eye that's too much, that waits like the rest. d.mu is held.
func (d *polled) hurries(j *job) bool {
	return j.insisted && (!j.forAll || !d.poller.load.takesTurns())
}

// careful is whether a device gets the lower limit: one with an old EXOS, one that routes, and one that doesn't say what it is.
// d.mu is held.
func (d *polled) careful() bool {
	l := d.limits
	return len(d.subnets) > 1 || l == nil || !l.enterpriseSet || l.enterprise == 0 || l.enterprise == penExtreme && (len(l.exos) == 0 || l.exos.before(oldEXOS))
}

// aftermath is a table that was cut off because of the CPU, until it's clear whether that was from reading.
type aftermath struct {
	method envelopev1.Method
	strain *strain
	at     time.Time // when to look again
}

// strained is after a run that was cut off. It returns until when the table waits.
func (d *polled) strained(m envelopev1.Method, s *session) time.Time {
	t, now := s.strain, time.Now()
	d.poller.holds.end(d.device.ID, m, brokeOff)
	d.mu.Lock()
	if t.slot != "" { // nothing that somebody wanted goes on over it
		for _, j := range d.jobs {
			j.insisted, j.forAll = false, false
		}
	}
	unfair := t.silence >= maxSilence || now.Sub(d.started) < justStarted
	if unfair {
		d.jobs[m].cutForNothing()
	} else if t.slot != "" {
		d.after = &aftermath{method: m, strain: t, at: now.Add(lookAfter)}
		d.pause = latest(d.pause, d.after.at.Add(time.Second)) // nobody reads until then
	}
	waits := d.after != nil
	d.mu.Unlock()
	if unfair || waits {
		return now.Add(afterCut)
	}
	return d.strike(m, t)
}

// cutForNothing notes that a table was cut off, and that this counts against nobody.
func (j *job) cutForNothing() {
	if j != nil {
		j.nothing, j.nothingAt = j.nothing+1, time.Now()
	}
}

// lookAgainDue is whether it's time to see what became of the CPU after a table was cut off.
func (d *polled) lookAgainDue() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.after != nil && !time.Now().Before(d.after.at) && !time.Now().Before(d.retry)
}

func (d *polled) forgetAfter() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.after = nil
}

// lookAfter looks whether the CPU has calmed down since nobody reads. Only then it was from reading. It returns false if the device can't
// be read at all.
func (d *polled) lookAfter(ctx context.Context, s *session) bool {
	d.mu.Lock()
	a := d.after
	d.after = nil
	d.mu.Unlock()
	somethingElse := func() bool {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.jobs[a.method].cutForNothing()
		return true
	}
	if time.Since(a.at) > roundFor {
		return somethingElse() // it couldn't be asked in time, and what its CPU does now says nothing about that table
	}
	now, ok, err := s.load(ctx, a.strain.meter, place{})
	if err != nil {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.failed(err, time.Now())
		return false
	}
	half := (a.strain.before[a.strain.slot] + a.strain.load) / 2
	if n, still := now.loads[a.strain.slot]; !ok || !still || n > half || now.up > 0 && now.up < a.strain.up {
		return somethingElse() // it's busy all the same, or it isn't what it was before
	}
	d.wait(a.method, d.strike(a.method, a.strain))
	return true
}

// strike counts a table against the device, and returns until when it waits.
func (d *polled) strike(m envelopev1.Method, t *strain) time.Time {
	until, strikes, first := d.poller.holds.strained(d.device.ID, m, strings.TrimPrefix(t.cut.msg, cutHere), t.slot != "")
	if first { // one that's often in trouble says nothing about the eye
		if calm := d.poller.load.tooBusy(d.device.ID); !calm.IsZero() {
			d.poller.holds.calmDown(calm)
		}
	}
	if strikes < strikesOut {
		return until
	}
	// If that was the CPU, or it isn't about one table any more, all of them wait.
	if t.slot != "" || d.poller.holds.waiting(d.device.ID) >= 2 {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.pause = latest(d.pause, until)
		if j, at := d.jobs[envelopev1.Method_METHOD_SNMP_SYSTEM], time.Now().Add(inPause); j != nil && at.Before(j.due) {
			j.due = at
		}
	}
	return until
}

// mayBegin is whether a table may be read now. If the devices are read one at a time, it may have to wait for the others. What a device is
// doesn't, and neither does what somebody wants now.
func (d *polled) mayBegin(m envelopev1.Method) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if j := d.jobs[m]; !isTable(m) || j == nil || d.hurries(j) || d.device.FirstLook || d.poller.load.mine(d) {
		return true
	}
	d.later = time.Now().Add(askAgain)
	return false
}

// shared is what the poller knows of all devices together.
type shared struct {
	mu   sync.Mutex
	busy map[string]time.Time // when reading made each of them busy
	calm time.Time            // no table begins before
	// reading is the only device whose tables are read, while it's one at a time.
	reading *polled
}

// tooBusy notes that reading has made a device busy. If that's one too many, it returns until when no table begins.
func (l *shared) tooBusy(device string) (calm time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	for id, at := range l.busy {
		if now.Sub(at) >= together {
			delete(l.busy, id)
		}
	}
	l.busy[device] = now
	if len(l.busy) >= tooMany {
		l.calm = now.Add(calmFor)
		clear(l.busy)
		return l.calm
	}
	return time.Time{}
}

// takesTurns is whether no table begins now, or only those of one device at a time.
func (l *shared) takesTurns() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return !l.calm.IsZero() && time.Since(l.calm) < oneByOne
}

func (l *shared) calmUntil() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.calm
}

// mine is whether it's a device's turn, or nobody has to take turns. The turn is over with done.
func (l *shared) mine(d *polled) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.calm.IsZero() || time.Since(l.calm) >= oneByOne {
		return true
	}
	if l.reading == nil {
		l.reading = d
	}
	return l.reading == d
}

func (l *shared) done(d *polled) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.reading == d {
		l.reading = nil
	}
}

// strained notes that a run was cut off because it was too much for the device, and returns until when it waits, how often in a row that
// was, and whether it's the first time in a day that the device got busy.
func (h *holds) strained(device string, m envelopev1.Method, why string, busy bool) (until time.Time, strikes int, first bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	key := holdKey(device, m)
	run := h.runs[key]
	if run == nil {
		run = &hold{}
		h.runs[key] = run
	}
	now := time.Now()
	first = busy
	for key, was := range h.runs {
		if strings.HasPrefix(key, device+" ") && was.Hot > 0 && now.Sub(latest(was.At, was.Forgiven)) < maxHold {
			first = false
		}
	}
	if busy {
		run.Hot++
	} else {
		run.Slow++
	}
	if !run.Forgiven.IsZero() && now.Sub(run.Forgiven) < maxHold {
		// It only goes well as long as it's read gently.
		run.Mild = now.Add(maxHold << min(run.Again, mostAgain))
		run.Again++
	}
	run.Strikes++
	run.Good, run.Reading, run.At, run.Why, run.Busy, run.Forgiven = 0, false, now, why, busy, time.Time{}
	if run.Until = run.At.Add(afterCut); run.Strikes >= strikesOut {
		run.Until = run.At.Add(firstHold)
		if busy {
			run.Until = run.At.Add(min(firstHold<<min(run.Strikes-strikesOut, 10), maxHold))
		}
	}
	h.save()
	return run.Until, run.Strikes, first
}

// gentle is whether a table is read with pauses.
func (h hold) gentle() bool { return h.Strikes > 0 || time.Now().Before(h.Mild) }

// calmKey is where the file has until when no table begins. No device's key is like it, because those have a space in them.
const calmKey = "calm"

func (h *holds) calmDown(until time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.runs[calmKey] = &hold{At: time.Now(), Until: until}
	h.save()
}

// lately is what the poller has to know of all devices together, after the eye has started: until when no table begins, or has begun, and
// which devices got busy since that was clear.
func (h *holds) lately() (calm time.Time, busy map[string]time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var last time.Time
	if run := h.runs[calmKey]; run != nil {
		calm, last = run.Until, run.At
	}
	busy = map[string]time.Time{}
	for key, run := range h.runs {
		if device, _, is := strings.Cut(key, " "); is && run.Busy && run.Strikes == 1 && run.Again == 0 && run.At.After(last) && time.Since(run.At) < together {
			busy[device] = run.At
		}
	}
	return calm, busy
}

// waiting is how many tables of a device wait because they were too much for it.
func (h *holds) waiting(device string) (n int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for key, run := range h.runs {
		if strings.HasPrefix(key, device+" ") && run.Strikes >= strikesOut && run.Until.After(time.Now()) {
			n++
		}
	}
	return n
}

// paused is until when all tables of a device wait, for the time after a restart of the eye.
func (h *holds) paused(device string) (until time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	busy := false
	for key, run := range h.runs {
		if strings.HasPrefix(key, device+" ") && run.Strikes >= strikesOut && run.Until.After(time.Now()) {
			n, busy, until = n+1, busy || run.Busy, latest(until, run.Until)
		}
	}
	if n < 2 && !busy {
		return time.Time{}
	}
	return until
}

// struggles is whether something was too much for a device lately. Then it gets a rest after each table.
func (h *holds) struggles(device string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for key, run := range h.runs {
		if strings.HasPrefix(key, device+" ") && run.Strikes > 0 {
			return true
		}
	}
	return false
}

// allLess is what people hear about a device of which all tables have waited, until it's read again as before. Otherwise they'd hear
// that it's over with each try.
func (h *holds) allLess(device string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	n, busy, last := 0, false, hold{}
	for key, run := range h.runs {
		if strings.HasPrefix(key, device+" ") && run.Strikes >= strikesOut {
			n, busy = n+1, busy || run.Busy
			if run.At.After(last.At) {
				last = *run
			}
		}
	}
	if n < 2 && !busy {
		return ""
	}
	return readLess(last)
}

// readLess is what people hear while a device is read less, or nothing.
func readLess(run hold) string {
	if run.Strikes == 0 {
		return ""
	}
	wait := run.Until.Sub(run.At).Round(time.Hour)
	if run.Strikes < strikesOut || run.Good > 0 {
		return ReadLess + run.Why + ". It's read more gently now"
	}
	if wait == time.Hour {
		return ReadLess + run.Why + ". It's tried again after an hour"
	}
	return fmt.Sprintf("%s%s. It's tried again after %d hours", ReadLess, run.Why, int(wait.Hours()))
}
