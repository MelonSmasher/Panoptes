package snmp

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

const (
	// DefaultParallel is how many devices are read at the same time.
	DefaultParallel = 16

	// maxRun is how long one method can take on one device.
	maxRun = 15 * time.Minute
	// share limits how much of a device's time goes into answering: a method that takes a
	// minute runs at most every ten.
	share = 10
	// maxSlowdown is how much rarer a method gets when it keeps failing on a device that
	// answers otherwise.
	maxSlowdown = 8
	// rarely is how often to look for a table that a device doesn't have. An upgrade can bring
	// it, or someone can turn on what fills it.
	rarely = time.Hour
	// minGap is the least that an interval can be.
	minGap = time.Minute
	// maxSweepGap is the most time that a sweep has to wait for the next run of a method. See
	// polled.gap.
	maxSweepGap = 5 * time.Minute

	// A device that doesn't answer is tried again after firstRetry, then after twice that, and
	// so on up to lastRetry. One that turns down the credentials gets more time, because that
	// takes a person to fix, and some devices lock out a user who keeps trying.
	firstRetry        = time.Minute
	lastRetry         = 30 * time.Minute
	firstRetryRefused = 5 * time.Minute
	lastRetryRefused  = time.Hour

	// quickTries is how often the interfaces of a device that has just started are tried again soon, in
	// the same steps as a device that doesn't answer.
	quickTries = 5

	// guardInterval is how long a look at the host's guard is good for.
	guardInterval = time.Second
	// After a start, every table of every switch is due. So switches that begin together do that apart from each other, and the
	// last of them within firstRound. Whoever has a few doesn't notice.
	apart      = 2 * time.Second
	firstRound = 5 * time.Minute
	// Until a switch has been read once, it gets a rest after each table, for as long as that took, within these bounds. An old one
	// takes twice as long for its forwarding table right after all of the others. The same goes for one that has just started
	// itself, which has enough to do then, and for one that was away.
	leastRest = 2 * time.Second
	mostRest  = time.Minute

	// relearn is how long to believe what was learned about how much a device can answer.
	relearn = 24 * time.Hour
)

// Forwarding tables are read about as often as a switch forgets, within these bounds.
const (
	minFDBInterval = 5 * time.Minute
	maxFDBInterval = 15 * time.Minute
)

var (
	// ErrNoDevice means that the config doesn't have the device.
	ErrNoDevice = errors.New("no such device")
	// ErrNoMethod means that the method isn't one of the snmp_* methods.
	ErrNoMethod = errors.New("not an SNMP method")
)

// Options are what a Poller needs from the eye's runtime.
type Options struct {
	// Guard returns an error unless the host's firewall guard is in place. Nothing is sent
	// while it does. It's called about once a second and device. Required.
	Guard func() error
	// Report gets every snapshot. It can be called from several goroutines at the same time.
	// The device isn't read any further until it returns. It mustn't call Apply or Stop, which
	// wait for it. Required.
	Report func(Result)
	// WhoHas returns every MAC address that has an address right now, on a network that the host is attached
	// to. Without it, a device with a MAC address isn't read. See collect.WhoHas.
	WhoHas func(context.Context, netip.Addr) ([]net.HardwareAddr, error)
	// WhoHasAll is the same, and waits until everybody has had the time to answer. It returns ErrNotAttached for an address on another
	// network. See collect.WhoHasAll.
	WhoHasAll func(context.Context, netip.Addr) ([]net.HardwareAddr, error)
	// Way returns the number of the interface that something for an address is sent through now, or an error if it mustn't
	// be. It's called before each message. Without it, that's up to the host.
	Way func(netip.Addr, Ways) (int, error)
	// May returns an error if no login may leave for a device now, because the eye may be in another network than the one that its config is for.
	// It's called before each message, and once more right before one with a login in it. Without it, nobody looks.
	May func(ctx context.Context, device string, to netip.Addr) error
	// Parallel is how many devices to read at the same time. Zero means DefaultParallel.
	Parallel int
	// MaxRepetitions and Timeout are for devices that don't have their own. Zero means DefaultMaxRepetitions
	// and DefaultTimeout.
	MaxRepetitions int
	Timeout        time.Duration
	// Together has everything read right away after a start, all devices and all tables, without a rest in between. It's for tests that
	// read devices for real and are about something else.
	Together bool
	// StateFile is where it remembers, for the time after a restart, which runs were too much for
	// the eye. Without one, it doesn't.
	StateFile string
	// LoginsFile is where it remembers how far the changes of logins are, and what was sent for them. Without one, a login
	// that has been given up could be used again after a restart.
	LoginsFile string

	dial dialer
	// budget is for tests, which don't want to wait for a large one to be used up.
	budget func() *budget
	// unwatched is for tests of something else: nobody looks at what reading does to a device. See strain.go.
	unwatched bool
}

// Result is what a run collected.
type Result struct {
	// ConfigVersion is the version of the config that was in force when the run started.
	ConfigVersion uint64
	// Snapshot is the whole snapshot as one chunk. Whoever sends it splits it up if it's too
	// large for one message.
	Snapshot *envelopev1.SnapshotChunk
}

// Poller reads devices, each on its own schedule, and reports snapshots. For each device
// there's one run at a time. All of its methods can be called at the same time.
type Poller struct {
	opts  Options
	slots chan struct{} // a token for each device that's being read
	large chan struct{} // the token for a large run
	holds *holds
	load  shared
	// ledger is for logins that are being changed.
	ledger *ledger

	applying sync.Mutex // held through Apply and Stop

	mu       sync.Mutex
	version  uint64
	devices  map[string]*polled
	excluded []string
}

// NewPoller returns a poller that does nothing until it gets a config.
func NewPoller(opts Options) (*Poller, error) {
	if opts.Guard == nil || opts.Report == nil {
		return nil, errors.New("snmp: the poller needs a guard to check, and somewhere to report to")
	}
	if opts.Parallel < 0 {
		return nil, errors.New("snmp: the number of devices to read at the same time is negative")
	}
	if opts.MaxRepetitions < 0 || opts.Timeout < 0 {
		return nil, errors.New("snmp: the number of rows to ask for, or the timeout, is negative")
	}
	if opts.budget == nil {
		opts.budget = newBudget
	}
	p := &Poller{
		opts:    opts,
		slots:   make(chan struct{}, cmp.Or(opts.Parallel, DefaultParallel)),
		large:   make(chan struct{}, 1),
		ledger:  openLedger(opts.LoginsFile),
		devices: map[string]*polled{},
	}
	p.recall(opts.StateFile)
	return p, nil
}

// recall goes on from what the file says about the time before the eye started.
func (p *Poller) recall(file string) {
	p.holds = openHolds(file)
	p.load.calm, p.load.busy = p.holds.lately()
}

// Back has everything read now that couldn't be because nothing could be sent. A device that's just being tried may only find out after this that
// nothing can be sent, and then it's tried again at once: see failed.
func (p *Poller) Back() {
	p.mu.Lock()
	all := slices.Collect(maps.Values(p.devices))
	p.mu.Unlock()
	for _, d := range all {
		d.mu.Lock()
		waits := d.failure.GetCode() == envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE
		d.back = d.running
		d.mu.Unlock()
		if waits {
			d.recovered()
		}
	}
}

// Apply puts a config in force. Devices that are the same as before go on undisturbed. If the
// config is wrong, it returns an error and changes nothing.
func (p *Poller) Apply(cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("snmp: config version %d: %w", cfg.Version, err)
	}
	p.applying.Lock()
	defer p.applying.Unlock()

	want := map[string]Device{}
	var excluded []string
	changes := map[string]string{}
	maps.Copy(changes, cfg.Changing)
	for _, d := range cfg.Devices {
		if d.Change != nil {
			changes[d.ID] = d.Change.ID
		}
		if cfg.excludes(&d) {
			excluded = append(excluded, d.ID)
			continue
		}
		d.MaxRepetitions, d.Timeout = cmp.Or(d.MaxRepetitions, p.opts.MaxRepetitions), cmp.Or(d.Timeout, p.opts.Timeout)
		want[d.ID] = d
	}
	var same []string
	before, sees := map[string]*polled{}, map[string]portView{}
	p.stop(func(d *polled) bool {
		next, ok := want[d.device.ID]
		next.PortHealth = d.device.PortHealth // see below
		if !ok || !d.goesOnAs(next) {
			before[d.device.ID] = d
			return true
		}
		same = append(same, d.device.ID)
		return false
	})
	for id, d := range before {
		if next, ok := want[id]; ok {
			sees[id] = d.stillSees(&next)
		}
	}
	p.ledger.only(changes, cfg.Version, same, time.Now())
	p.mu.Lock()
	defer p.mu.Unlock()
	p.version, p.excluded = cfg.Version, excluded
	var fresh []string // in the order of the config
	for _, d := range cfg.Devices {
		if _, wanted := want[d.ID]; wanted && p.devices[d.ID] == nil {
			fresh = append(fresh, d.ID)
		}
	}
	now := time.Now()
	for i, id := range fresh {
		p.devices[id] = p.start(want[id], now.Add(p.after(i, len(fresh))), sees[id])
	}
	for id := range want {
		p.devices[id].mu.Lock()
		p.devices[id].quick.scanned, p.devices[id].quick.anchors = cfg.Scanned[id], cfg.Anchors[id]
		p.devices[id].health.on.Store(want[id].PortHealth)
		p.devices[id].mu.Unlock()
	}
	return nil
}

// goesOnAs says whether the device can be read on without a break as another config has it, and takes that over from the next session on. Some
// make up another engine ID whenever they start, and the server learns that from a reading that's still running.
func (d *polled) goesOnAs(next Device) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	was := d.device
	was.EngineID, was.OwnMACs = d.engine, d.own
	if reflect.DeepEqual(next, was) {
		return true
	}
	// Whoever isn't the device any more gets nothing more, and one that waits for its next turn is asked at once.
	if !next.Tied || next.FirstLook || len(next.EngineID) == 0 || d.failure != nil || slices.ContainsFunc(d.own, func(m net.HardwareAddr) bool {
		return !slices.ContainsFunc(next.OwnMACs, func(o net.HardwareAddr) bool { return bytes.Equal(m, o) })
	}) {
		return false
	}
	was.EngineID, was.OwnMACs = next.EngineID, next.OwnMACs
	if !reflect.DeepEqual(next, was) {
		return false
	}
	d.engine, d.own = next.EngineID, next.OwnMACs
	return true
}

// after is how long the nth of some devices that begin together waits.
func (p *Poller) after(n, of int) time.Duration {
	if p.opts.Together {
		return 0
	}
	return time.Duration(n) * min(apart, firstRound/time.Duration(of))
}

// Stop stops reading, and returns once nothing runs any more. Apply starts it again.
func (p *Poller) Stop() {
	p.applying.Lock()
	defer p.applying.Unlock()
	p.stop(func(*polled) bool { return true })
	p.mu.Lock()
	defer p.mu.Unlock()
	p.excluded = nil
}

// stop stops the devices that which picks, and waits for them.
func (p *Poller) stop(which func(*polled) bool) {
	p.mu.Lock()
	var stopped []*polled
	for id, d := range p.devices {
		if which(d) {
			d.cancel()
			stopped = append(stopped, d)
			delete(p.devices, id)
		}
	}
	p.mu.Unlock()
	for _, d := range stopped {
		<-d.done
	}
}

// PollNow asks for some methods to run as soon as the device is free, or all of them if none
// are named. It doesn't wait for them, and it doesn't care whether the device is known to be
// down. It returns how many of them the device has now, and how many others were running
// already.
//
// What a device has depends on its profile. As long as that isn't known, there's only
// METHOD_SNMP_SYSTEM. The others follow by themselves.
func (p *Poller) PollNow(device string, methods ...envelopev1.Method) (started, already int, err error) {
	for _, m := range methods {
		if collectors[m] == nil {
			return 0, 0, fmt.Errorf("snmp: %v: %w", m, ErrNoMethod)
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	d := p.devices[device]
	if d == nil {
		return 0, 0, fmt.Errorf("snmp: %q: %w", device, ErrNoDevice)
	}
	started, already = d.ask(true, false, methods...)
	return started, already, nil
}

// PollAll does the same for all devices. If several of them have just got into trouble together, it may be the eye. Then they take turns
// all the same, and nothing begins before the others would.
func (p *Poller) PollAll(methods ...envelopev1.Method) (started, already int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, d := range p.devices {
		a, b := d.ask(true, true, methods...)
		started, already = started+a, already+b
	}
	return started, already
}

// Sweep is a sweep of a range that has just finished.
type Sweep struct {
	// VLAN is the VLAN that it was in. Zero means that it isn't known.
	VLAN uint32
	// Prefix is the range.
	Prefix netip.Prefix
	// Routed is whether the range was reached through a router, and not swept with ARP. Then only
	// routers have learned something, and nobody knows which VLAN the hosts are in.
	Routed bool
}

// AfterSweep reads what a sweep has just refreshed. Every host that answered has shown itself
// to the switches on its way, so the forwarding tables of those that carry the VLAN are at
// their best now, until they age. And to deliver a routed sweep, the routers of the range had
// to look up every host's MAC address.
//
// A device that was read a short time ago is read again before it forgets what it has learned
// since, and not at once.
//
// It only knows what the devices said in earlier runs, so a new device isn't read any sooner.
func (p *Poller) AfterSweep(s Sweep) {
	p.afterSweep(s, func(string) bool { return true })
}

// AfterSweepNear does the same for some of the devices only. It's for a sweep that someone else
// has made. The same VLAN number can mean something else at another site, so they have to know
// which devices are near it.
func (p *Poller) AfterSweepNear(s Sweep, devices []string) {
	p.afterSweep(s, func(id string) bool { return slices.Contains(devices, id) })
}

func (p *Poller) afterSweep(s Sweep, near func(device string) bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, d := range p.devices {
		if !near(id) {
			continue
		}
		if !s.Routed && d.carries(s.VLAN) {
			d.ask(false, false, envelopev1.Method_METHOD_SNMP_FDB)
		}
		if d.routes(s.Prefix) {
			d.ask(false, false, envelopev1.Method_METHOD_SNMP_NEIGHBORS)
		}
	}
}

// DeviceHealth is how reading a device goes, for the eye's heartbeats.
type DeviceHealth struct {
	Device string
	// Excluded is whether the config says to leave it alone. Then the rest is empty.
	Excluded bool
	// Profile is the one in use. It's empty until the device has said what it is.
	Profile Profile
	Running bool
	// Failure is why the device can't be read at all, if that's so, since when, and when it's
	// tried again.
	Failure       *envelopev1.SnapshotError
	MACMismatch   MACMismatch
	AnsweringMACs []net.HardwareAddr
	FailingSince  time.Time
	NextTry       time.Time
	// Change is how far the change of its login is, if there's one.
	Change *ChangeHealth
	// Methods are the ones that have run, in order.
	Methods []MethodHealth
}

// MethodHealth is how a method's last run went.
type MethodHealth struct {
	Method   envelopev1.Method
	Started  time.Time
	Finished time.Time
	// Complete is whether all of its snapshots were. There's more than one if the device has
	// separate tables for each VLAN or VRF.
	Complete bool
	// Errors are what went wrong. They say what to fix.
	Errors []*envelopev1.SnapshotError
	// Every is how often it runs when all is well, and Note is why that's less often than it could be, if somebody may
	// want to know. With METHOD_SNMP_SYSTEM, it's about the device as a whole.
	Every time.Duration
	Note  string
	// Less is why it's read less for now, if reading was too much for the device. That's for a person to know, and nobody has to do
	// anything. It's a sentence without its period.
	Less string
	// Next is when it's due again.
	Next time.Time
}

// Health returns how all devices are doing, in order of their IDs.
func (p *Poller) Health() []DeviceHealth {
	p.mu.Lock()
	defer p.mu.Unlock()
	all := make([]DeviceHealth, 0, len(p.devices)+len(p.excluded))
	for _, d := range p.devices {
		all = append(all, d.healthNow())
	}
	for _, id := range p.excluded {
		all = append(all, DeviceHealth{Device: id, Excluded: true})
	}
	slices.SortFunc(all, func(a, b DeviceHealth) int { return cmp.Compare(a.Device, b.Device) })
	return all
}

// polled is a device that's being read, by a goroutine of its own.
type polled struct {
	poller *Poller
	device Device
	cancel context.CancelFunc
	done   chan struct{}
	wake   chan struct{} // has room for one

	// Only its goroutine uses these.
	limits  *limits
	learned time.Time
	sentry  *sentry
	meter   meter

	// health is about its ports. Its on is for anybody.
	health *portHealth

	// turn is what its sessions take turns by.
	turn chan struct{}
	// trying is held while the new login is tried, by the device's goroutine or for somebody who waits.
	trying sync.Mutex

	mu            sync.Mutex
	profile       Profile // empty until it's known
	enterprise    uint32  // IANA Private Enterprise Number from sysObjectID, or 0
	enterpriseSet bool
	running       bool
	back          bool // whether the eye came back since it runs
	jobs          map[envelopev1.Method]*job
	failures      int // in a row
	failure       *envelopev1.SnapshotError
	display       addressReport
	since         time.Time
	unread        time.Time // since when it has failed though it was asked. Zero if nothing could be sent to it the last time
	retry         time.Time // nothing is sent before
	begin         time.Time // nothing is due before, when it's new
	rest          time.Time // no table is read for the first time before
	pause         time.Time // no table is read before, because it was too much for the device
	later         time.Time // nor before this, because it's one device at a time now
	after         *aftermath
	started       time.Time // when the device itself did, if that's not long ago
	aging         time.Duration
	anew          bool     // whether somebody wants everything asked again
	numbered      bool     // see fdbDue
	sees          portView // with the login that it's read with
	restarts      int      // how often in a row it seemed to have started before its forwarding table was read
	tries         int      // how often reading its interfaces has failed since
	over          bool     // a first look, and nothing more is asked
	engine        []byte   // Device.EngineID and Device.OwnMACs, which can change meanwhile
	own           []net.HardwareAddr
	vlans         map[uint32]bool // that it carries, or nil if it hasn't said
	subnets       []netip.Prefix
	quick         quickCache
}

// A job is a method on a device.
type job struct {
	due time.Time
	// hold is what only somebody who insists can have it run before, because the last run was too
	// much for the eye.
	hold    time.Time
	started time.Time // of the last run
	took    time.Duration
	lasted  time.Duration // with the pauses in it
	slower  int           // how much rarer than usual it runs
	health  MethodHealth
	// since is when the run in progress started, and again is whether a sweep has finished since.
	since time.Time
	again bool
	// fresh is whether it runs in a first round, and gets a rest before. insisted is whether somebody wants it now. putOff is how
	// often in a row it was left for the next round.
	fresh, insisted bool
	putOff          int
	// forAll is whether that somebody wants everything that the eye reads. See hurries.
	forAll bool
	// nothing is how often in a row it was cut off, and that counted against nobody, and nothingAt when it last was. See forNothing.
	nothing   int
	nothingAt time.Time
}

// soonest is when it can run again because a sweep has finished, if that takes a gap between two
// runs.
func (j *job) soonest(gap time.Duration) time.Time { return j.started.Add(max(gap, share/2*j.took)) }

// gap is the least time between two runs if the second one is only for a sweep. Sweeps of many
// ranges finish at any time, and reading a large switch after each of them would come to several
// times as much traffic. Nothing is missed by waiting for as long as the switch remembers a host:
// whoever has answered since a run is still there at the next one. d.mu is held.
func (d *polled) gap() time.Duration {
	if d.aging <= 0 {
		return maxSweepGap // which is how long most of them remember
	}
	return min(max(d.aging, minGap), maxSweepGap)
}

func (p *Poller) start(d Device, begin time.Time, sees portView) *polled {
	ctx, cancel := context.WithCancel(context.Background())
	out := &polled{
		poller: p, device: d, cancel: cancel, done: make(chan struct{}), wake: make(chan struct{}, 1),
		sentry: newSentry(p.opts.Guard), turn: make(chan struct{}, 1),
		profile: d.Profile, begin: begin, pause: p.holds.paused(d.ID), jobs: map[envelopev1.Method]*job{},
		engine: d.EngineID, own: d.OwnMACs,
		health: p.holds.healthOf(d.ID), sees: sees,
	}
	if c := d.Change; c != nil {
		out.sees = max(sees, p.ledger.sees(d.ID, c.ID)) // the eye can have been restarted since
		p.ledger.saw(d.ID, c.ID, out.sees)
	}
	out.health.on.Store(d.PortHealth)
	if r := p.ledger.refusal(d.ID, time.Now()); r != nil && d.Change == nil {
		out.failures, out.since, out.retry = r.Failures, r.Since, r.Until
		out.failure = &envelopev1.SnapshotError{Code: envelopev1.SnapshotErrorCode(r.Code), Message: r.Problem}
	}
	// What the device is comes first, because the rest depends on it.
	out.jobs[envelopev1.Method_METHOD_SNMP_SYSTEM] = out.newJob(envelopev1.Method_METHOD_SNMP_SYSTEM)
	if d.Profile != ProfileAuto {
		out.addJobs()
	}
	go out.run(ctx)
	return out
}

// newJob makes a method due now, or when it's the device's turn, unless it has to wait.
func (d *polled) newJob(m envelopev1.Method) *job {
	j := &job{due: latest(time.Now(), d.begin), fresh: true}
	if held := d.poller.holds.of(d.device.ID, m); held.Until.After(j.due) {
		j.due, j.hold = held.Until, held.Until
		// Otherwise nobody would know why there's nothing about it.
		why := errHeld
		if held.Quiet > 0 {
			why = errQuiet
		}
		if held.Strikes > 0 {
			why = &failure{code: why.code, msg: held.Why}
		}
		j.health = MethodHealth{Method: m, Started: held.At, Finished: held.At, Errors: []*envelopev1.SnapshotError{snapshotError(why)}}
	}
	return j
}

// firstLook are the methods that say which device it is.
var firstLook = []envelopev1.Method{envelopev1.Method_METHOD_SNMP_SYSTEM, envelopev1.Method_METHOD_SNMP_INTERFACES, envelopev1.Method_METHOD_SNMP_ADDRESSES}

const (
	// firstLookTries is how often in a row a first look is tried on something that doesn't answer.
	firstLookTries = 3
	// notAgain is longer than any config stays as it is.
	notAgain = 10 * 365 * 24 * time.Hour
)

// methodsFor returns the methods to poll for a profile and IANA enterprise number.
// Non-IOS Cisco systems (enterprise 9, such as NX-OS and Cisco SMB) run CDP in addition to the standard profile.
func methodsFor(p Profile, enterprise uint32) []envelopev1.Method {
	all := slices.Clone(profiles[p].methods())
	if enterprise == penCisco && !slices.Contains(all, envelopev1.Method_METHOD_SNMP_CDP) {
		lldp := slices.Index(all, envelopev1.Method_METHOD_SNMP_LLDP)
		if lldp >= 0 {
			all = slices.Insert(all, lldp+1, envelopev1.Method_METHOD_SNMP_CDP)
		}
	}
	return all
}

// addJobs adds the methods of the profile that aren't there yet, and drops those that aren't
// its own. d.mu is held, or nobody else has d yet.
func (d *polled) addJobs() {
	methods := slices.DeleteFunc(methodsFor(d.profile, d.enterprise), func(m envelopev1.Method) bool {
		return m != envelopev1.Method_METHOD_SNMP_SYSTEM && slices.Contains(d.device.Off, m) || d.device.FirstLook && !slices.Contains(firstLook, m)
	})
	for m := range d.jobs {
		if !slices.Contains(methods, m) {
			delete(d.jobs, m)
		}
	}
	for _, m := range methods {
		if d.jobs[m] == nil {
			d.jobs[m] = d.newJob(m)
		}
	}
}

// ask makes methods due. Someone who insists doesn't care that the device is down. forAll is whether all devices are asked.
func (d *polled) ask(insist, forAll bool, methods ...envelopev1.Method) (started, already int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.device.FirstLook {
		return 0, 0 // it's read once, whoever asks
	}
	now, turns := time.Now(), forAll && d.poller.load.takesTurns()
	for m, j := range d.jobs {
		if len(methods) > 0 && !slices.Contains(methods, m) {
			continue
		}
		if m == envelopev1.Method_METHOD_SNMP_NEIGHBORS {
			d.quick.asked = now
		}
		if !j.since.IsZero() {
			already++
			j.again = j.again || !insist
			continue
		}
		if !insist && j.slower > 1 {
			continue // it hasn't worked lately, and gets the time that it needs
		}
		if !insist && j.started.IsZero() {
			continue // it's about to run for the first time, and has its place in the first round
		}
		started++
		if insist {
			j.insisted, j.forAll = true, forAll && (j.forAll || !j.insisted)
		}
		at := now
		if m == envelopev1.Method_METHOD_SNMP_EDP || turns {
			at = latest(at, j.hold) // the switch went quiet over it, and a press doesn't change that
		}
		if soonest := latest(j.soonest(d.gap()), j.hold); !insist && soonest.After(at) {
			at = soonest
		}
		if at.Before(j.due) {
			j.due = at
		}
	}
	if insist {
		if d.retry, d.anew = (time.Time{}), true; !turns {
			d.rest, d.pause = time.Time{}, time.Time{}
		}
		if j := d.jobs[envelopev1.Method_METHOD_SNMP_INTERFACES]; j != nil && !d.numbered && slices.Contains(methods, envelopev1.Method_METHOD_SNMP_FDB) && now.Before(j.due) {
			j.due = now // or the forwarding tables would have to wait for them
		}
	}
	select {
	case d.wake <- struct{}{}:
	default: // it's about to look anyway
	}
	return started, already
}

// carries is whether the device is a switch that has ports in a VLAN.
func (d *polled) carries(vlan uint32) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.vlans != nil && (vlan == 0 || d.vlans[vlan])
}

// routes is whether the device has an address in a range.
func (d *polled) routes(p netip.Prefix) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return p.IsValid() && slices.ContainsFunc(d.subnets, p.Overlaps)
}

func (d *polled) healthNow() DeviceHealth {
	d.mu.Lock()
	defer d.mu.Unlock()
	h := DeviceHealth{Device: d.device.ID, Profile: d.profile, Running: d.running, Failure: d.failure, FailingSince: d.since}
	if d.failure != nil {
		h.NextTry = d.retry
		if d.display.failure == d.failure {
			h.MACMismatch = d.display.kind
			for _, mac := range d.display.macs {
				h.AnsweringMACs = append(h.AnsweringMACs, slices.Clone(mac))
			}
		}
	}
	if c := d.device.Change; c != nil {
		h.Change = d.poller.ledger.health(d.device.ID, c.ID)
		h.Change.ReadsWithOld = !h.Change.Worked && !c.OnlyNew && d.failure == nil && slices.ContainsFunc(slices.Collect(maps.Values(d.jobs)), func(j *job) bool { return !j.health.Finished.IsZero() })
		if _, _, err := d.inUse(); err != nil && h.Failure == nil {
			h.Failure = snapshotError(err)
		}
	}
	for m, j := range d.jobs {
		if !j.health.Finished.IsZero() {
			j.health.Next, j.health.Every, j.health.Note = j.due, d.interval(m), ""
			if _, set := d.device.Intervals[m]; m == envelopev1.Method_METHOD_SNMP_NEIGHBORS && !set {
				j.health.Note = d.quick.why
			}
			if m == envelopev1.Method_METHOD_SNMP_FDB {
				j.health.Next = d.fdbDue()
			}
			if j.health.Less = readLess(d.poller.holds.of(d.device.ID, m)); m == envelopev1.Method_METHOD_SNMP_SYSTEM {
				j.health.Less = d.poller.holds.allLess(d.device.ID) // for the device as a whole
				if d.meter.always {
					j.health.Note = alwaysBusy
				}
			}
			h.Methods = append(h.Methods, j.health)
		}
	}
	slices.SortFunc(h.Methods, func(a, b MethodHealth) int { return cmp.Compare(a.Method, b.Method) })
	return h
}

// run reads the device whenever something is due, until ctx ends.
func (d *polled) run(ctx context.Context) {
	defer close(d.done)
	for ctx.Err() == nil {
		untilTry := d.untilTry()
		if untilTry == 0 {
			select {
			case <-ctx.Done():
			case d.poller.slots <- struct{}{}:
				_ = d.tryNew(ctx, false) // it's in its health
				<-d.poller.slots
			}
			continue
		}
		if _, wait := d.next(); wait > 0 && !d.lookAgainDue() {
			if untilTry > 0 {
				wait = min(wait, untilTry)
			}
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
			case <-timer.C:
			case <-d.wake:
			}
			timer.Stop()
			continue
		}
		select {
		case <-ctx.Done():
		case d.poller.slots <- struct{}{}:
			d.readDue(ctx)
			<-d.poller.slots
		}
	}
}

// next returns the first method that's due now, or how long until there is one.
func (d *polled) next() (envelopev1.Method, time.Duration) {
	if _, _, err := d.inUse(); err != nil {
		return 0, countedFor // or until its new login has worked, or comes
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.over {
		return 0, notAgain
	}
	now := time.Now()
	if wait := d.retry.Sub(now); wait > 0 {
		return 0, wait
	}
	soonest := time.Duration(-1)
	if d.after != nil { // see lookAgainDue
		soonest = max(d.after.at.Sub(now), time.Millisecond)
	}
	p := d.profile
	if p == ProfileAuto {
		p = ProfileStandard
	}
	methods := methodsFor(p, d.enterprise)
	pause := latest(d.pause, d.poller.load.calmUntil())
	struggles := d.poller.holds.struggles(d.device.ID)
	for _, m := range methods {
		j := d.jobs[m]
		if j == nil {
			continue // it isn't known yet what else the device can do
		}
		due := j.due
		if m == envelopev1.Method_METHOD_SNMP_FDB {
			due = d.fdbDue()
		}
		if d.rests(m, j) || struggles && isTable(m) && !d.hurries(j) {
			due = latest(due, d.rest)
		}
		if isTable(m) && !d.hurries(j) {
			due = latest(due, latest(pause, d.later))
		}
		if isTable(m) && d.after != nil {
			due = latest(due, d.after.at.Add(time.Second)) // or it would be the next table that's seen, whoever wants that
		}
		wait := due.Sub(now)
		if wait <= 0 {
			return m, 0
		}
		if soonest < 0 || wait < soonest {
			soonest = wait
		}
	}
	return 0, soonest
}

// wantsNames is whether the device can be asked now what its Wi-Fi is called: once everything else has been read since it was added, and
// about once an hour. While something else is too much for it, that waits.
func (d *polled) wantsNames() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.after != nil || d.poller.holds.struggles(d.device.ID) {
		return false
	}
	for _, j := range d.jobs {
		if j.fresh {
			return false
		}
	}
	return !d.device.FirstLook && len(d.limits.wifiTables()) > 0 && time.Since(d.limits.names.asked) >= wifiEvery
}

// rests is whether a method waits for the end of the device's rest: in a first round, unless somebody wants it now. What the device is
// and its interfaces come without one, because the rest depends on them, and so does all of a first look. d.mu is held.
func (d *polled) rests(m envelopev1.Method, j *job) bool {
	return j.fresh && !d.hurries(j) && !d.device.FirstLook && m != envelopev1.Method_METHOD_SNMP_SYSTEM && m != envelopev1.Method_METHOD_SNMP_INTERFACES
}

// anewRound has everything count as a first round again. d.mu is held.
func (d *polled) anewRound() {
	for _, j := range d.jobs {
		j.fresh = true
	}
}

// fdbDue is when the device's forwarding tables can be read. They're only of use with the names of its
// interfaces, which can get other numbers whenever it restarts. So the interfaces have to have been
// read completely first, since it did, or since the eye did, which can't know what happened before.
// d.mu is held.
func (d *polled) fdbDue() time.Time {
	due := d.jobs[envelopev1.Method_METHOD_SNMP_FDB].due
	if j := d.jobs[envelopev1.Method_METHOD_SNMP_INTERFACES]; j != nil && !d.numbered {
		return latest(due, j.due)
	}
	return due
}

// readDue runs all methods that are due, in one session.
func (d *polled) readDue(ctx context.Context) {
	d.mu.Lock()
	d.running, d.back = true, false
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		d.running = false
		d.mu.Unlock()
	}()
	more := uint32(0) // how many rows to try once whether the device can send by now
	if time.Since(d.learned) >= relearn {
		fresh := newLimits(d.device.MaxRepetitions)
		fresh.enterprise, fresh.enterpriseSet = d.enterprise, d.enterpriseSet
		if l := d.limits; l != nil {
			fresh.exos, fresh.ios, fresh.nxos, fresh.madeOf, fresh.told, fresh.toldAt = l.exos, l.ios, l.nxos, l.madeOf, l.told, l.toldAt
			fresh.uptime, fresh.uptimeAt, fresh.repeated, fresh.numbered = l.uptime, l.uptimeAt, l.repeated, l.numbered
			fresh.names = l.names
			fresh.contexts = l.contexts
			fresh.contexts.prove = true // once a day
			if l.most < fresh.most {
				more, fresh.repetitions, fresh.most = fresh.most, l.repetitions, l.most
			}
		}
		fresh.firstLook = d.device.FirstLook
		d.limits, d.learned = fresh, time.Now()
	}
	var s *session
	defer d.poller.load.done(d)
	for ctx.Err() == nil {
		m, wait := d.next()
		again := d.lookAgainDue()
		names := wait > 0 && !again
		if names {
			// What an access point's Wi-Fi is called comes last, with what it is, and not right before something else. So if it has a hard
			// time with that, nothing else fails because of it.
			if s == nil || wait < alone || !d.wantsNames() {
				break
			}
			// That's noted now, since the run may never get to the names.
			m, d.limits.names.asked = envelopev1.Method_METHOD_SNMP_SYSTEM, time.Now()
		}
		if wait <= 0 && !again && !d.mayBegin(m) {
			continue // somebody else is being read, and it's one at a time now
		}
		if s == nil {
			dev, which, err := d.inUse()
			if err == nil {
				s, err = d.open(ctx, &dev, d.limits, d.sentry)
			} else if !again {
				return
			}
			if err != nil && again {
				d.forgetAfter() // nobody can tell now
				return
			}
			if err != nil {
				d.couldNotOpen(m, err)
				return
			}
			s.turn, s.health, s.sparing = d.turn, d.health, d.device.FirstLook
			defer s.close()
			if which == 0 {
				d.poller.ledger.oncemore(d.device.ID, time.Now())
			}
			if d.watch(s, which, false); which == oldLogin {
				// The first question could be about a table that it's silent about, and that would look like a wrong login.
				if err := s.probe(ctx, place{}); err != nil && again {
					d.forgetAfter()
					return
				} else if err != nil {
					d.couldNotOpen(m, err)
					return
				}
			}
			if more > 0 {
				s.tryMore(ctx, more)
			}
		}
		if again {
			if !d.lookAfter(ctx, s) {
				return
			}
			continue
		}
		s.forNames = names
		if !d.runJob(ctx, s, m) || s.pauses() > 0 {
			return // after a run with pauses, it's somebody else's turn, even if more is due here
		}
	}
}

// A sentry looks at the host's guard, about once a second. It's for one goroutine.
type sentry struct {
	guard  func() error
	looked Moment
	unsafe error // what it saw
}

func newSentry(guard func() error) *sentry { return &sentry{guard: guard} }

func guardFailure(err error) error {
	return &failure{
		code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_GUARD,
		msg:  fmt.Sprintf("the host's guard isn't in place: %v", err), wholeDevice: true,
	}
}

func (s *sentry) check() error {
	if !s.looked.Within(guardInterval) {
		s.looked, s.unsafe = Now(), nil
		if err := s.guard(); err != nil {
			s.unsafe = guardFailure(err)
		}
	}
	return s.unsafe
}

// lookAgain is how long it's good for that the right device has the address.
const lookAgain = 10 * time.Second

// guarded returns what a session has to ask before each message: the host's guard, and who has the address, if the
// credentials are only for one device.
func (d *polled) guarded(ctx context.Context, dev *Device, s *sentry) func() error {
	var looked Moment
	return func() error {
		if err := s.check(); err != nil {
			return err
		}
		if len(dev.allowedMACs()) == 0 {
			return nil
		}
		if looked.Within(lookAgain) {
			return nil
		}
		if err := d.itsStillThere(ctx); err != nil {
			return err
		}
		looked = Now()
		return nil
	}
}

// open begins a session with a device that has the login that's in use, or the new one. See opened, and itsOwn.
func (d *polled) open(ctx context.Context, dev *Device, l *limits, s *sentry) (*session, error) {
	device := *dev
	d.mu.Lock()
	device.EngineID, device.OwnMACs = d.engine, d.own
	d.mu.Unlock()
	now, err := d.opened(ctx, &device, l, s)
	if err == nil && device.Tied {
		now.wire.allow, now.wire.always = d.itsOwn(ctx, &device), device.FirstLook
	}
	return now, err
}

// opened begins a session with the device, which only sends through the interface that leads there now. If the way changes,
// or nothing may be sent there any more, it's over.
func (d *polled) opened(ctx context.Context, device *Device, l *limits, s *sentry) (*session, error) {
	guard := d.guarded(ctx, device, s)
	if d.poller.opts.Way == nil {
		return d.athome(ctx, device, l, guard, 0)
	}
	way := func() (int, error) {
		index, err := d.poller.opts.Way(d.device.address().Addr(), d.device.Ways)
		if err != nil {
			if gErr := d.poller.opts.Guard(); gErr != nil {
				return 0, guardFailure(gErr)
			}
			return 0, &failure{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE, msg: fmt.Sprintf("nothing can be sent to the device now: %v", err), wholeDevice: true}
		}
		return index, nil
	}
	through, err := way()
	if err != nil {
		return nil, err
	}
	return d.athome(ctx, device, l, func() error {
		if err := guard(); err != nil {
			return err
		}
		switch now, err := way(); {
		case err != nil:
			return err
		case now != through:
			return &failure{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE, msg: "the way to the device has just changed", wholeDevice: true}
		}
		return nil
	}, through)
}

// mayGo asks whether a login for a device may leave now, for openSession.
func mayGo(ctx context.Context, may func(context.Context, string, netip.Addr) error, id string, to netip.Addr) func() error {
	if may == nil {
		return nil
	}
	return func() error {
		err := may(ctx, id, to)
		switch {
		case err == nil:
			return nil
		case ctx.Err() != nil:
			return context.Cause(ctx)
		}
		return &failure{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE, msg: err.Error() + ", so nothing was sent", wholeDevice: true}
	}
}

// athome begins a session that only sends while the eye is in its own network. A community string that goes over a router only goes to a device
// that has just named its own engine, if it's known which one that is.
func (d *polled) athome(ctx context.Context, device *Device, l *limits, guard func() error, through int) (*session, error) {
	may := mayGo(ctx, d.poller.opts.May, device.ID, device.address().Addr())
	if may != nil {
		// Without this, a session would begin that can't send anything, and whoever counts how often a device gets a login would count it.
		if err := may(); err != nil {
			return nil, err
		}
	}
	if len(device.ShownEngineID) > 0 && device.Credentials.User == nil {
		if err := guard(); err != nil {
			return nil, err
		}
		if err := d.namesItself(ctx, device, through); err != nil {
			return nil, err
		}
	}
	return openSession(ctx, device, l, guard, may, through, d.poller.opts.dial)
}

// namesItself asks a device for its engine, without a login, and returns an error unless it's the one that it has shown before.
func (d *polled) namesItself(ctx context.Context, device *Device, through int) error {
	dial := func(Device) (net.Conn, error) {
		if d.poller.opts.dial != nil {
			return d.poller.opts.dial(*device)
		}
		var from net.Dialer
		if through > 0 {
			from.Control = sendOnlyThrough(through)
		}
		return from.DialContext(ctx, "udp", device.address().String())
	}
	other := func(msg string) error {
		return &failure{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE, msg: msg + ", so it wasn't sent the community string", wholeDevice: true}
	}
	for range tries {
		once, cancel := context.WithTimeout(ctx, cmp.Or(device.Timeout, DefaultTimeout))
		is, err := discover(once, device.address(), dial)
		cancel()
		switch {
		case ctx.Err() != nil:
			return context.Cause(ctx)
		case errors.Is(err, ErrNoEngine):
			continue
		case err != nil:
			return err
		case !bytes.Equal(is.ID, device.ShownEngineID):
			return other("something else answers at this address now: it has another SNMP engine ID")
		}
		return nil
	}
	return &failure{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, msg: "the device doesn't answer when it's asked for its SNMP engine ID, so it wasn't sent the community string", wholeDevice: true}
}

// ErrNotAttached is what Options.WhoHasAll returns if nobody can see from the host which MAC address something has.
var ErrNotAttached = errors.New("the host isn't attached to a network with this address")

// itsOwn returns why nothing may be signed for an engine that answers at the device's address, or nil. It's asked if that isn't the one that
// has proved itself. Whoever has the address right now decides, and not what's known from before.
func (d *polled) itsOwn(ctx context.Context, device *Device) func(engine []byte) error {
	return func(engine []byte) error {
		var all []net.HardwareAddr
		err := errors.New("nobody can look")
		if d.poller.opts.WhoHasAll != nil {
			all, err = d.poller.opts.WhoHasAll(ctx, device.address().Addr())
		}
		own := func(m net.HardwareAddr) bool {
			return slices.ContainsFunc(device.OwnMACs, func(o net.HardwareAddr) bool { return bytes.Equal(m, o) })
		}
		i := slices.IndexFunc(all, func(m net.HardwareAddr) bool { return !own(m) })
		// Whoever is of the same maker and has the address has an ID like that too. Without a MAC address to go by, it's as if the device had never
		// signed.
		saysNothing := len(device.OwnMACs) == 0 && ofAnAddress(engine) && bytes.Equal(engine, device.EngineID)
		switch {
		case ctx.Err() != nil:
			return context.Cause(ctx)
		case device.FirstLook && !bytes.Equal(engine, device.EngineID):
			return errors.New("nobody has decided about that one")
		case len(device.EngineID) == 0 || device.FirstLook || saysNothing:
			// It has never signed, so there's nothing to compare. Somebody has set it up at this address, and it's for whoever has that,
			// if that's clear. Behind a router, nobody can see that.
			known := len(device.OwnMACs) > 0 && !device.FirstLook // it was read over SNMPv2c until now, say
			switch {
			case err != nil && !errors.Is(err, ErrNotAttached):
				return errors.New("nobody can see whether only one has its address")
			case len(all) > 1 && (!known || i >= 0):
				return fmt.Errorf("two devices have its address (%s)", listed(all))
			case known && err == nil && len(all) == 0:
				return errors.New("nobody says who has its address")
			case known && i >= 0:
				return notItsOwn(all[i])
			}
			return nil
		case errors.Is(err, ErrNotAttached) && bytes.Equal(engine, device.EngineID):
			return nil // its ID is made from its address, and there's nothing better to go by
		case errors.Is(err, ErrNotAttached):
			return errors.New("nobody can see whether it's the same device. If it was replaced, say so on its page, and it's read on with its history")
		case err != nil || len(all) == 0:
			return errors.New("nobody can see whether it's the same device")
		}
		switch {
		case i < 0:
			return nil
		case slices.ContainsFunc(all, own):
			// The device is there. So the other one isn't what has replaced it, and nobody should approve that.
			return fmt.Errorf("two devices have its address, the other one with the MAC address %s; give one of them another address", all[i])
		}
		return notItsOwn(all[i])
	}
}

func notItsOwn(m net.HardwareAddr) error {
	return fmt.Errorf("the MAC address %s isn't one of the device's. If it was replaced, approve that one on its page, and it's read on with its history", m)
}

func listed(macs []net.HardwareAddr) string {
	all := make([]string, len(macs))
	for i, m := range macs {
		all[i] = m.String()
	}
	return strings.Join(all, ", ")
}

// itsStillThere returns an error unless the device's address is that of the approved device, and of nobody else.
func (d *polled) itsStillThere(ctx context.Context) error {
	no := func(code envelopev1.SnapshotErrorCode, msg string, reported ...net.HardwareAddr) error {
		return &failure{code: code, msg: msg + ", so nothing was sent", wholeDevice: true, answeringMACs: reported}
	}
	if d.poller.opts.WhoHas == nil {
		return no(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL, "the eye can't see who has the address")
	}
	all, err := d.poller.opts.WhoHas(ctx, d.device.address().Addr())
	allowed := d.device.allowedMACs()
	isAllowed := func(m net.HardwareAddr) bool {
		return slices.ContainsFunc(allowed, func(a net.HardwareAddr) bool { return bytes.Equal(m, a) })
	}
	var other []string
	for _, m := range all {
		if !isAllowed(m) {
			other = append(other, m.String())
		}
	}
	switch {
	case ctx.Err() != nil:
		return context.Cause(ctx)
	case err != nil:
		return no(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE, "the eye's host can't see who has the address")
	case len(all) == 0:
		return no(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, "nobody has the device's address right now")
	case len(other) > 0 && len(all) > 1:
		return no(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE, fmt.Sprintf("the device's address belongs to another device now, or to two at once (%s)", listed(all)), all...)
	case len(other) > 0:
		return no(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE, fmt.Sprintf("the device's address belongs to another device now (%s)", strings.Join(other, ", ")), all...)
	}
	return nil
}

// couldNotOpen reports a run that never got to send anything.
func (d *polled) couldNotOpen(m envelopev1.Method, err error) {
	started := time.Now()
	e := snapshotError(err)
	chunk := &envelopev1.SnapshotChunk{ChunkCount: 1, Header: header(&d.device, m, place{}, started, []*envelopev1.SnapshotError{e}, false)}
	emptyRows(chunk, m)
	d.report(d.version(), chunk)
	d.finished(m, started, 0, 0, 0, []*envelopev1.SnapshotChunk{chunk}, 0, err)
}

func (d *polled) version() uint64 {
	d.poller.mu.Lock()
	defer d.poller.mu.Unlock()
	return d.poller.version
}

func (d *polled) report(version uint64, chunk *envelopev1.SnapshotChunk) {
	d.poller.opts.Report(Result{ConfigVersion: version, Snapshot: chunk})
}

// runJob runs a method, and returns whether it makes sense to go on with the next.
func (d *polled) runJob(ctx context.Context, s *session, m envelopev1.Method) bool {
	started := time.Now()
	d.mu.Lock()
	p := d.device.profileOf(cmp.Or(d.profile, ProfileStandard), d.limits)
	if d.anew {
		d.anew = false
		d.limits.forget()
	}
	d.jobs[m].since = started
	slower := d.jobs[m].slower
	if m == envelopev1.Method_METHOD_SNMP_FDB {
		d.limits.contexts.every = d.atLeast(m) // what it takes, and not only what's set
	}
	d.mu.Unlock()
	if may, err := d.lookBefore(ctx, s, m); err != nil {
		d.couldNotOpen(m, err)
		return false
	} else if !may {
		return ctx.Err() == nil
	}
	started = time.Now()
	s.began = started
	version := d.version()
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	limit := time.AfterFunc(maxRun, func() { cancel(context.DeadlineExceeded) })
	defer limit.Stop()
	ends := started.Add(maxRun)
	s.budget, s.waited = d.poller.opts.budget(), 0
	s.rested = func(took time.Duration) {
		s.waited += took
		if limit.Stop() {
			ends = ends.Add(took)
			limit.Reset(time.Until(ends))
		}
	}
	s.budget.grow = func(ctx context.Context) error {
		// A large run waits for those of other devices. That's none of this one's time: it neither
		// makes it a slow device, nor uses up what the run may take. What it has taken so far does.
		if ctx.Err() != nil || !limit.Stop() {
			s.budget.large = false // it has no token, and is over
			return cmp.Or(context.Cause(ctx), context.DeadlineExceeded)
		}
		began := time.Now()
		defer func() {
			took := time.Since(began)
			s.waited += took
			ends = ends.Add(took)
			limit.Reset(time.Until(ends))
		}()
		select {
		case d.poller.large <- struct{}{}:
			d.poller.holds.begin(d.device.ID, m)
			return nil
		case <-ctx.Done():
			s.budget.large = false // it has no token
			return context.Cause(ctx)
		}
	}
	var chunks []*envelopev1.SnapshotChunk
	before := s.again
	s.pace, s.paused, s.soon = 0, 0, false
	s.quiet, s.wentQuiet, s.left = d.poller.holds.of(d.device.ID, m).Quiet, false, false
	err := s.collect(ctx, m, p, func(chunk *envelopev1.SnapshotChunk) {
		if m != envelopev1.Method_METHOD_SNMP_NEIGHBORS { // whether that's sent depends on when the next one is due
			d.report(version, chunk)
		}
		chunks = append(chunks, chunk)
	})
	how := wentWell
	switch {
	case s.budget.over():
		how = tooLarge
	case s.wentQuiet:
		how = wentQuiet
	case err != nil:
		how = brokeOff
	case s.left:
		how = notDone
	}
	var hold time.Time
	if s.strain != nil && s.strain.cut != nil {
		hold = d.strained(m, s)
	} else {
		hold = d.poller.holds.end(d.device.ID, m, how)
		if how == wentWell && s.strain != nil && !s.strain.toEnd {
			d.mu.Lock()
			d.jobs[m].nothing = 0
			d.mu.Unlock()
		}
	}
	if m == envelopev1.Method_METHOD_SNMP_INTERFACES {
		d.health.kept() // also if it wasn't asked: then it's since when it has waited for that
	}
	again := errors.Is(err, errRestarted)
	if again {
		d.interfacesFirst(m)
	} else {
		d.finished(m, started, s.waited, s.paused, s.pauses(), chunks, s.again-before, err)
		d.wait(m, hold)
		if s.soon {
			d.sooner(m, time.Now().Add(firstRetry), slower)
		}
	}
	if m == envelopev1.Method_METHOD_SNMP_NEIGHBORS {
		for _, chunk := range chunks {
			if again || d.sendCache(chunk) {
				d.report(version, chunk)
			}
		}
	}
	if s.budget.large {
		<-d.poller.large
	}
	return err == nil || again || errors.Is(err, context.DeadlineExceeded)
}

// interfacesFirst has a device's interfaces read next, because it has restarted. They can have other
// numbers now, and nobody could tell its forwarding tables without them. What it hears from its neighbors
// goes by the same numbers, so that's read again too.
//
// If it seems to have restarted each time that anybody looks, it's given some time in between: it's in
// trouble, or its uptime isn't one.
func (d *polled) interfacesFirst(m envelopev1.Method) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.jobs[m].since, d.jobs[m].again = time.Time{}, false
	d.numbered, d.tries = false, 0
	d.anewRound()            // it has enough to do right after a start
	d.limits.forgetVersion() // so what it is comes first
	due := time.Now()
	if d.restarts++; d.restarts > 2 {
		due = due.Add(min(firstRetry<<min(d.restarts-3, 10), maxFDBInterval))
		d.jobs[m].due = due
	}
	for _, m := range []envelopev1.Method{envelopev1.Method_METHOD_SNMP_SYSTEM, envelopev1.Method_METHOD_SNMP_INTERFACES, envelopev1.Method_METHOD_SNMP_LLDP, envelopev1.Method_METHOD_SNMP_CDP, envelopev1.Method_METHOD_SNMP_EDP} {
		if j := d.jobs[m]; j != nil {
			j.due = latest(due, j.hold)
		}
	}
}

// wait keeps a method from running before a time, if there's one.
func (d *polled) wait(m envelopev1.Method, until time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if j := d.jobs[m]; j != nil {
		j.hold, j.due = until, latest(j.due, until)
	}
}

func latest(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// sendCache is whether a reading of the device's neighbor cache has to be sent.
func (d *polled) sendCache(c *envelopev1.SnapshotChunk) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.quick.send(c)
}

// finished remembers how a run went, and works out when the method runs again. waited is how long the
// run did nothing but wait for others or leave the device alone, and paused the same to keep the pace of questions about its VLANs. held is how
// long all pauses between those were, for whatever reason: other devices had to wait for them. repeated is how many requests had to be sent
// again.
func (d *polled) finished(m envelopev1.Method, started time.Time, waited, paused, held time.Duration, chunks []*envelopev1.SnapshotChunk, repeated int, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	j := d.jobs[m]
	again := j.again
	j.since, j.again, j.fresh, j.insisted, j.forAll = time.Time{}, false, false, false, false
	if errors.Is(err, context.Canceled) {
		return // the eye stopped it, which says nothing about the device
	}
	now := time.Now()
	j.started, j.took = started.Add(waited), now.Sub(started)-waited-paused
	j.lasted = j.took + held
	if !d.poller.opts.Together {
		d.rest = now.Add(min(max(j.took, leastRest), mostRest))
	}
	j.health = MethodHealth{Method: m, Started: started, Finished: now, Complete: true}
	anyComplete, missing := false, len(chunks) > 0
	for _, c := range chunks {
		j.health.Complete = j.health.Complete && c.Header.Complete
		anyComplete = anyComplete || c.Header.Complete
		j.health.Errors = append(j.health.Errors, c.Header.Errors...)
		missing = missing && c.Header.Complete && slices.ContainsFunc(c.Header.Errors, isMissing(m))
		d.learn(c)
	}
	if m == envelopev1.Method_METHOD_SNMP_NEIGHBORS {
		d.quick.judge(j.took, j.health.Complete && err == nil, repeated, now)
	}

	if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		d.failed(err, now)
		return // it's still due
	}
	d.failures, d.failure, d.since, d.unread = 0, nil, time.Time{}, time.Time{}
	d.poller.ledger.accepted(d.device.ID)
	if m == envelopev1.Method_METHOD_SNMP_FDB {
		d.restarts = 0
	}
	if d.profile == ProfileAuto { // the device answers, but not what it is
		d.profile = ProfileStandard
		d.addJobs()
	}
	if anyComplete || slices.ContainsFunc(j.health.Errors, isCut) { // how long that one waits is clear already: see strike
		j.slower = 1
	} else {
		j.slower = min(max(j.slower, 1)*2, maxSlowdown)
	}
	every := d.atLeast(m) * time.Duration(j.slower)
	if missing {
		every = max(every, rarely)
	}
	if d.device.FirstLook {
		every = notAgain
	}
	if m == envelopev1.Method_METHOD_SNMP_SYSTEM && now.Before(d.pause) {
		every = min(every, inPause) // so that it's known to be there
	}
	j.due = j.started.Add(every)
	if m == envelopev1.Method_METHOD_SNMP_INTERFACES {
		switch {
		case j.health.Complete:
			d.numbered, d.tries, d.limits.numbered = true, 0, started
			d.limits.numbers, d.limits.radios = radiosFirst(chunks)
		case !d.numbered && d.tries < quickTries:
			// Nobody finds out who's on its ports until this works. It may just not be done starting. If it was too much for the
			// device, that takes longer.
			wait := firstRetry << d.tries
			if slices.ContainsFunc(j.health.Errors, isCut) {
				wait = max(wait, afterCut)
			}
			if soon := started.Add(wait); soon.Before(j.due) {
				j.due = soon
			}
			d.tries++
		}
		// Now it can be asked what it's made of. Everything else comes first.
		if j := d.jobs[envelopev1.Method_METHOD_SNMP_SYSTEM]; j != nil && err == nil && d.limits != nil && d.limits.tried && d.limits.extras[unitsExtra] == nil {
			wait := firstRetry
			if d.device.FirstLook {
				wait = 0 // that's what it's for
			}
			if soon := latest(now.Add(wait), j.hold); soon.Before(j.due) {
				j.due = soon
			}
		}
	}
	if soonest := j.soonest(d.gap()); again && j.slower <= 1 && soonest.Before(j.due) {
		j.due = soonest
	}
}

// atLeast is how far apart two runs of a method begin. One with many pauses hardly takes any of the device's time, but it takes the
// eye's, so after each there's at least as much time without one. d.mu is held.
func (d *polled) atLeast(m envelopev1.Method) time.Duration {
	j := d.jobs[m]
	return max(d.interval(m), share*j.took, 2*j.lasted)
}

// sooner has a method run by a time, unless it's put off for longer. The run before it hasn't failed, it isn't over yet. So slower is
// how much rarer than usual it ran until then, and it stays at that.
func (d *polled) sooner(m envelopev1.Method, by time.Time, slower int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	j := d.jobs[m]
	if j == nil {
		return
	}
	j.slower = slower
	if by.Before(j.due) {
		j.due = latest(by, j.hold)
	}
}

// interval is how often a method runs when all is well.
func (d *polled) interval(m envelopev1.Method) time.Duration {
	if every, ok := d.device.Intervals[m]; ok {
		return every
	}
	if m == envelopev1.Method_METHOD_SNMP_FDB && d.aging > 0 {
		return min(max(d.aging, minFDBInterval), maxFDBInterval)
	}
	if m == envelopev1.Method_METHOD_SNMP_NEIGHBORS && d.quick.on {
		return quickEvery
	}
	return DefaultInterval(m)
}

// backOff is how long a device is left alone after so many failures in a row.
func backOff(first, last time.Duration, failures int) time.Duration {
	wait := first
	for range failures - 1 {
		if wait *= 2; wait >= last {
			break
		}
	}
	return min(wait, last)
}

// asked notes since when a device has failed although it was asked. While the eye is in another network, or may not send anything, nothing is found
// out about a login. d.failure is the newest one.
func (d *polled) asked(now time.Time) {
	switch d.failure.Code {
	case envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_GUARD, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE:
		d.unread = time.Time{}
	default:
		if d.unread.IsZero() {
			d.unread = now
		}
	}
}

// failed gives a device that can't be read some time.
func (d *polled) failed(err error, now time.Time) {
	d.failure = snapshotError(err)
	d.display = reportAddresses(d.failure, err)
	d.anewRound() // everything is due once it's back
	if d.failures == 0 {
		d.since = now
	}
	d.asked(now)
	first, last := firstRetry, lastRetry
	switch d.failure.Code {
	case envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_GUARD, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE:
		last = firstRetry // it's not the device's fault, and can be over any moment
	case envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE:
		// If it's only that nobody was sent anything, nobody has refused anything either.
		if !d.device.Tied || d.failure.Code == envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH {
			first, last = firstRetryRefused, lastRetryRefused
		}
	}
	d.failures++
	d.retry = now.Add(backOff(first, last, d.failures))
	if d.back && d.failure.Code == envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE {
		d.retry = now // that was before the eye came back
	}
	d.back = false
	switch {
	case d.changing():
		d.poller.ledger.keep(d.device.ID)
		d.retry = latest(d.retry, d.poller.ledger.next(d.device.ID, oldLogin, now))
	case d.failure.Code == envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH && !d.device.FirstLook:
		d.poller.ledger.refused(d.device.ID, refusedLogin{Since: d.since, Until: d.retry, Failures: d.failures, Code: int32(d.failure.Code), Problem: d.failure.Message, Sent: []time.Time{now}})
	}
	if !d.device.FirstLook {
		return
	}
	switch d.failure.Code {
	case envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_GUARD, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE:
		// Nothing was sent.
	case envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE:
		d.over = true
	default:
		d.over = d.failures >= firstLookTries
	}
}

// mainTables is what's missing when a device has nothing at all for a method.
var mainTables = map[envelopev1.Method]string{
	envelopev1.Method_METHOD_SNMP_ADDRESSES: ipAddrTable.name,
	envelopev1.Method_METHOD_SNMP_LLDP:      lldpRemTable.name,
	envelopev1.Method_METHOD_SNMP_CDP:       cdpCacheTable.name,
	envelopev1.Method_METHOD_SNMP_EDP:       extremeEdpTable.name,
	envelopev1.Method_METHOD_SNMP_FDB:       dot1dTpFdbTable.name,
	envelopev1.Method_METHOD_SNMP_NEIGHBORS: ipNetToMediaTable.name,
}

func isMissing(m envelopev1.Method) func(*envelopev1.SnapshotError) bool {
	return func(e *envelopev1.SnapshotError) bool {
		return e.Code == envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_UNSUPPORTED && e.GetSubject() == mainTables[m]
	}
}

// learn takes from a snapshot what decides how the device is read from now on.
func (d *polled) learn(c *envelopev1.SnapshotChunk) {
	switch rows := c.Rows.(type) {
	case *envelopev1.SnapshotChunk_SnmpSystem:
		if !c.Header.Complete {
			return
		}
		changed := false
		pen := uint32(0)
		validID := false
		if s := rows.SnmpSystem.GetSysObjectId(); s == "" {
			validID = true
		} else if id, err := oid.Parse(s); err == nil {
			pen = enterpriseOf(id)
			validID = true
		}
		if validID && (!d.enterpriseSet || pen != d.enterprise) {
			if d.enterpriseSet && d.limits != nil {
				d.limits.another()
			}
			d.enterprise, d.enterpriseSet = pen, true
			if d.limits != nil {
				d.limits.enterprise, d.limits.enterpriseSet = pen, true
			}
			changed = true
		}
		if d.device.Profile == ProfileAuto {
			if found := detect(rows.SnmpSystem); found != d.profile {
				if d.profile != "" && d.limits != nil {
					d.limits.another()
				}
				d.profile = found
				changed = true
			}
		}
		if changed && d.profile != "" {
			d.addJobs()
		}
	case *envelopev1.SnapshotChunk_SnmpInterfaces:
		switch {
		case len(rows.SnmpInterfaces.Interfaces) > 0:
			d.sees = showsPorts
		case c.Header.Complete && d.sees == portsUnknown:
			d.sees = noPorts
		}
		if d.changing() {
			d.poller.ledger.saw(d.device.ID, d.device.Change.ID, d.sees)
		}
		if !c.Header.Complete && len(rows.SnmpInterfaces.Vlans) == 0 {
			return
		}
		if len(rows.SnmpInterfaces.BridgePorts) == 0 && len(rows.SnmpInterfaces.Vlans) == 0 {
			d.vlans = nil // it isn't a switch
			return
		}
		d.vlans = map[uint32]bool{}
		for _, v := range rows.SnmpInterfaces.Vlans {
			if v.Ports == nil || len(v.Ports.EgressBridgePorts)+len(v.Ports.EgressIfIndexes) > 0 {
				d.vlans[v.VlanId] = true
			}
		}
	case *envelopev1.SnapshotChunk_SnmpFdb:
		if s := rows.SnmpFdb.AgingTimeSeconds; s != nil {
			d.aging = time.Duration(*s) * time.Second
		}
	case *envelopev1.SnapshotChunk_SnmpNeighbors:
		d.quick.see(d.subnets, c)
	case *envelopev1.SnapshotChunk_SnmpAddresses:
		if !c.Header.Complete {
			return
		}
		if c.Header.Target.GetDevice().Context == nil {
			d.subnets, d.quick.own = nil, map[netip.Addr]bool{} // the first of the run's snapshots
		}
		for _, a := range rows.SnmpAddresses.Addresses {
			ip, ok := netip.AddrFromSlice(a.Ip)
			d.quick.own[ip.Unmap()] = true
			if ok && a.PrefixLength != nil && !ip.IsLoopback() {
				if p, err := ip.Prefix(int(*a.PrefixLength)); err == nil {
					d.subnets = append(d.subnets, p)
				}
			}
		}
	}
}
