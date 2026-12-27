package snmp

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io/fs"
	"log/slog"
	"maps"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/singlemib"
	"github.com/melonsmasher/panoptes/internal/singlemib/makers"
	"github.com/melonsmasher/panoptes/internal/snmp/oid"
)

const (
	// DefaultSingleParallel is how many single devices may be read at the same time.
	DefaultSingleParallel = 16

	singleReadTimeout    = 15 * time.Second
	singleMaxRepetitions = 8
	singleMaxRows        = 256
	singleMaxStorageRows = 1024
	singleMaxCells       = 4096
	singleMaxText        = 1024
	singleMaxOID         = 256

	singleIntervalUPS     = time.Minute
	singleIntervalStorage = 5 * time.Minute
	singleIntervalPrinter = 15 * time.Minute

	singleFirstBackoff = time.Minute
	singleMaxBackoff   = time.Hour
)

// singleColumnSpec is one column of a singlemib.Object with its parsed numeric OID.
type singleColumnSpec struct {
	name     string
	oid      oid.OID
	kind     singlemib.ValueKind
	optional bool
}

type singleObjectSpec struct {
	name    string
	width   int
	columns []singleColumnSpec
}

// singleSpecsFor returns the MIB objects to read for a single-device kind, derived directly from
// internal/singlemib.Objects() with no separate OID list. Columns within a table are walked in
// ascending numeric OID order.
func singleSpecsFor(kind enrollv1.SingleDevice_Kind) []singleObjectSpec {
	var out []singleObjectSpec
	for _, o := range singlemib.Objects() {
		if o.Kind != kind {
			continue
		}
		cols := make([]singleColumnSpec, 0, len(o.Columns))
		for _, c := range o.Columns {
			cols = append(cols, singleColumnSpec{
				name:     c.Name,
				oid:      oid.MustParse(c.OID),
				kind:     c.Kind,
				optional: c.Optional,
			})
		}
		slices.SortFunc(cols, func(a, b singleColumnSpec) int {
			// What it is and what it's called say which rows to keep.
			first := func(c singleColumnSpec) int { return slices.Index([]string{"hrStorageDescr", "hrStorageType"}, c.name) }
			return cmp.Or(-cmp.Compare(first(a), first(b)), slices.Compare(a.oid, b.oid), cmp.Compare(a.name, b.name))
		})
		out = append(out, singleObjectSpec{
			name:    o.Name,
			width:   o.Width,
			columns: cols,
		})
	}
	return out
}

// DefaultSingleInterval returns the polling interval for a single-device kind.
func DefaultSingleInterval(kind enrollv1.SingleDevice_Kind) time.Duration {
	switch kind {
	case enrollv1.SingleDevice_KIND_UPS:
		return singleIntervalUPS
	case enrollv1.SingleDevice_KIND_STORAGE:
		return singleIntervalStorage
	case enrollv1.SingleDevice_KIND_PRINTER:
		return singleIntervalPrinter
	default:
		return 0
	}
}

// SingleDevice is one explicitly approved printer, UPS, or storage box to read over SNMP.
type SingleDevice struct {
	Target      *envelopev1.SingleTarget
	Kind        enrollv1.SingleDevice_Kind
	Address     netip.AddrPort
	Credentials Credentials
	EngineID    []byte
	MAC         net.HardwareAddr
	Ways        Ways
	Interval    time.Duration
	Timeout     time.Duration
	// KnownMaker is who made it, if it's one of package makers.
	KnownMaker string

	asked *ownAsked // when it was last asked at that maker's place. Without one, it always is.
}

// ownGroups are the answers from a maker's own place, if there are any. Without one, nothing is said about it.
func (r *reading) ownGroups(d *SingleDevice, groups []*envelopev1.Group, seq uint64) (out []*envelopev1.Group) {
	up := uint64(0)
	for _, g := range groups {
		if g.GetMibObject() == "sysUpTime" && g.GetComplete() && len(g.GetCells()) == 1 {
			up = uint64(max(g.GetCells()[0].GetNumber(), 0)) //nolint:gosec // it's never negative
		}
	}
	if len(makers.Of(d.KnownMaker)) == 0 || !d.asked.due(up, 0) {
		return nil
	}
	d.asked.begins()
	model, version := r.own(d.KnownMaker)
	if d.asked.ends(!r.over()); r.over() {
		return nil
	}
	for _, x := range []struct{ name, text string }{{singlemib.OwnVersion, version}, {singlemib.OwnModel, model}} {
		if x.text != "" {
			out = append(out, &envelopev1.Group{
				MibObject: x.name, Sequence: seq, ObservedAt: timestamppb.Now(), Complete: true,
				Cells: []*envelopev1.Cell{{Column: x.name, Value: &envelopev1.Cell_Text{Text: trimUTF8Bytes(x.text, 200)}}},
			})
		}
	}
	return out
}

func (d *SingleDevice) address() netip.AddrPort {
	return netip.AddrPortFrom(d.Address.Addr().Unmap(), cmp.Or(d.Address.Port(), DefaultPort))
}

func (d *SingleDevice) interval() time.Duration {
	if d.Interval >= minGap {
		return d.Interval
	}
	return cmp.Or(DefaultSingleInterval(d.Kind), singleIntervalPrinter)
}

func (d *SingleDevice) validate() error {
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if d.Target == nil || d.Target.GetDeviceId() == "" || d.Target.GetAddressSpaceId() == "" || d.Target.GetApprovalGeneration() == "" {
		bad("single device target is incomplete")
	}
	id := d.Target.GetDeviceId()
	if d.Kind < enrollv1.SingleDevice_KIND_PRINTER || d.Kind > enrollv1.SingleDevice_KIND_STORAGE {
		bad("single device %q: unknown kind %v", id, d.Kind)
	}
	if a := d.Address.Addr(); !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		bad("single device %q: %v isn't the address of a device", id, a)
	}
	if d.Target != nil {
		if tip, ok := netip.AddrFromSlice(d.Target.GetIp()); !ok || tip.Unmap() != d.Address.Addr().Unmap() {
			bad("single device %q: target IP does not match address", id)
		}
		if p := d.Target.GetPort(); p == 0 || p > 65535 || uint32(d.address().Port()) != p {
			bad("single device %q: target port %d does not match address port %d", id, p, d.address().Port())
		}
	}
	if n := len(d.MAC); n != 0 && n != 6 {
		bad("single device %q: its MAC address has %d bytes", id, n)
	}
	if n := len(d.EngineID); n != 0 && (n < minEngineID || n > maxEngineID) {
		bad("single device %q: its engine ID has %d bytes", id, n)
	}
	if err := d.Credentials.validate(); err != nil {
		bad("single device %q: %w", id, err)
	}
	if d.Timeout < 0 {
		bad("single device %q: timeout is negative", id)
	}
	if d.Interval != 0 && d.Interval < minGap {
		bad("single device %q: interval %v is shorter than %v", id, d.Interval, minGap)
	}
	return errors.Join(errs...)
}

// SingleConfig is the set of single devices an eye is approved to read.
type SingleConfig struct {
	Version uint64
	Devices []SingleDevice
	Exclude []netip.Prefix
}

// Validate checks a SingleConfig before Apply.
func (c *SingleConfig) Validate() error {
	var errs []error
	ids := map[string]bool{}
	gens := map[string]bool{}
	for i := range c.Devices {
		d := &c.Devices[i]
		errs = append(errs, d.validate())
		if id := d.Target.GetDeviceId(); id != "" {
			if ids[id] {
				errs = append(errs, fmt.Errorf("single device %q is listed twice", id))
			}
			ids[id] = true
		}
		if gen := d.Target.GetApprovalGeneration(); gen != "" {
			if gens[gen] {
				errs = append(errs, fmt.Errorf("approval generation %q is listed twice", gen))
			}
			gens[gen] = true
		}
	}
	for _, p := range c.Exclude {
		if !p.IsValid() {
			errs = append(errs, fmt.Errorf("exclusion: %v isn't a prefix", p))
		}
	}
	return errors.Join(errs...)
}

func (c *SingleConfig) excludes(d *SingleDevice) bool {
	at := d.address().Addr()
	for _, p := range c.Exclude {
		if p.Contains(at) {
			return true
		}
	}
	return false
}

// SingleLocks serializes scheduled polls and one-shot tests targeting the same IP address so at
// most one SNMP read runs against a device at once.
type SingleLocks struct {
	mu    sync.Mutex
	gates map[netip.Addr]*singleAddrGate
}

type singleAddrGate struct {
	ch   chan struct{}
	refs int
}

// NewSingleLocks creates a per-address lock table shared between a SinglePoller and TestSingle.
func NewSingleLocks() *SingleLocks {
	return &SingleLocks{gates: map[netip.Addr]*singleAddrGate{}}
}

func (l *SingleLocks) acquire(ctx context.Context, addr netip.Addr) (func(), error) {
	if l == nil {
		return func() {}, nil
	}
	addr = addr.Unmap()
	l.mu.Lock()
	if l.gates == nil {
		l.gates = map[netip.Addr]*singleAddrGate{}
	}
	g := l.gates[addr]
	if g == nil {
		g = &singleAddrGate{ch: make(chan struct{}, 1)}
		l.gates[addr] = g
	}
	g.refs++
	l.mu.Unlock()

	releaseRef := func() {
		l.mu.Lock()
		g.refs--
		if g.refs == 0 {
			delete(l.gates, addr)
		}
		l.mu.Unlock()
	}

	select {
	case g.ch <- struct{}{}:
		return func() {
			<-g.ch
			releaseRef()
		}, nil
	case <-ctx.Done():
		releaseRef()
		return nil, context.Cause(ctx)
	}
}

// SingleOptions configures a SinglePoller.
type SingleOptions struct {
	Guard  func() error
	Report func(Result)
	WhoHas func(context.Context, netip.Addr) ([]net.HardwareAddr, error)
	Way    func(netip.Addr, Ways) (int, error)
	// May is Options.May.
	May       func(ctx context.Context, device string, to netip.Addr) error
	Log       *slog.Logger
	Locks     *SingleLocks
	Parallel  int
	StateFile string

	// noStagger disables initial schedule staggering (tests only).
	noStagger bool
	dial      dialer
}

const (
	// seqAhead is how far ahead of the clock the numbers of readings are reserved. So one write is enough for that long, however many
	// devices there are, and not one for each reading: the eye may run from an SD card, and each write waits for it.
	seqAhead = uint64(time.Hour / time.Second)
	// seqSpare is how many numbers are reserved at least, for when the clock was set back. Then they only go up by one each time.
	seqSpare = 120
)

// singleSeqStore numbers the readings of each approval generation. The server drops a reading whose number isn't higher than that of the last
// one, so they never go back: not after a crash, and not if the clock is set back.
//
// A number is the time in Unix seconds, or one more than the last one if that's higher. The file says up to where they're reserved, and no
// reading has a higher one. An eye that has crashed goes on after that. If the file is gone, damaged or an old copy, the clock is still
// ahead of whatever was used.
type singleSeqStore struct {
	mu   sync.Mutex
	path string
	log  *slog.Logger
	now  func() time.Time
	put  func(path string, v any) error
	// reserved is what's in the file, and used is the last number of each generation, or the last that an eye before this one can have used.
	reserved map[string]uint64
	used     map[string]uint64
}

func openSingleSeqStore(path string, log *slog.Logger) *singleSeqStore {
	s := &singleSeqStore{path: path, log: log, now: time.Now, put: writeDurableJSON, reserved: map[string]uint64{}, used: map[string]uint64{}}
	if path == "" {
		return s
	}
	if left, err := filepath.Glob(filepath.Join(filepath.Dir(path), seqTemporary)); err == nil {
		for _, name := range left { // the power has failed during a write
			_ = os.Remove(name)
		}
	}
	raw, err := os.ReadFile(path) //nolint:gosec // eye's own state file
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return s
	case err == nil && len(bytes.TrimSpace(raw)) == 0:
		err = errors.New("file is empty")
	case err == nil:
		if err = json.Unmarshal(raw, &s.reserved); err == nil && s.reserved == nil {
			err = errors.New("JSON value is null")
		}
	}
	if err != nil {
		if s.log != nil {
			s.log.Warn("single-device sequence state couldn't be read; treating it as empty", "path", s.path, "error", err)
		}
		s.reserved = map[string]uint64{}
	}
	s.used = maps.Clone(s.reserved)
	return s
}

// reserve returns the number of the next reading, before anything is sent. If that's beyond what's reserved, the file is written first, for all
// generations at once. If that fails, there's no number, and the caller skips this reading and tries again at the next interval.
func (s *singleSeqStore) reserve(generation string) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	clock := uint64(max(s.now().Unix(), 1))
	next := s.used[generation] + 1
	if next == 0 {
		return 0, errors.New("snmp: single-device sequence overflow")
	}
	next = max(next, clock)
	if s.path != "" && next > s.reserved[generation] {
		ahead := maps.Clone(s.reserved)
		ahead[generation] = next
		for g, until := range ahead {
			last := s.used[g]
			if g == generation {
				last = next
			}
			ahead[g] = max(until, clock+seqAhead, last+min(seqSpare, math.MaxUint64-last))
		}
		if err := s.put(s.path, ahead); err != nil {
			return 0, fmt.Errorf("snmp: persisting single-device sequence: %w", err)
		}
		s.reserved = ahead
	}
	s.used[generation] = next
	return next, nil
}

// release gives back what's reserved and wasn't used. Otherwise, the next eye would be ahead of the clock for up to an hour. If it can't be
// written, that's all that happens.
func (s *singleSeqStore) release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path == "" || len(s.reserved) == 0 || maps.Equal(s.reserved, s.used) {
		return
	}
	if used := maps.Clone(s.used); s.put(s.path, used) == nil {
		s.reserved = used
	}
}

// seen is whether a generation was read before, by this eye or one before it.
func (s *singleSeqStore) seen(generation string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.used[generation] > 0
}

// prune drops obsolete generations that are no longer in the config.
func (s *singleSeqStore) prune(active map[string]bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	gone := func(g string, _ uint64) bool { return !active[g] }
	maps.DeleteFunc(s.used, gone)
	before := len(s.reserved)
	if maps.DeleteFunc(s.reserved, gone); len(s.reserved) < before && s.path != "" {
		_ = s.put(s.path, s.reserved)
	}
}

// seqTemporary is what the file is called while it's written.
const seqTemporary = ".single-seq-*"

func writeDurableJSON(path string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, seqTemporary)
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil { //nolint:gosec // eye's own directory
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// SinglePoller polls explicitly approved single devices, each on its own schedule.
type SinglePoller struct {
	opts  SingleOptions
	slots chan struct{}
	locks *SingleLocks
	seqs  *singleSeqStore

	applying sync.Mutex

	mu       sync.Mutex
	version  uint64
	devices  map[string]*singlePolled // by approval generation
	excluded map[string]string        // by device ID -> reason without trailing period
}

// NewSinglePoller creates a poller for single devices. It sends nothing until Apply is called.
func NewSinglePoller(opts SingleOptions) (*SinglePoller, error) {
	if opts.Guard == nil || opts.Report == nil {
		return nil, errors.New("snmp: the single-device poller needs a guard and a report callback")
	}
	if opts.Parallel < 0 {
		return nil, errors.New("snmp: negative parallelism")
	}
	locks := opts.Locks
	if locks == nil {
		locks = NewSingleLocks()
	}
	return &SinglePoller{
		opts:     opts,
		slots:    make(chan struct{}, cmp.Or(opts.Parallel, DefaultSingleParallel)),
		locks:    locks,
		seqs:     openSingleSeqStore(opts.StateFile, opts.Log),
		devices:  map[string]*singlePolled{},
		excluded: map[string]string{},
	}, nil
}

// Stopped returns, per device ID, why the poller is not currently reading an approved single
// device (plain words without a trailing period). Devices being read normally are omitted.
func (p *SinglePoller) Stopped() map[string]string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]string, len(p.excluded))
	for id, why := range p.excluded {
		out[id] = why
	}
	for _, sp := range p.devices {
		if why := sp.stoppedReason(); why != "" {
			out[sp.device.Target.GetDeviceId()] = why
		}
	}
	return out
}

// Apply puts a SingleConfig in force. Unchanged approvals continue undisturbed; removed or changed
// generations stop cleanly.
func (p *SinglePoller) Apply(cfg SingleConfig) error {
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("snmp: single config version %d: %w", cfg.Version, err)
	}
	p.applying.Lock()
	defer p.applying.Unlock()

	want := map[string]SingleDevice{}
	active := map[string]bool{}
	excluded := map[string]string{}
	for _, d := range cfg.Devices {
		gen := d.Target.GetApprovalGeneration()
		active[gen] = true
		if cfg.excludes(&d) {
			excluded[d.Target.GetDeviceId()] = "its address is excluded"
			continue
		}
		want[gen] = d
	}
	p.stop(func(sp *singlePolled) bool {
		next, ok := want[sp.gen]
		return !ok || !sameSingleDevice(sp.device, next)
	})
	p.seqs.prune(active)

	p.mu.Lock()
	defer p.mu.Unlock()
	p.version = cfg.Version
	p.excluded = excluded
	for gen, d := range want {
		if p.devices[gen] == nil {
			p.devices[gen] = p.start(d)
		}
	}
	return nil
}

func sameSingleDevice(a, b SingleDevice) bool {
	return proto.Equal(a.Target, b.Target) &&
		a.Kind == b.Kind &&
		a.Address == b.Address &&
		reflect.DeepEqual(a.Credentials, b.Credentials) &&
		bytes.Equal(a.EngineID, b.EngineID) &&
		bytes.Equal(a.MAC, b.MAC) &&
		reflect.DeepEqual(a.Ways, b.Ways) &&
		a.Interval == b.Interval &&
		a.Timeout == b.Timeout &&
		a.KnownMaker == b.KnownMaker
}

// PollNow wakes every active, non-halted single device so it polls as soon as a concurrency slot is
// free, without waiting for the remainder of its polling interval or restart stagger.
func (p *SinglePoller) PollNow() (started, already int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, d := range p.devices {
		if d.halted {
			continue
		}
		select {
		case d.wake <- struct{}{}:
			started++
		default:
			already++
		}
	}
	return started, already
}

// Stop stops all single-device polling goroutines and waits for them to finish.
func (p *SinglePoller) Stop() {
	p.applying.Lock()
	defer p.applying.Unlock()
	p.stop(func(*singlePolled) bool { return true })
	p.seqs.release()
}

func (p *SinglePoller) stop(which func(*singlePolled) bool) {
	p.mu.Lock()
	var stopped []*singlePolled
	for gen, d := range p.devices {
		if which(d) {
			d.cancel()
			stopped = append(stopped, d)
			delete(p.devices, gen)
		}
	}
	p.mu.Unlock()
	for _, d := range stopped {
		<-d.done
	}
}

type singlePolled struct {
	poller *SinglePoller
	gen    string
	device SingleDevice
	cancel context.CancelFunc
	done   chan struct{}
	wake   chan struct{}

	sentry   *sentry
	limits   *limits
	pinned   []byte // locally pinned verified v3 engine ID
	asked    ownAsked
	failures int
	halted   bool

	stoppedMu sync.Mutex
	stopped   string
}

func (sp *singlePolled) setStopped(why string) {
	sp.stoppedMu.Lock()
	sp.stopped = why
	sp.stoppedMu.Unlock()
}

func (sp *singlePolled) stoppedReason() string {
	sp.stoppedMu.Lock()
	defer sp.stoppedMu.Unlock()
	return sp.stopped
}

func (p *SinglePoller) start(d SingleDevice) *singlePolled {
	ctx, cancel := context.WithCancel(context.Background())
	sp := &singlePolled{
		poller: p,
		gen:    d.Target.GetApprovalGeneration(),
		device: d,
		cancel: cancel,
		done:   make(chan struct{}),
		wake:   make(chan struct{}, 1),
		sentry: newSentry(p.opts.Guard),
		limits: newLimits(singleMaxRepetitions),
		pinned: bytes.Clone(d.EngineID),
	}
	go sp.run(ctx)
	return sp
}

func singleStagger(gen string, interval time.Duration) time.Duration {
	if interval <= 0 {
		return 0
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(gen))
	return time.Duration(h.Sum64() % uint64(interval)) //nolint:gosec // interval > 0
}

func (sp *singlePolled) run(ctx context.Context) {
	defer close(sp.done)
	interval := sp.device.interval()
	// Stagger already-polled generations across their interval after an eye restart; a newly
	// approved generation polls right away (still bounded by the concurrency semaphore).
	if !sp.poller.opts.noStagger && sp.poller.seqs.seen(sp.gen) {
		if wait := singleStagger(sp.gen, interval); wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			case <-sp.wake:
				timer.Stop()
			}
		}
	}
	for ctx.Err() == nil && !sp.halted {
		select {
		case <-ctx.Done():
			return
		case sp.poller.slots <- struct{}{}:
			delay := sp.pollOnce(ctx, interval)
			<-sp.poller.slots
			if sp.halted || ctx.Err() != nil {
				return
			}
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			case <-sp.wake:
				timer.Stop()
			}
		}
	}
}

func (sp *singlePolled) pollOnce(ctx context.Context, interval time.Duration) time.Duration {
	if err := sp.sentry.check(); err != nil {
		// Hostguard is down or held: wait up to 1m without burning sequence numbers.
		sp.setStopped("hostguard doesn't cover this device's interface")
		return singleFirstBackoff
	}

	readCtx, cancel := context.WithTimeout(ctx, singleReadTimeout)
	defer cancel()

	if may := mayGo(readCtx, sp.poller.opts.May, sp.device.Target.GetDeviceId(), sp.device.address().Addr()); may != nil {
		if err := may(); err != nil {
			sp.setStopped(snapshotError(err).GetMessage())
			return singleFirstBackoff
		}
	}
	unlock, err := sp.poller.locks.acquire(readCtx, sp.device.address().Addr())
	if err != nil {
		return singleFirstBackoff
	}
	defer unlock()

	seq, err := sp.poller.seqs.reserve(sp.gen)
	if err != nil {
		// Disk full or state file unwritable: skip this reading without halting and try again next interval.
		sp.setStopped("the eye couldn't save its reading count because its disk is full or unwritable")
		return interval
	}

	sp.poller.mu.Lock()
	version := sp.poller.version
	sp.poller.mu.Unlock()

	d := sp.device
	d.EngineID, d.asked = sp.pinned, &sp.asked
	chunk, outcome := readSingle(readCtx, d, seq, sp.limits, sp.sentry, sp.poller.opts.WhoHas, sp.poller.opts.Way, sp.poller.opts.May, sp.poller.opts.dial)
	if ctx.Err() != nil {
		return 0
	}
	if outcome.signedEngine != nil && len(sp.pinned) == 0 {
		sp.pinned = bytes.Clone(outcome.signedEngine.GetId())
	}
	sp.poller.opts.Report(Result{ConfigVersion: version, Snapshot: chunk})

	switch {
	case outcome.otherDevice:
		// Back off and retry rather than halting permanently on one unsigned/forged answer:
		// pinned v3 wire.check blocks signed PDUs to any other engine, and v2c checkSingleMAC
		// runs before any SNMP packet is sent.
		sp.setStopped("another device answered at this address, so the login wasn't sent")
		sp.failures++
		wait := firstRetryRefused << min(sp.failures-1, 6)
		return min(wait, singleMaxBackoff)
	case outcome.noMACCheck:
		sp.setStopped("the eye has no way to check this device's MAC address")
		sp.failures++
		wait := max(interval, singleFirstBackoff) << min(sp.failures-1, 6)
		return min(wait, singleMaxBackoff)
	case outcome.guardFailed:
		sp.setStopped("hostguard doesn't cover this device's interface")
		return singleFirstBackoff
	case outcome.authFailed:
		sp.setStopped("")
		sp.failures++
		wait := firstRetryRefused << min(sp.failures-1, 6)
		return min(wait, singleMaxBackoff)
	case outcome.transportFailed:
		sp.setStopped("")
		sp.failures++
		wait := max(interval, singleFirstBackoff) << min(sp.failures-1, 6)
		return min(wait, singleMaxBackoff)
	default:
		sp.setStopped("")
		sp.failures = 0
		return interval
	}
}

type singleOutcome struct {
	signedEngine    *envelopev1.SnmpEngine
	authFailed      bool
	otherDevice     bool
	guardFailed     bool
	noMACCheck      bool
	transportFailed bool
}

// SingleTestOptions configures a one-shot login test against a single device.
type SingleTestOptions struct {
	Device  SingleDevice
	Exclude []netip.Prefix
	Guard   func() error
	WhoHas  func(context.Context, netip.Addr) ([]net.HardwareAddr, error)
	Way     func(netip.Addr, Ways) (int, error)
	// May is Options.May.
	May   func(ctx context.Context, device string, to netip.Addr) error
	Locks *SingleLocks
	dial  dialer
}

// SingleTestReport is the sanitized outcome of a one-shot single-device login test.
type SingleTestReport struct {
	Failure *envelopev1.SnapshotError
	Engine  *envelopev1.SnmpEngine
	Groups  []*envelopev1.Group
}

// TestSingle performs one bounded (<=15s) read of a single device without persisting sequences or
// publishing snapshots. Never caches credentials or puts them in errors.
func TestSingle(ctx context.Context, opts SingleTestOptions) (SingleTestReport, error) {
	if opts.Guard == nil {
		return SingleTestReport{}, errors.New("snmp: single test needs a guard")
	}
	d := opts.Device
	if err := d.Credentials.validate(); err != nil {
		return SingleTestReport{}, err
	}
	if a := d.Address.Addr(); !a.IsValid() || a.IsUnspecified() || a.IsMulticast() {
		return SingleTestReport{}, errors.New("snmp: invalid target address")
	}
	if d.Kind < enrollv1.SingleDevice_KIND_PRINTER || d.Kind > enrollv1.SingleDevice_KIND_STORAGE {
		return SingleTestReport{}, fmt.Errorf("snmp: unknown single device kind %v", d.Kind)
	}
	at := d.address().Addr()
	for _, p := range opts.Exclude {
		if p.IsValid() && p.Contains(at) {
			return SingleTestReport{}, ErrExcluded
		}
	}
	if d.Target == nil {
		d.Target = &envelopev1.SingleTarget{
			DeviceId:           "test",
			AddressSpaceId:     "test",
			Ip:                 at.AsSlice(),
			Port:               uint32(d.address().Port()),
			ApprovalGeneration: "test",
		}
	}
	readCtx, cancel := context.WithTimeout(ctx, singleReadTimeout)
	defer cancel()

	unlock, err := opts.Locks.acquire(readCtx, at)
	if err != nil {
		return SingleTestReport{Failure: snapshotError(err)}, nil
	}
	defer unlock()

	chunk, outcome := readSingle(readCtx, d, 1, newLimits(singleMaxRepetitions), newSentry(opts.Guard), opts.WhoHas, opts.Way, opts.May, opts.dial)
	report := SingleTestReport{
		Engine: outcome.signedEngine,
		Groups: chunk.GetSingle().GetGroups(),
	}
	if errs := chunk.GetHeader().GetErrors(); len(errs) > 0 && (outcome.authFailed || outcome.otherDevice || outcome.guardFailed || outcome.transportFailed) {
		report.Failure = pickSingleFailure(errs)
	}
	return report, nil
}

func pickSingleFailure(errs []*envelopev1.SnapshotError) *envelopev1.SnapshotError {
	for _, want := range []envelopev1.SnapshotErrorCode{
		envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE,
		envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH,
		envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_GUARD,
		envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT,
	} {
		for _, e := range errs {
			if e.GetCode() == want {
				return e
			}
		}
	}
	return errs[0]
}

// readSingle executes one poll of a single device, reading only the objects defined in singlemib.Objects().
func readSingle(
	ctx context.Context,
	d SingleDevice,
	seq uint64,
	l *limits,
	snt *sentry,
	whoHas func(context.Context, netip.Addr) ([]net.HardwareAddr, error),
	wayFn func(netip.Addr, Ways) (int, error),
	may func(ctx context.Context, device string, to netip.Addr) error,
	dial dialer,
) (*envelopev1.SnapshotChunk, singleOutcome) {
	started := time.Now()
	var out singleOutcome

	dev := Device{
		ID:          d.Target.GetDeviceId(),
		Address:     d.address(),
		Credentials: d.Credentials,
		EngineID:    d.EngineID,
		MAC:         d.MAC,
		Ways:        d.Ways,
		Timeout:     cmp.Or(d.Timeout, DefaultTimeout),
	}
	s, err := openSingleSession(ctx, &dev, l, snt, whoHas, wayFn, may, dial)
	if err != nil {
		if errors.Is(err, errNoMACCheck) {
			out.noMACCheck = true
		}
		e := snapshotError(err)
		classifySingleFailure(e, &out)
		return singleChunk(d.Target, seq, started, nil, []*envelopev1.SnapshotError{e}, false, nil), out
	}
	defer s.close()
	s.tries = 3

	r := s.reading(ctx, place{})
	specs := singleSpecsFor(d.Kind)
	var groups []*envelopev1.Group
	var groupErrs []*envelopev1.SnapshotError
	allComplete := true
	anyComplete := false
	anyRead := false

	for _, spec := range specs {
		if r.over() || ctx.Err() != nil {
			allComplete = false
			break
		}
		g, gErr := r.readSingleObject(spec, seq)
		if r.stopped != nil {
			allComplete = false
			break
		}
		if gErr != nil {
			groupErrs = append(groupErrs, gErr)
		}
		if g != nil {
			if g.GetComplete() {
				anyComplete = true
				if len(g.GetCells()) > 0 {
					anyRead = true
				}
			} else {
				allComplete = false
			}
			groups = append(groups, g)
		}
	}

	if d.Kind == enrollv1.SingleDevice_KIND_UPS {
		onBattery := false
		for _, g := range groups {
			if g.GetMibObject() == "upsOutputSource" && g.GetComplete() && len(g.GetCells()) == 1 && g.GetCells()[0].GetNumber() == 5 {
				onBattery = true
				break
			}
		}
		if !onBattery {
			for _, g := range groups {
				if g.GetMibObject() == "upsEstimatedMinutesRemaining" && g.GetComplete() && len(g.GetCells()) == 1 && g.GetCells()[0].GetNumber() == 0 {
					g.Cells = nil
				}
			}
		}
	}

	var errs []*envelopev1.SnapshotError
	if r.stopped != nil {
		if errors.Is(r.stopped, errNoMACCheck) {
			out.noMACCheck = true
		}
		e := snapshotError(r.stopped)
		errs = append(errs, e)
		classifySingleFailure(e, &out)
		allComplete = false
	}
	if r.closed != nil {
		e := snapshotError(r.closed)
		errs = append(errs, e)
		classifySingleFailure(e, &out)
		allComplete = false
	}
	for _, e := range groupErrs {
		if e.GetCode() == envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH && anyRead {
			e = proto.Clone(e).(*envelopev1.SnapshotError)
			e.Code = envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER
		}
		errs = append(errs, e)
		switch e.GetCode() {
		case envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE:
			out.otherDevice = true
		case envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH:
			out.authFailed = true
		case envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_GUARD:
			out.guardFailed = true
		}
	}
	if ctx.Err() != nil {
		out.transportFailed = true
		if !slices.ContainsFunc(errs, func(e *envelopev1.SnapshotError) bool {
			return e.GetCode() == envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT
		}) {
			errs = append(errs, snapshotError(ctx.Err()))
		}
	}
	complete := allComplete && len(errs) == 0 && ctx.Err() == nil
	if !complete && !anyComplete && !out.authFailed && !out.otherDevice && !out.guardFailed {
		out.transportFailed = true
	}
	if complete && anyRead {
		groups = append(groups, r.ownGroups(&d, groups, seq)...) // whatever comes of this, the rest is what it is
	}
	// Header.SnmpEngine is set ONLY when at least one verified, signed SNMPv3 response arrived.
	if s.engine != nil {
		out.signedEngine = s.engine
	}
	return singleChunk(d.Target, seq, started, groups, errs, complete, out.signedEngine), out
}

func classifySingleFailure(e *envelopev1.SnapshotError, out *singleOutcome) {
	switch e.GetCode() {
	case envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE:
		out.otherDevice = true
	case envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH:
		out.authFailed = true
	case envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_GUARD:
		out.guardFailed = true
	default:
		out.transportFailed = true
	}
}

func openSingleSession(
	ctx context.Context,
	d *Device,
	l *limits,
	snt *sentry,
	whoHas func(context.Context, netip.Addr) ([]net.HardwareAddr, error),
	wayFn func(netip.Addr, Ways) (int, error),
	may func(ctx context.Context, device string, to netip.Addr) error,
	dial dialer,
) (*session, error) {
	var looked Moment
	allowed := mayGo(ctx, may, d.ID, d.address().Addr())
	guard := func() error {
		if err := snt.check(); err != nil {
			return err
		}
		if len(d.MAC) == 0 {
			return nil
		}
		if looked.Within(lookAgain) {
			return nil
		}
		if err := checkSingleMAC(ctx, d, whoHas); err != nil {
			return err
		}
		looked = Now()
		return nil
	}
	if wayFn == nil {
		return openSession(ctx, d, l, guard, allowed, 0, dial)
	}
	way := func() (int, error) {
		index, err := wayFn(d.address().Addr(), d.Ways)
		if err != nil {
			if gErr := snt.guard(); gErr != nil {
				return 0, guardFailure(gErr)
			}
			return 0, &failure{
				code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE,
				msg:  "nothing can be sent to the device now", wholeDevice: true,
			}
		}
		return index, nil
	}
	through, err := way()
	if err != nil {
		return nil, err
	}
	return openSession(ctx, d, l, func() error {
		if err := guard(); err != nil {
			return err
		}
		switch now, err := way(); {
		case err != nil:
			return err
		case now != through:
			return &failure{
				code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE,
				msg:  "the way to the device has just changed", wholeDevice: true,
			}
		}
		return nil
	}, allowed, through, dial)
}

var errNoMACCheck = errors.New("no way to check MAC address")

func checkSingleMAC(ctx context.Context, d *Device, whoHas func(context.Context, netip.Addr) ([]net.HardwareAddr, error)) error {
	no := func(code envelopev1.SnapshotErrorCode, msg string) error {
		return &failure{code: code, msg: msg + ", so nothing was sent", wholeDevice: true}
	}
	if whoHas == nil {
		return errors.Join(errNoMACCheck, no(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL, "the eye can't see who has the address"))
	}
	all, err := whoHas(ctx, d.address().Addr())
	switch {
	case ctx.Err() != nil:
		return context.Cause(ctx)
	case err != nil:
		return errors.Join(errNoMACCheck, no(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE, "the eye's host can't see who has the address"))
	case len(all) == 0:
		return no(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, "nobody has the device's address right now")
	case slices.ContainsFunc(all, func(m net.HardwareAddr) bool { return !bytes.Equal(m, d.MAC) }):
		return no(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE, "the device's address belongs to another device now, or to two at once")
	}
	return nil
}

// clampSingleTimes strips monotonic readings before comparing so a backward wall-clock step
// never produces CompletedAt < StartedAt after serialization.
func clampSingleTimes(started, now time.Time) (start, end time.Time) {
	start = started.Round(0)
	end = now.Round(0)
	if end.Before(start) {
		end = start
	}
	return start, end
}

func singleChunk(
	target *envelopev1.SingleTarget,
	seq uint64,
	started time.Time,
	groups []*envelopev1.Group,
	errs []*envelopev1.SnapshotError,
	complete bool,
	engine *envelopev1.SnmpEngine,
) *envelopev1.SnapshotChunk {
	started, now := clampSingleTimes(started, time.Now())
	for _, g := range groups {
		at := g.GetObservedAt().AsTime()
		if at.Before(started) {
			g.ObservedAt = timestamppb.New(started)
		} else if at.After(now) {
			g.ObservedAt = timestamppb.New(now)
		}
	}
	return &envelopev1.SnapshotChunk{
		Header: &envelopev1.SnapshotHeader{
			SnapshotId:  newSingleSnapshotID(started),
			Method:      envelopev1.Method_METHOD_SINGLE,
			Target:      &envelopev1.Target{Target: &envelopev1.Target_Single{Single: proto.Clone(target).(*envelopev1.SingleTarget)}},
			StartedAt:   timestamppb.New(started),
			CompletedAt: timestamppb.New(now),
			Complete:    complete,
			Errors:      errs,
			SnmpEngine:  engine,
		},
		ChunkCount: 1,
		Rows: &envelopev1.SnapshotChunk_Single{
			Single: &envelopev1.SingleRows{
				Sequence: seq,
				Groups:   groups,
			},
		},
	}
}

func newSingleSnapshotID(started time.Time) string {
	return header(&Device{}, envelopev1.Method_METHOD_SINGLE, place{}, started, nil, false).GetSnapshotId()
}

// readSingleObject reads one scalar or table object into a Group, enforcing row, cell, boundary,
// loop, and value-kind limits.
func (r *reading) readSingleObject(spec singleObjectSpec, seq uint64) (*envelopev1.Group, *envelopev1.SnapshotError) {
	if spec.width == 0 {
		return r.readSingleScalar(spec, seq)
	}
	return r.readSingleTable(spec, seq)
}

func (r *reading) readSingleScalar(spec singleObjectSpec, seq uint64) (*envelopev1.Group, *envelopev1.SnapshotError) {
	col := spec.columns[0]
	vars, err := r.session.get(r.ctx, col.oid)
	at := time.Now()
	if err != nil {
		var f *failure
		if !errors.As(err, &f) || f.wholeDevice || silent(err) && !r.session.answered {
			r.stopped = err
			return nil, nil
		}
		e := snapshotError(err)
		e.Subject = proto.String(spec.name)
		return &envelopev1.Group{MibObject: spec.name, Sequence: seq, ObservedAt: timestamppb.New(at), Complete: false}, e
	}
	v := vars[0].value
	if v.missing() {
		return &envelopev1.Group{MibObject: spec.name, Sequence: seq, ObservedAt: timestamppb.New(at), Complete: true}, nil
	}
	cell, ok := singleCell(nil, spec.columns[0], v)
	if !ok {
		e := &envelopev1.SnapshotError{
			Code:    envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER,
			Message: "the device answered with an unexpected value type",
			Subject: proto.String(spec.name),
		}
		return &envelopev1.Group{MibObject: spec.name, Sequence: seq, ObservedAt: timestamppb.New(at), Complete: false}, e
	}
	return &envelopev1.Group{
		MibObject:  spec.name,
		Sequence:   seq,
		ObservedAt: timestamppb.New(at),
		Complete:   true,
		Cells:      []*envelopev1.Cell{cell},
	}, nil
}

func isStorageDiskOrRAM(oidStr string) bool {
	typ := strings.TrimPrefix(oidStr, ".")
	return typ == "1.3.6.1.2.1.25.2.1.4" || typ == "1.3.6.1.2.1.25.2.1.2"
}

// A mount is a row of hrStorageTable that's a disk or memory.
type mount struct {
	key, path string
	ram       bool
	cells     []*envelopev1.Cell
}

// fewest is what to keep of a storage box's disks, if there are more than a reading has room for. With ZFS every dataset is one, and with
// Docker every container. First, the system's own and the containers' go. If that isn't enough, those the deepest in their pools do, so
// that the pools themselves always stay. What's kept is the same each time, in the device's own order.
func fewest(mounts []*mount) []*mount {
	if len(mounts) <= singleMaxRows {
		return mounts
	}
	mounts = slices.DeleteFunc(slices.Clone(mounts), func(m *mount) bool { return !m.ram && singlemib.OtherDisk(m.path) })
	if len(mounts) <= singleMaxRows {
		return mounts
	}
	depth := func(m *mount) int {
		if m.ram {
			return -1
		}
		return strings.Count(strings.TrimRight(m.path, "/"), "/")
	}
	order := slices.Clone(mounts)
	slices.SortStableFunc(order, func(a, b *mount) int { return cmp.Compare(depth(a), depth(b)) })
	kept := map[*mount]bool{}
	for _, m := range order[:singleMaxRows] {
		kept[m] = true
	}
	return slices.DeleteFunc(mounts, func(m *mount) bool { return !kept[m] })
}

func (r *reading) readSingleTable(spec singleObjectSpec, seq uint64) (*envelopev1.Group, *envelopev1.SnapshotError) {
	var cells []*envelopev1.Cell
	rowKeys := map[string]bool{}
	storageTable := spec.name == "hrStorageTable"
	keepStorage := map[string]bool{}
	var mounts []*mount
	mountAt := map[string]*mount{}
	leftOut := 0
	maxVarbinds := singleMaxCells
	if storageTable {
		maxVarbinds = singleMaxStorageRows * len(spec.columns)
	}
	complete := true
	var firstErr *envelopev1.SnapshotError
	noteErr := func(code envelopev1.SnapshotErrorCode, msg string) {
		complete = false
		if firstErr == nil {
			firstErr = &envelopev1.SnapshotError{Code: code, Message: msg, Subject: proto.String(spec.name)}
		}
	}

	seenVarbinds := 0
	invalidVarbinds := 0
	for _, col := range spec.columns {
		if !complete || r.over() || r.ctx.Err() != nil {
			complete = false
			break
		}
		var colCells []*envelopev1.Cell
		colFailed := false
		colScanned, newRows := 0, 0
		under := col.oid
		for atOID := under; ; {
			if !complete || colFailed || r.over() || r.ctx.Err() != nil {
				if !colFailed {
					complete = false
				}
				break
			}
			vars, err := r.session.after(r.ctx, atOID)
			if err == nil && len(vars) == 0 {
				err = garbage()
			}
			if err != nil {
				var f *failure
				if !errors.As(err, &f) || f.wholeDevice || silent(err) && !r.session.answered {
					r.stopped = err
					return nil, nil
				}
				if col.optional {
					colFailed = true
					break
				}
				e := snapshotError(err)
				noteErr(e.GetCode(), e.GetMessage())
				break
			}
			doneCol := false
			prevOID := atOID
			for _, vb := range vars {
				if vb.value.missing() || !vb.oid.HasPrefix(under) || len(vb.oid) == len(under) {
					doneCol = true
					break
				}
				if slices.Compare(vb.oid, prevOID) <= 0 {
					if col.optional {
						colFailed = true
					} else {
						noteErr(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, "the device goes around in circles")
					}
					doneCol = true
					break
				}
				prevOID = vb.oid
				idx := vb.oid[len(under):]
				if err := r.take(idx, vb.value); err != nil {
					complete = false
					doneCol = true
					break
				}
				seenVarbinds++
				if seenVarbinds > maxVarbinds {
					noteErr(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, fmt.Sprintf("the table has more than %d cells", maxVarbinds))
					doneCol = true
					break
				}
				if !validSingleIndex(idx, spec.width) {
					invalidVarbinds++
					if invalidVarbinds > singleMaxRows {
						noteErr(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, "the table has too many unexpected rows")
						doneCol = true
						break
					}
					continue
				}
				k := key(idx)
				if storageTable {
					colScanned++
					if colScanned > singleMaxStorageRows {
						noteErr(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, fmt.Sprintf("the table has more than %d rows", singleMaxStorageRows))
						doneCol = true
						break
					}
					if col.name == "hrStorageType" {
						c, ok := singleCell(idx, col, vb.value)
						if !ok {
							noteErr(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, "the device answered with an unexpected value type")
							doneCol = true
							break
						}
						if isStorageDiskOrRAM(c.GetOid()) {
							mountAt[k] = &mount{key: k, ram: strings.HasSuffix(c.GetOid(), ".2"), cells: []*envelopev1.Cell{c}}
							mounts = append(mounts, mountAt[k])
						}
						continue
					}
					if col.name == "hrStorageDescr" {
						if m := mountAt[k]; m != nil {
							c, ok := singleCell(idx, col, vb.value)
							if !ok {
								noteErr(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, "the device answered with an unexpected value type")
								doneCol = true
								break
							}
							m.path, m.cells = c.GetText(), append(m.cells, c)
						}
						continue
					}
					if !keepStorage[k] {
						continue
					}
				} else if !col.optional {
					if !rowKeys[k] {
						if len(rowKeys) >= singleMaxRows {
							noteErr(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, "the table has more than 256 rows")
							doneCol = true
							break
						}
						rowKeys[k] = true
					}
				}
				if len(cells)+len(colCells) >= singleMaxCells {
					noteErr(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, "the table has more than 4096 cells")
					doneCol = true
					break
				}
				c, ok := singleCell(idx, col, vb.value)
				if !ok {
					if col.optional {
						colFailed = true
					} else {
						noteErr(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, "the device answered with an unexpected value type")
					}
					doneCol = true
					break
				}
				if col.optional {
					if !rowKeys[k] {
						if newRows++; len(rowKeys)+newRows > singleMaxRows {
							noteErr(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, "the table has more than 256 rows")
							doneCol = true
							break
						}
					}
					colCells = append(colCells, c)
				} else {
					cells = append(cells, c)
				}
			}
			if doneCol {
				break
			}
			atOID = prevOID
		}
		if storageTable && complete && col.name == "hrStorageDescr" {
			kept := fewest(mounts)
			leftOut = len(mounts) - len(kept)
			for _, m := range kept {
				rowKeys[m.key], keepStorage[m.key] = true, true
				cells = append(cells, m.cells...)
			}
		}
		if col.optional && !colFailed && complete {
			for _, c := range colCells {
				k := key(c.GetIndex())
				if !rowKeys[k] {
					if len(rowKeys) >= singleMaxRows {
						noteErr(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, "the table has more than 256 rows")
						break
					}
					rowKeys[k] = true
				}
				cells = append(cells, c)
			}
		}
	}

	at := time.Now()
	g := &envelopev1.Group{
		MibObject:  spec.name,
		Sequence:   seq,
		ObservedAt: timestamppb.New(at),
		Complete:   complete,
		Cells:      cells,
		LeftOut:    uint32(leftOut), //nolint:gosec // at most singleMaxStorageRows
	}
	if !complete {
		// Incomplete groups still preserve their timestamp on ingest without overwriting valid cells.
		g.Cells, g.LeftOut = nil, 0
	}
	return g, firstErr
}

func validSingleIndex(idx oid.OID, width int) bool {
	if len(idx) != width {
		return false
	}
	for _, n := range idx {
		if n == 0 || n > math.MaxInt32 {
			return false
		}
	}
	return true
}

func singleCell(idx oid.OID, col singleColumnSpec, v value) (*envelopev1.Cell, bool) {
	c := &envelopev1.Cell{Column: col.name}
	if len(idx) > 0 {
		c.Index = slices.Clone([]uint32(idx))
	}
	switch col.kind {
	case singlemib.Number:
		n, ok := v.int64()
		if !ok {
			return nil, false
		}
		c.Value = &envelopev1.Cell_Number{Number: n}
	case singlemib.Text:
		s, ok := v.text()
		if !ok {
			return nil, false
		}
		c.Value = &envelopev1.Cell_Text{Text: trimUTF8Bytes(s, singleMaxText)}
	case singlemib.OID:
		o, ok := v.oid()
		if !ok {
			return nil, false
		}
		s := o.String()
		if len(s) > singleMaxOID {
			return nil, false
		}
		c.Value = &envelopev1.Cell_Oid{Oid: s}
	default:
		return nil, false
	}
	return c, true
}

func (v value) int64() (int64, bool) {
	switch n := v.is.(type) {
	case int:
		return int64(n), true
	case int32:
		return int64(n), true
	case int64:
		return n, true
	case uint:
		if uint64(n) <= math.MaxInt64 {
			return int64(n), true
		}
	case uint32:
		return int64(n), true
	case uint64:
		if n <= math.MaxInt64 {
			return int64(n), true
		}
	}
	return 0, false
}

func trimUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	b := s[:maxBytes]
	for len(b) > 0 && !utf8.ValidString(b) {
		b = b[:len(b)-1]
	}
	return b
}
