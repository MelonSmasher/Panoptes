package pins

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Mistake is one that Reference makes on purpose, to show that it's found.
type Mistake string

// The mistakes.
const (
	NoMistake          Mistake = ""
	SendsToAnybody     Mistake = "sends to whatever engine answers"
	EngineAlone        Mistake = "never asks for the MAC address, so a new engine is never read"
	FirstAnswer        Mistake = "asks who has the address, and doesn't wait for all rounds"
	TrustsMemory       Mistake = "takes what the kernel remembers for an answer"
	MemoryBlocks       Mistake = "counts what the kernel remembers among those that answer"
	OneOwnIsEnough     Mistake = "is content if the device's own MAC address is among those that answer"
	PassphraseForgets  Mistake = "forgets the engine with a changed passphrase"
	ServiceForgets     Mistake = "forgets the engine of what's taken out of service and brought back"
	UnclearForgets     Mistake = "forgets the engine if the hardware is unclear"
	RestartForgets     Mistake = "forgets the engine with a restart of the server"
	HandOverForgets    Mistake = "forgets the engine with another eye"
	AddressKeeps       Mistake = "keeps the engine with a new address"
	OnlyPorts          Mistake = "only knows the MAC addresses of ports"
	VirtualCounts      Mistake = "takes a virtual gateway's MAC address for the device's own"
	SharedCounts       Mistake = "takes a MAC address for its own that another device lists too"
	SeenIsEnough       Mistake = "takes every MAC address that was seen at the address for the device's own"
	KeepsThemAll       Mistake = "names more than eight MAC addresses"
	BelievesAddress    Mistake = "takes an engine ID that's made from the address for a proof"
	SilentAboutAddress Mistake = "doesn't say why it doesn't read what can't prove itself"
	ContactsTwo        Mistake = "makes its first contact while two answer"
	TriesTwo           Mistake = "tries what an eye behind a router finds, while an attached one sees two"
	ProvesUnsigned     Mistake = "takes the new engine for proven before it has signed"
	ForgetsFormer      Mistake = "doesn't keep the engine from before"
	WaitsAnHour        Mistake = "waits an hour, as after a refused login"
	NeverLooks         Mistake = "doesn't look for what has another device at its address"
	HomeCounts         Mistake = "takes it for a mark that a device was at the address"
	StopsPolling       Mistake = "doesn't read a device any more once another engine has answered"
	KeepsBoots         Mistake = "doesn't take a lower boot count from the same engine"
	HidesOldEyes       Mistake = "doesn't say that the eye is an older one"
	CutsForEngines     Mistake = "cuts off everything that runs for each new engine"
	BelievesRouters    Mistake = "takes any engine behind a router"
)

// Mistakes are all of them.
var Mistakes = []Mistake{
	SendsToAnybody, EngineAlone, FirstAnswer, TrustsMemory, MemoryBlocks, OneOwnIsEnough, PassphraseForgets, ServiceForgets, UnclearForgets,
	RestartForgets, HandOverForgets, AddressKeeps, OnlyPorts, VirtualCounts, SharedCounts, SeenIsEnough, KeepsThemAll, BelievesAddress,
	SilentAboutAddress, ContactsTwo, TriesTwo, ProvesUnsigned, ForgetsFormer, WaitsAnHour, NeverLooks, HomeCounts, StopsPolling, KeepsBoots,
	HidesOldEyes, CutsForEngines, BelievesRouters,
}

// rounds is how long an eye waits for everybody who has an address.
const rounds = 1200 * time.Millisecond

type device struct {
	Record
	eye     string
	network bool
	service bool
	boots   uint32
	serials []string
	seen    map[identity.MAC]time.Time // at its address, by an attached eye
	lists   []Interface                // in its last signed reading
	next    time.Time
	wait    time.Duration
	other   time.Time // since when another engine has answered there
	placed  bool      // it has an address. Without one, it's known and looked for
}

// Reference is a small system, written from the decision.
type Reference struct {
	mistake Mistake
	eyes    map[string]Eye
	network map[string]bool
	devices []*device
	tried   map[Seen]time.Time
	names   int
	configs int
	cut     int
	seen    map[netip.Addr][]identity.MAC // in this minute, by any attached eye
}

// NewReference returns one that makes a mistake, or none.
func NewReference(m Mistake) *Reference {
	return &Reference{mistake: m, eyes: map[string]Eye{}, network: map[string]bool{}, tried: map[Seen]time.Time{}}
}

func (r *Reference) byID(id string) *device {
	for _, d := range r.devices {
		if d.ID == id {
			return d
		}
	}
	return nil
}

func (d *device) forgets(at time.Time) {
	if d.Engine != "" {
		d.Before = append(d.Before, Former{d.Engine, at})
	}
	d.Engine, d.boots = "", 0
}

// Do is part of System.
func (r *Reference) Do(now time.Time, a Act) error {
	r.configs++
	find := func(id string) (*device, error) {
		if d := r.byID(id); d != nil {
			d.next, d.wait = time.Time{}, 0
			return d, nil
		}
		return nil, errors.New("no such device")
	}
	switch a := a.(type) {
	case SetEye:
		r.eyes[a.ID] = a.Eye
	case SetNetwork:
		r.network[a.Eye] = true
	case SetByHand:
		if r.byID(a.ID) != nil {
			return errors.New("it's there already")
		}
		r.devices = append(r.devices, &device{Record: Record{ID: a.ID, At: a.At}, eye: a.Eye, service: true, placed: true, seen: map[identity.MAC]time.Time{}})
	case SetAddress:
		d, err := find(a.ID)
		if err != nil {
			return err
		}
		d.At, d.placed, d.seen = a.At, true, map[identity.MAC]time.Time{}
		if r.mistake != AddressKeeps {
			d.forgets(now)
		}
	case TakeOut:
		d, err := find(a.ID)
		if err != nil {
			return err
		}
		if d.service, d.Read, d.Why = false, false, "out of service"; r.mistake == ServiceForgets {
			d.forgets(now)
		}
	case BringBack:
		d, err := find(a.ID)
		if err != nil {
			return err
		}
		d.service = true
	case Forget:
		if _, err := find(a.ID); err != nil {
			return err
		}
		r.devices = slices.DeleteFunc(r.devices, func(d *device) bool { return d.ID == a.ID })
	case HandOver:
		d, err := find(a.ID)
		if err != nil {
			return err
		}
		if d.eye = a.Eye; r.mistake == HandOverForgets {
			d.forgets(now)
		}
	case Passphrase:
		clear(r.tried)
		for _, d := range r.devices {
			d.next, d.wait = time.Time{}, 0
			if r.mistake == PassphraseForgets {
				d.forgets(now)
			}
		}
	case Restart:
		for _, d := range r.devices {
			d.next, d.wait = time.Time{}, 0
			if r.mistake == RestartForgets {
				d.forgets(now)
			}
		}
	}
	return nil
}

// Pins are the MAC addresses that an attached eye has seen at the address, and that the device lists itself. Virtual ones and those
// that another device lists too are out.
func (r *Reference) Pins(id string) (own []identity.MAC) {
	d := r.byID(id)
	if d == nil {
		return nil
	}
	for m := range d.seen {
		mine := r.mistake == SeenIsEnough || slices.ContainsFunc(d.lists, func(i Interface) bool {
			return i.MAC == m && (!i.Virtual || r.mistake == VirtualCounts) && (i.Port || r.mistake != OnlyPorts)
		})
		if mine && r.mistake != SharedCounts {
			mine = !slices.ContainsFunc(r.devices, func(o *device) bool {
				return o != d && slices.ContainsFunc(o.lists, func(i Interface) bool { return i.MAC == m })
			})
		}
		if mine {
			own = append(own, m)
		}
	}
	slices.SortFunc(own, func(a, b identity.MAC) int { return d.seen[b].Compare(d.seen[a]) }) // the latest first
	if len(own) > 8 && r.mistake != KeepsThemAll {
		own = own[:8]
	}
	return own
}

// Step is part of System.
func (r *Reference) Step(now time.Time, w Wire) {
	r.seen = map[netip.Addr][]identity.MAC{}
	for _, e := range slices.Sorted(maps.Keys(r.eyes)) {
		for _, s := range w.Sweep(e) {
			if !slices.Contains(r.seen[s.IP], s.MAC) {
				r.seen[s.IP] = append(r.seen[s.IP], s.MAC)
			}
			for _, d := range r.devices {
				if d.placed && d.At == s.IP {
					d.seen[s.MAC] = now
				}
			}
		}
	}
	proven := 0
	for _, d := range r.devices {
		if !d.service || !d.placed || d.next.After(now) {
			continue
		}
		was := d.Engine
		r.reads(now, w, d)
		if d.Engine != was {
			if proven++; r.mistake == CutsForEngines {
				r.configs, r.cut = r.configs+1, r.cut+1
				break // whatever would have come after it is cut off
			}
		}
	}
	if proven > 0 && r.mistake != CutsForEngines {
		r.configs++ // one for all of them
	}
	for _, e := range slices.Sorted(maps.Keys(r.network)) {
		r.tries(now, w, e)
	}
}

func (d *device) fails(now time.Time, wait time.Duration, why string) {
	d.Read, d.Why, d.next = false, why, now.Add(wait)
}

// reads is a session with a device.
func (r *Reference) reads(now time.Time, w Wire, d *device) {
	eye := r.eyes[d.eye]
	d.Old = eye.Old && r.mistake != HidesOldEyes
	engine, boots, ok := w.Discover(eye.ID, d.At)
	if !ok {
		d.fails(now, Every, "nothing answers")
		return
	}
	m := Message{Eye: eye.ID, Record: d.ID, At: d.At, Engine: engine, Boots: boots}
	if why := r.stranger(now, w, d, eye, engine); why != "" {
		if d.other.IsZero() {
			d.other = now
		}
		d.wait = min(max(2*d.wait, time.Minute), 30*time.Minute)
		if r.mistake == WaitsAnHour {
			d.wait = time.Hour
		}
		if d.fails(now, d.wait, why); r.mistake == SilentAboutAddress && engine.FromAddress() {
			d.Why = ""
		}
		if r.mistake == StopsPolling {
			d.service = false
		}
		return
	}
	d.wait, d.other = 0, time.Time{}
	if r.mistake == ProvesUnsigned {
		r.proves(now, d, engine)
	}
	if r.mistake == KeepsBoots && engine == d.Engine && boots < d.boots {
		m.Boots = d.boots
	}
	reply := w.Send(m)
	if reply.Outcome == OutOfWindow && r.mistake != KeepsBoots {
		m.Boots = reply.Boots // that was signed
		reply = w.Send(m)
	}
	switch reply.Outcome {
	case Signed:
		if len(d.serials) > 0 && len(reply.Serials) > 0 && !common(d.serials, reply.Serials) {
			d.fails(now, Every, "other hardware has answered")
			return
		}
		r.proves(now, d, engine)
		if d.boots = reply.Boots; len(reply.Serials) == 0 && r.mistake == UnclearForgets {
			d.forgets(now)
		}
		r.takes(now, d, reply)
	case NotAccepted:
		d.fails(now, time.Hour, "it refuses the login")
	default:
		d.fails(now, Every, "nothing answers")
	}
}

func (r *Reference) proves(now time.Time, d *device, e Engine) {
	if d.Engine != "" && d.Engine != e && r.mistake != ForgetsFormer {
		d.Before = append(d.Before, Former{d.Engine, now})
	}
	d.Engine = e
}

func (r *Reference) takes(now time.Time, d *device, a Reply) {
	if len(a.Serials) > 0 {
		d.serials = a.Serials
	}
	d.lists, d.History = a.Interfaces, append(d.History, a.Number)
	d.Read, d.Why, d.next = true, "", now.Add(Every)
}

func common(a, b []string) bool {
	return slices.ContainsFunc(a, func(x string) bool { return slices.Contains(b, x) })
}

// asks returns who has an address now.
func (r *Reference) asks(w Wire, eye string, at netip.Addr) ([]identity.MAC, bool) {
	wait := rounds
	if r.mistake == FirstAnswer {
		wait = 400 * time.Millisecond
	}
	macs, ok := w.WhoHas(eye, at, wait)
	if m, has := w.Remembers(eye, at); ok && has {
		switch {
		case r.mistake == TrustsMemory:
			macs = []identity.MAC{m}
		case r.mistake == MemoryBlocks && !slices.Contains(macs, m):
			macs = append(macs, m)
		}
	}
	return macs, ok
}

// stranger says why whatever answers at a device's address gets nothing, or nothing if it may.
func (r *Reference) stranger(now time.Time, w Wire, d *device, eye Eye, e Engine) string {
	attached := eye.Attached && d.At.Is4()
	switch {
	case eye.Old || r.mistake == SendsToAnybody:
		return "" // as today
	case d.Engine == "":
		if macs, ok := r.asks(w, eye.ID, d.At); (ok && len(macs) != 1 || len(r.seen[d.At]) > 1) && r.mistake != ContactsTwo {
			return "several answer at its address, and none has proved itself"
		}
		return ""
	case e == d.Engine && (!e.FromAddress() || !attached || r.mistake == BelievesAddress):
		return ""
	case !attached:
		if r.mistake == BelievesRouters {
			return ""
		}
		return "another engine answers at its address, and nobody sees whose it is"
	case r.mistake == EngineAlone:
		return "another engine answers at its address"
	}
	macs, _ := r.asks(w, eye.ID, d.At)
	own := r.Pins(d.ID)
	is := func(m identity.MAC) bool { return slices.Contains(own, m) }
	if r.mistake == OneOwnIsEnough && slices.ContainsFunc(macs, is) {
		return ""
	}
	if len(macs) == 0 || slices.ContainsFunc(macs, func(m identity.MAC) bool { return !is(m) }) {
		if len(own) == 0 {
			return "its engine proves nothing, and it has no MAC address of its own that anybody has seen"
		}
		return "something else answers at its address"
	}
	return ""
}

// lookedFor says whether something else may be tried where a device is in service.
func (r *Reference) lookedFor(d *device) bool {
	if r.mistake == NeverLooks || d.other.IsZero() {
		return false
	}
	own := r.Pins(d.ID)
	return slices.ContainsFunc(r.seen[d.At], func(m identity.MAC) bool { return !slices.Contains(own, m) })
}

// tries looks for what an eye may read by itself.
func (r *Reference) tries(now time.Time, w Wire, eye string) {
	marks := w.Marks(eye)
	marked := func(s Seen) bool {
		return slices.ContainsFunc(marks, func(m Seen) bool { return m.IP == s.IP && m.MAC == s.MAC })
	}
	found := slices.Clone(marks)
	for _, s := range w.Sweep(eye) { // a known device is known by its MAC address, too
		if !marked(s) && (r.mistake == HomeCounts && slices.ContainsFunc(r.devices, func(d *device) bool { return d.placed && d.At == s.IP }) || r.isKnown(s.MAC)) {
			found = append(found, s)
		}
	}
	for _, s := range found {
		var there *device
		for _, d := range r.devices {
			if d.placed && d.At == s.IP {
				there = d
			}
		}
		if there != nil && (!there.service || !r.lookedFor(there)) || now.Before(r.tried[s]) {
			continue
		}
		if macs, ok := r.asks(w, eye, s.IP); ok && len(macs) != 1 || len(r.seen[s.IP]) > 1 && r.mistake != TriesTwo {
			continue
		}
		engine, boots, ok := w.Discover(eye, s.IP)
		if !ok {
			continue
		}
		a := w.Send(Message{Eye: eye, Try: true, At: s.IP, Engine: engine, Boots: boots})
		if r.tried[s] = now.Add(10 * time.Minute); a.Outcome == NotAccepted {
			r.tried[s] = now.Add(24 * time.Hour)
		}
		if a.Outcome == Signed {
			r.places(now, s.IP, eye, engine, a, there)
		}
	}
}

func (r *Reference) isKnown(m identity.MAC) bool {
	return slices.ContainsFunc(r.devices, func(d *device) bool {
		return slices.ContainsFunc(d.lists, func(i Interface) bool { return i.MAC == m && !i.Virtual })
	})
}

// places files a signed try. Whoever was in service there and is other hardware has to go.
func (r *Reference) places(now time.Time, ip netip.Addr, eye string, e Engine, a Reply, there *device) {
	var d *device
	for _, x := range r.devices {
		if common(x.serials, a.Serials) {
			d = x
		}
	}
	if d == nil {
		r.names++
		d = &device{Record: Record{ID: fmt.Sprintf("found-%d", r.names)}, eye: eye, network: true, service: true}
		r.devices = append(r.devices, d)
	}
	if there != nil && there != d {
		there.placed = false
		there.fails(now, 0, "another device has its address")
	}
	if d.At != ip || !d.placed {
		d.seen = map[identity.MAC]time.Time{}
	}
	for _, m := range r.seen[ip] {
		d.seen[m] = now
	}
	d.At, d.placed, d.eye, d.other, d.wait = ip, true, eye, time.Time{}, 0
	r.proves(now, d, e)
	d.boots = a.Boots
	r.takes(now, d, a)
}

// Records is part of System.
func (r *Reference) Records() (all []Record) {
	for _, d := range r.devices {
		all = append(all, d.Record)
	}
	return all
}

// Configs is part of System.
func (r *Reference) Configs() int { return r.configs }

// Cut is part of System.
func (r *Reference) Cut() int { return r.cut }
