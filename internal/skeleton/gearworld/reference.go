package gearworld

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/hardware"
)

// Mistake is something that Reference does wrong on purpose, to show that the world notices.
type Mistake string

// The mistakes.
const (
	NoMistake          Mistake = ""
	ReadsBeforePress   Mistake = "reads gear before anybody has pressed"
	ForgetsExclusions  Mistake = "goes on reading what's excluded"
	IgnoresContests    Mistake = "gives the login to an address that two have"
	ContestStopsProven Mistake = "stops reading what has proved itself once somebody claims its address"
	NamesNoEngine      Mistake = "doesn't name the engine while two have the address"
	AnyMAC             Mistake = "gives a community string to whoever has the address"
	MergesOnEngine     Mistake = "takes two for one because they have one engine ID"
	AddressIsDevice    Mistake = "gives the history to whatever answers at the address"
	NeverTheSame       Mistake = "makes a new device of whatever turns up at another address"
	GapsAreSilence     Mistake = "counts days on which nobody looked"
	NeverRetires       Mistake = "never retires anything"
	NeverLooksWhere    Mistake = "doesn't notice that an eye is in another network"
	RangeWidens        Mistake = "lets a range that's scanned widen a management network"
	EyesWithoutAsking  Mistake = "lets another eye into a network without the password"
	PauseHitsAll       Mistake = "pauses a login for gear that works, too"
	ForgetsUnticked    Mistake = "forgets what wasn't ticked"
	SaysNothing        Mistake = "doesn't say why something isn't read"
	LosesTheEye        Mistake = "leaves a device without an eye once it has moved"
	UsesTheSideDoor    Mistake = "reads a device at another address once somebody has excluded the one that it's read at"
	BelievesCopies     Mistake = "takes a device's own word that it has moved, and doesn't look whether it's still where it was"
	MovesInSilence     Mistake = "tells nobody that a device has moved"
	TriesAllAtOnce     Mistake = "tries a login on everything new at once"
	MissesMACs         Mistake = "sees the MAC address of gear that it knows at another address, and does nothing about it"
	TriesAllCopies     Mistake = "tries the login at every address that shows the MAC address of gear that it knows"
	HidesBehindMAC     Mistake = "takes an address for another one of a device because it shows its MAC address"
	MACSkipsPause      Mistake = "doesn't pause a login for whoever shows the MAC address of gear that it knows"
	ForgetsAdmitted    Mistake = "waits for a press once a login has a new passphrase"
	StartIsAnother     Mistake = "takes a device for another one once a table is missing"
	OutageIsMove       Mistake = "gives the history to a copy that was waiting, once the device is silent for an hour"
	MovesFromNAT       Mistake = "moves a device that has never listed the address where it's read"
	KeepsGoneEyes      Mistake = "leaves a device with an eye that isn't in its network any more"
	HidesEngines       Mistake = "shows nobody that an engine that it knows answers somewhere else"
	TriesEngines       Mistake = "tries the login wherever an engine that it knows answers"
	OneMACIsAnother    Mistake = "takes a stack for another device once all of its ports have another MAC address"
	MovesOnOneNumber   Mistake = "takes one serial number for enough at another address, whatever the MAC address is"
	SplitsAtStart      Mistake = "takes a stack apart while it's still starting"
	WaitsBesideWhole   Mistake = "lets a switch wait that shares a part with one that's running"
	WakesForMoves      Mistake = "wakes somebody for each move"
	OldEyeCounts       Mistake = "takes the readings of an eye that a device was taken from"
	OpenIsSomebody     Mistake = "keeps what's gone as long as it isn't clear which device is at its address now"
	KeepsNames         Mistake = "doesn't give away the name of what's retired"
	SwapIsPair         Mistake = "takes two that have changed places for a pair"
	RetiredIsRead      Mistake = "goes on trying the login where something was that's retired"
	HandIsForgotten    Mistake = "never asks again for what was set by hand, once it's retired"
	HandIsGivenAway    Mistake = "sends the login of what was set by hand to whoever has its address now"
	HandGoesAtOnce     Mistake = "takes what was set by hand out of service as soon as it doesn't answer"
	ReplacedGoesAtOnce Mistake = "takes what a network has found out of service as soon as other hardware has its address"
	HandIsAskedAlways  Mistake = "goes on asking in each hour for what was set by hand and is retired"
	ForgetsOpen        Mistake = "asks no more where somebody has signed and it's open who that is, once the MAC address is another one"
	RefusalIsGone      Mistake = "takes a refusal for a sign that a device is gone, where nobody sees MAC addresses"
	WaitsForever       Mistake = "waits for the rest of a stack as long as something says that it has just started"
	OldPlaceCounts     Mistake = "takes a reading that was begun at the address where a device was before it moved"
	UnclearForever     Mistake = "never decides again once it isn't clear which device something is"
	ForgetsPeople      Mistake = "forgets that somebody has said that something is a device of its own"
	DeafForEDP         Mistake = "doesn't take it for a mark that a switch hears something over EDP"
	ForgetsEngine      Mistake = "forgets which engine has proved itself once something was out of service"
	SwitchesAtOnce     Mistake = "drops the login that was set by hand before the network's has worked"
	GivesAnew          Mistake = "makes a new device of what was set by hand and is given to the network"
	LooksBeside        Mistake = "takes a first look where a device answers"
	OneHoldsUpAll      Mistake = "stores nothing any more once one device says something that can't be stored"
)

// Mistakes are all of them.
var Mistakes = []Mistake{
	NeverLooksWhere, LooksBeside,
	ReadsBeforePress, ForgetsExclusions, IgnoresContests, ContestStopsProven, NamesNoEngine, AnyMAC, MergesOnEngine, AddressIsDevice,
	NeverTheSame, GapsAreSilence, NeverRetires, RangeWidens, EyesWithoutAsking, PauseHitsAll, ForgetsUnticked, SaysNothing, OneHoldsUpAll, LosesTheEye, UsesTheSideDoor, BelievesCopies, MovesInSilence, TriesAllAtOnce, MissesMACs,
	TriesAllCopies, HidesBehindMAC, MACSkipsPause, ForgetsAdmitted, StartIsAnother, OutageIsMove, MovesFromNAT, KeepsGoneEyes, GivesAnew, SwitchesAtOnce, HidesEngines, TriesEngines,
	OneMACIsAnother, MovesOnOneNumber, SplitsAtStart, WaitsBesideWhole, WakesForMoves,
	OldEyeCounts, OpenIsSomebody, KeepsNames, SwapIsPair, RetiredIsRead,
	HandIsForgotten, HandIsGivenAway, HandGoesAtOnce, ReplacedGoesAtOnce, HandIsAskedAlways, ForgetsOpen, RefusalIsGone, WaitsForever, OldPlaceCounts, UnclearForever, ForgetsPeople, DeafForEDP, ForgetsEngine,
}

// Judge are the decisions that the real code has functions of its own for already. The rest of the server can't be asked without a database.
type Judge struct {
	May     func(mayuse.Asked) mayuse.Reason
	Compare func(was, is hardware.Facts) hardware.Verdict
	// Who says which device it is that has answered where nothing is read yet. Without it, the reference decides.
	Who func(f Found, all []KnownGear, now time.Time) (verdict Verdict, id string)
}

// Found is what has answered at an address where nothing is read yet.
type Found struct {
	Reading
	At   netip.Addr
	Read time.Time // when it first did
	// Others are what else is waiting for a decision, those that answered before this one first. Before is how many those are.
	Others []hardware.Facts
	Before int
	// Looked says that everything has been asked once since then.
	Looked bool
}

// KnownGear is a device that was read before.
type KnownGear struct {
	Reading
	ID string
	At netip.Addr
	// Read is when it last answered there, and Failed when somebody has last looked and found nobody at all.
	Read, Failed time.Time
	// Silent is on how many days since then somebody has looked there in vain.
	Silent int
	// Displaced says that other hardware answers there.
	Displaced bool
}

// Verdict is what's decided about something that was found.
type Verdict string

// The verdicts.
const (
	WaitsStill Verdict = "waiting"
	IsNew      Verdict = "new"
	HasMoved   Verdict = "moved"
	IsAlsoAt   Verdict = "also here"
	IsDoubtful Verdict = "doubtful"
)

// ByDesign are those decisions as the design has them, written without looking at the real ones.
var ByDesign = Judge{May: mayByDesign, Compare: compareByDesign}

func mayByDesign(a mayuse.Asked) mayuse.Reason {
	proven := a.Proven && a.Login == mayuse.V3
	switch {
	case !a.EyeLetIn:
		return mayuse.NotLetIn
	case a.Unreachable != "":
		return mayuse.Unreachable
	case a.Excluded:
		return mayuse.Excluded
	case a.LeftAlone && !a.ByHand:
		return mayuse.LeftAlone
	case a.Contested && !proven:
		return mayuse.Contested
	case a.ByHand:
		return mayuse.Yes
	case a.Network == nil || !a.Network.HasEye:
		return mayuse.NotNamed
	case !a.Network.HasLogin:
		return mayuse.OtherLogin
	case a.Port != 161:
		return mayuse.OtherPort
	case !a.EyeSaysWhere:
		return mayuse.OldEye
	case a.Virtual:
		return mayuse.Virtual
	case (a.OurOwn || a.Unsettled) && !proven: // section 10, 4
		return mayuse.OurOwn
	case a.Login == mayuse.V2C && a.TookV3:
		return mayuse.TookV3
	case a.Login == mayuse.V2C && a.OtherMAC:
		return mayuse.OtherMAC
	case a.Login == mayuse.V2C && !a.Pressed:
		return mayuse.V2CWaits
	case !a.Marked && !a.Pressed && !proven:
		return mayuse.NotMarked
	}
	return mayuse.Yes
}

func compareByDesign(was, is hardware.Facts) hardware.Verdict {
	ports := 0
	for _, m := range is.Ports {
		if slices.Contains(was.Ports, m) {
			ports++
		}
	}
	if len(was.Serials) > 0 && len(is.Serials) > 0 {
		if common(was.Serials, is.Serials) == 0 {
			return hardware.Another
		}
		if ports == 0 && len(was.Ports) > 0 && len(is.Ports) > 0 {
			return hardware.Unclear
		}
		return hardware.Same
	}
	switch fewer := min(len(was.Ports), len(is.Ports)); {
	case fewer == 0:
		return hardware.Unclear
	case 2*ports > fewer:
		return hardware.Same
	case ports == 0:
		return hardware.Another
	}
	return hardware.Unclear
}

// oneMAC says whether all ports have one MAC address, which is then the stack's and not theirs.
func oneMAC(ports []identity.MAC) bool {
	return len(ports) > 0 && len(slices.Compact(slices.Clone(ports))) == 1
}

// same compares two readings (section 10, 54). here says that they're from one address, where a device is known by less than elsewhere.
func (r *Reference) same(was, is Reading, here bool) hardware.Verdict {
	serials, ports := len(was.Serials) > 0 && len(is.Serials) > 0, len(was.Ports) > 0 && len(is.Ports) > 0
	n := common(was.Serials, is.Serials)
	switch {
	case serials && ports && oneMAC(was.Ports) && oneMAC(is.Ports) && r.mistake != OneMACIsAnother:
		switch {
		case n == 0:
			return hardware.Another
		case here, n > 1, was.Ports[0] == is.Ports[0], r.mistake == MovesOnOneNumber:
			return hardware.Same
		}
		return hardware.Unclear // a member with a MAC address of its own can have come from there
	case len(was.Serials)+len(was.Ports)+len(is.Serials)+len(is.Ports) > 0:
		return r.Compare(was.Facts, is.Facts)
	case !was.Bridge.IsZero() && was.Bridge == is.Bridge:
		return hardware.Same
	case !was.Bridge.IsZero() && !is.Bridge.IsZero():
		return hardware.Another
	case here:
		return hardware.Same // nothing tells it from others, so only its address does
	}
	return hardware.Another // it never moves by itself
}

func common(a, b []string) (n int) {
	for _, x := range a {
		if slices.Contains(b, x) {
			n++
		}
	}
	return n
}

// spot is what's known of an address.
type spot struct {
	at        Place
	swept     bool
	last      time.Time // when it was swept last
	macs      []identity.MAC
	marks     map[identity.MAC]bool // strong ones are true
	hello     map[string]Hello
	heard     map[string]time.Time
	fresh     bool // somebody new is there, and wasn't asked yet
	askedGone time.Time
	told      bool      // an eye has been told to ask
	rec       *rec      // who has answered there last
	was       *rec      // the same, also after that one was retired
	alone     time.Time // since when the one MAC address there is the only one
	only      identity.MAC
	refused   time.Time // when somebody there has last turned down the login
	signedAt  time.Time
	quiet     bool      // that was silence, and not a refusal
	turned    time.Time // when whoever is there has last not taken a login
	proof     Task      // the login and the engine that has signed there last
	next      map[identity.MAC]time.Time
	state     State
	why       string
	asks      *rec // whose address it may be, which is a question
	engine    string
	other     bool     // its table has others, and not this one
	held      *Reading // what a reading said that isn't anybody's yet, and since when it says so
	since     time.Time
	itself    bool      // somebody has said that it's a device of its own, whatever it looks like
	starts    time.Time // since when it says each time that it has just started
	doubt     bool      // it has the hardware of a device that may still be where it was
	partOf    *rec      // the stack that what's here may be a part of, with so many of its switches
	has       int
}

func (s *spot) mac() identity.MAC {
	if len(s.macs) == 1 {
		return s.macs[0]
	}
	return identity.MAC{}
}

func (s *spot) newest() (h Hello, at time.Time) {
	for _, eye := range sorted(s.heard) {
		if s.heard[eye].After(at) {
			h, at = s.hello[eye], s.heard[eye]
		}
	}
	return h, at
}

// rec is a device in the inventory.
type rec struct {
	id, name string
	at       Place
	eye      string
	login    string
	signed   bool
	Reading
	mac      identity.MAC
	approved []identity.MAC
	history  []int
	read     time.Time
	readHere time.Time // at its own address
	// missedDays are the days on which somebody has looked there since, and it wasn't.
	missedDays map[int]bool
	missedAt   time.Time // the last of those hours
	unstored   time.Time // when it last said something that can't be stored
	failed     time.Time // when an eye last got something else than its answer there
	missed     int       // hours in which somebody has looked for it there since, and it wasn't
	state      State
	why        string
	questions  []Place
	vain       map[int]bool
	vainHours  int
	life       time.Time // when it was last known to be there
	replaced   *rec      // who has answered at its address in its place
	pair       *rec
}

type pause struct {
	until time.Time
	level int
}

// held is a reading of which it isn't clear yet whose it is. What answers at an address can change in the meantime.
type held struct {
	Reading
	at    Place
	young bool // it had just started
}

type refusal struct {
	at  time.Time
	who Shown
}

// Reference is the smallest system that keeps the rules.
type Reference struct {
	// where is the network of each eye, away are those that are in another one, and gateway is what each says now.
	where   map[string]*Where
	away    map[string]bool
	gateway map[string]identity.MAC
	Judge
	mistake  Mistake
	now      time.Time
	ledger   // what it was told. The mistakes are in what it makes of that
	spots    map[Place]*spot
	recs     []*rec
	beat     map[string]time.Time
	down     map[string]bool
	asked    map[string][]int // by eye and network, the hour in which each address was asked
	tasks    map[string][]Task
	alerts   []Alert
	refusals map[string][]refusal
	paused   map[string]*pause
	knownTo  map[string]bool // who has turned down which login
	gone     map[Place]*rec  // set by hand, and retired: its address is only asked once a day (section 10, 57)
	giving   map[Place]int   // what was set by hand and is being given to its network, and how often that was in vain
	made     int             // how many devices there have ever been
	broken   time.Time       // when something last couldn't be stored
	held     []held
}

// NewReference returns one that decides as the judge does, and that makes one mistake.
func NewReference(j Judge, m Mistake) *Reference {
	return &Reference{
		Judge: j, mistake: m, ledger: newLedger(), spots: map[Place]*spot{}, beat: map[string]time.Time{}, down: map[string]bool{}, asked: map[string][]int{},
		tasks: map[string][]Task{}, refusals: map[string][]refusal{}, paused: map[string]*pause{}, knownTo: map[string]bool{}, giving: map[Place]int{}, gone: map[Place]*rec{},
	}
}

func (r *Reference) spot(p Place) *spot {
	if r.spots[p] == nil {
		r.spots[p] = &spot{at: p, marks: map[identity.MAC]bool{}, hello: map[string]Hello{}, heard: map[string]time.Time{}, next: map[identity.MAC]time.Time{}, fresh: true}
	}
	return r.spots[p]
}

func (r *Reference) places() []Place { return slices.SortedFunc(maps.Keys(r.spots), Place.compare) }

func (r *Reference) byID(id string) *rec {
	for _, x := range r.recs {
		if x.id == id {
			return x
		}
	}
	return nil
}

func (r *Reference) alert(kind string, at Place) {
	if a := (Alert{kind, at}); !slices.Contains(r.alerts, a) {
		r.alerts = append(r.alerts, a)
	}
}

var errPassword = errors.New("that takes an administrator's password")

// Do implements System.
func (r *Reference) Do(now time.Time, a Act) error {
	r.now = now
	switch a := a.(type) {
	case NameNetwork:
		if old, ok := r.networks[a.ID]; !a.Password && (!ok || r.mistake != EyesWithoutAsking || old.CIDR != a.CIDR) {
			return errPassword
		}
	case AddRange:
		if r.mistake == RangeWidens {
			for id, n := range r.networks {
				if n.Space == a.Space && a.CIDR.Overlaps(n.CIDR) && a.CIDR.Bits() < n.CIDR.Bits() {
					n.CIDR = a.CIDR
					r.networks[id] = n
				}
			}
		}
	case PressOne:
		if r.logins[a.Login].V2C && !a.Password {
			return errPassword
		}
		s := r.spot(a.At)
		if s.next = map[identity.MAC]time.Time{}; s.asks != nil {
			s.itself, s.asks, s.other = r.mistake != ForgetsPeople, nil, false
		}
	case SetByHand:
		if !a.Password {
			return errPassword
		}
		s := r.spot(a.At)
		delete(r.giving, a.At)
		s.next = map[identity.MAC]time.Time{} // whatever came of a try before, somebody has just said that it's there
		if s.rec != nil && s.rec.at == a.At {
			s.rec.login, s.rec.eye, s.proof = a.Login.ID, a.Eye, Task{}
		}
	case TakeOut:
		x := r.byID(a.Gear)
		if x == nil {
			return errors.New("there's no such device")
		}
		if x.state = Retired; r.spot(x.at).rec == x {
			r.spot(x.at).rec, r.spot(x.at).proof = nil, Task{}
		}
	case BringBack:
		x := r.byID(a.Gear)
		if x == nil || x.state != Retired {
			return errors.New("it isn't out of service")
		}
		s := r.spot(x.at)
		if s.rec != nil && s.rec != x && s.rec.at == x.at {
			return errors.New("something else is read there")
		}
		x.state, x.why, s.rec = Unreachable, "it hasn't been read yet", x
		x.vain, x.vainHours, x.life = map[int]bool{}, 0, now
		// Whoever is there by now, it's still this one that has proved itself.
		if s.proof = (Task{Gear: x.id, At: x.at, Port: 161, Login: x.login, Engine: x.Engine}); r.mistake == ForgetsEngine {
			s.proof.Engine = ""
		}
	case Forget:
		x := r.byID(a.Gear)
		if x == nil {
			return errors.New("there's no such device")
		}
		for _, s := range r.spots {
			if s.rec == x {
				s.rec, s.proof = nil, Task{}
			}
			if s.was == x {
				s.was = nil
			}
			if s.asks == x {
				s.asks = nil
			}
		}
		r.recs = slices.DeleteFunc(r.recs, func(o *rec) bool { return o == x })
	case Reenter:
		if !a.Password {
			return errPassword
		}
		for _, s := range r.spots {
			if s.proof.Login == a.Login {
				s.proof = Task{}
			}
			s.next = map[identity.MAC]time.Time{} // who has turned down the old one hasn't seen this one
		}
		delete(r.paused, a.Login)
		delete(r.refusals, a.Login)
	case GiveToNetwork:
		h, ok := r.hand[a.At]
		n, named := r.covers(a.At)
		if !ok || !named || !r.pressed[n.ID] || h.Port != 161 {
			return errors.New("no management network can read it")
		}
		r.giving[a.At] = 0
		if r.mistake == SwitchesAtOnce && r.spot(a.At).rec != nil {
			r.spot(a.At).rec.login, r.spot(a.At).proof = "", Task{}
			delete(r.hand, a.At)
			return nil
		}
	case Include:
		for _, n := range r.networks {
			if n.Space == a.Space && n.CIDR.Overlaps(a.CIDR) && !a.Password {
				return errPassword
			}
		}
		r.asksAnew(a.Space, a.CIDR)
	case LetIn:
		r.asksAnew(a.Space, netip.Prefix{})
	case Merge:
		return r.merge(a)
	case Rename:
		for _, x := range r.recs {
			if x.name == a.Name && (x.state != Retired || r.mistake == KeepsNames) {
				return errors.New("another one has that name")
			}
		}
		if x := r.byID(a.Gear); x != nil {
			x.name = a.Name
		}
	case HandOver:
		x := r.byID(a.Gear)
		if x == nil {
			return errors.New("there's no such device")
		}
		h, hand := r.hand[x.at]
		if !r.eyes[a.Eye] || !hand && !r.named(a.Eye, x.at) {
			return errors.New("that eye may not read it")
		}
		if x.eye = a.Eye; hand {
			h.Eye = a.Eye
			r.hand[x.at] = h
		}
	case Beat:
		r.beat[a.Eye], r.down[a.Eye] = now, a.Down
		r.gateway = orEmpty(r.gateway)
		r.gateway[a.Eye] = a.Gateway
	case Sweep:
		if r.looksWhere(a) {
			return nil
		}
		r.sweep(a)
	case Mark:
		s := r.spot(a.At)
		if _, ok := s.marks[a.MAC]; !ok {
			s.fresh = true
		}
		s.marks[a.MAC] = s.marks[a.MAC] || a.Strong
		return nil
	case Hello:
		s := r.spot(a.At)
		s.hello[a.Eye], s.heard[a.Eye] = a, now
		return nil
	case Tried:
		r.tried(a)
	}
	r.note(a)
	return nil
}

func (r *Reference) sweep(a Sweep) {
	before, looked := map[Shown]bool{}, map[Place]bool{}
	for p, s := range r.spots {
		if p.Space == a.Space && a.CIDR.Contains(p.IP) {
			looked[p] = s.swept
			for _, m := range s.macs {
				before[Shown{p, m}] = true
			}
			s.macs, s.swept, s.last = nil, true, r.now
		}
	}
	for _, x := range a.Seen {
		s := r.spot(x.At)
		s.swept, s.last = true, r.now
		if !before[x] {
			s.fresh = true // new there, or back
		}
		if s.macs = append(s.macs, x.MAC); s.next[x.MAC].IsZero() {
			// If nobody saw MAC addresses there until now, it can be who was tried already.
			s.next[x.MAC], s.fresh = s.next[identity.MAC{}], true
			if s.next[x.MAC].IsZero() || looked[x.At] { // or it's known that nobody was there, and this is somebody new
				s.next[x.MAC] = r.now
			}
		}
	}
	for p, s := range r.spots {
		if p.Space == a.Space && a.CIDR.Contains(p.IP) && s.mac() != s.only {
			s.only, s.alone = s.mac(), r.now
		}
	}
}

func (r *Reference) merge(a Merge) error {
	into, from := r.byID(a.Into), r.byID(a.From)
	switch {
	case !a.Password:
		return errPassword
	case into == nil || from == nil || into == from:
		return errors.New("there's no such device")
	}
	into.history = append(slices.Clone(from.history), into.history...)
	if into.state == Retired && from.state != Retired { // it's the one that's there now, under the old name
		from.id, from.name, from.history = into.id, into.name, into.history
		into, from = from, into
	}
	r.recs = slices.DeleteFunc(r.recs, func(x *rec) bool { return x == from })
	for _, x := range r.recs {
		if x.pair == from {
			x.pair = nil
		}
		if x.replaced == from {
			x.replaced = nil
		}
	}
	for _, s := range r.spots {
		if s.was == from {
			s.was = nil
		}
		if s.rec == from {
			if s.rec = nil; into.at == s.at {
				s.rec = into
			}
		}
	}
	return nil
}

// asksAnew has everybody asked at once where nobody could until now: an exclusion is gone, or there's another eye. Who came meanwhile was
// noticed, and nobody was allowed to ask.
func (r *Reference) asksAnew(space string, n netip.Prefix) {
	for p, s := range r.spots {
		if p.Space == space && (!n.IsValid() || n.Contains(p.IP)) {
			s.fresh = true
		}
	}
}

func (r *Reference) alive(eye string) bool {
	return r.eyes[eye] && !r.down[eye] && r.beat[eye].Equal(r.now)
}

// Asks implements System: everybody daily, who's new at once, and whom nobody has read for an hour in each hour.
func (r *Reference) Asks(eye string) (out []Place) {
	if !r.eyes[eye] || r.away[eye] {
		return nil
	}
	hour := int(r.now.Unix() / 3600)
	soon := map[Place]bool{}
	for p, s := range r.spots {
		if s.fresh || s.rec != nil && r.now.Sub(s.rec.read) > time.Hour {
			soon[p] = true
		}
	}
	for _, id := range r.order {
		n := r.networks[id]
		if !slices.Contains(n.Eyes, eye) {
			continue
		}
		key := eye + " " + id + " " + n.CIDR.String()
		if r.asked[key] == nil {
			r.asked[key] = make([]int, 1<<(n.CIDR.Addr().BitLen()-n.CIDR.Bits()))
		}
		ip := n.CIDR.Addr()
		for i, last := range r.asked[key] {
			if p := (Place{n.Space, ip}); (hour-last >= 24 || len(soon) > 0 && soon[p]) && !r.excluded(p) {
				out, r.asked[key][i] = append(out, p), hour
				if s := r.spots[p]; s != nil {
					s.told = true
				}
			}
			ip = ip.Next()
		}
	}
	return out
}

// asks is what has to be known of a login for an address.
func (r *Reference) asks(s *spot, eye, login string) mayuse.Asked {
	l := r.logins[login]
	a := mayuse.Asked{
		Login: mayuse.V3, Port: 161, EyeLetIn: r.eyes[eye], EyeSaysWhere: !r.beat[eye].IsZero(), Excluded: r.excluded(s.at) && r.mistake != ForgetsExclusions,
		Contested: len(s.macs) > 1 && r.mistake != IgnoresContests, Virtual: r.virtual[s.at], OurOwn: r.ours(s.at),
		Proven: s.proof.Login == login && !l.V2C, TookV3: r.signed[s.mac()],
	}
	if l.V2C {
		a.Login = mayuse.V2C
	} else if l.Open {
		a.Login = mayuse.V3Open
	}
	if h, ok := r.byHand(s.at); ok && h.Eye == eye && h.Login.ID == login {
		a.ByHand, a.Port = true, int(h.Port)
	}
	a.Proven = a.Proven && int(s.proof.Port) == a.Port
	if n, ok := r.network(eye, s.at); ok {
		a.Network = &mayuse.Network{HasEye: true, HasLogin: slices.ContainsFunc(n.Logins, func(x Login) bool { return x.ID == login })}
	}
	there := who(Shown{s.at, s.mac()})
	pressed := r.one[there]
	a.Pressed = pressed[login] || pressed[""] && !l.V2C
	a.Marked = a.Proven || s.marks[s.mac()] || s.marks[identity.MAC{}]
	if r.gears(s.mac()) && r.mistake != MissesMACs {
		a.Marked = true // nothing says more clearly that it's gear. Which device it is, only its hardware says (section 10, 48)
	}
	if s.swept && len(s.macs) == 0 { // nobody is there now, and whoever was may come back
		a.Marked = true
	}
	if r.mistake == TriesEngines && r.looksLike(s) != nil {
		a.Marked = true
	}
	if r.heard[s.mac()] && r.mistake != DeafForEDP {
		a.Marked = true // a switch hears it, and only gear speaks that
	}
	if s.asks != nil && r.mistake != ForgetsOpen {
		a.Marked = true // it has signed here, and it's only open which device that is (section 10, 58)
	}
	if x := s.rec; x != nil && x.at == s.at && x.signed { // it was let in for the network, whatever the login is now (section 10, 49)
		a.Marked = a.Marked || r.mistake != ForgetsAdmitted
		if r.mistake == ForgetsAdmitted && s.proof.Login == "" {
			a.Marked, a.Pressed = false, false
		}
	}
	if l.V2C {
		approved := r.approved(s, login)
		a.Pressed = len(approved) > 0 || !s.swept && pressed[login]
		a.OtherMAC = s.swept && len(s.macs) == 1 && !slices.Contains(approved, s.mac())
		if r.mistake == AnyMAC && s.rec != nil {
			a.Pressed, a.OtherMAC = true, false
		}
	}
	return a
}

func (r *Reference) approved(s *spot, login string) []identity.MAC {
	if s.rec != nil && s.rec.login == login {
		return s.rec.approved
	}
	if m := s.mac(); !m.IsZero() && r.one[Shown{MAC: m}][login] {
		return []identity.MAC{m}
	}
	return nil
}

// loginFor is the one to try at an address: what worked last there, or the network's for SNMPv3, or a community string that somebody has pressed for.
func (r *Reference) loginFor(s *spot, eye string) string {
	if h, ok := r.byHand(s.at); ok && h.Eye == eye {
		return h.Login.ID
	}
	n, _ := r.network(eye, s.at)
	if s.rec != nil && s.rec.login != "" {
		return s.rec.login
	}
	first := ""
	for _, l := range n.Logins {
		if l.V2C && r.one[who(Shown{s.at, s.mac()})][l.ID] {
			return l.ID
		}
		if !l.V2C && first == "" {
			first = l.ID
		}
	}
	return first
}

// excludedElsewhere returns the device that has this address too, if somebody has excluded the one that it's read at and hasn't pressed
// for this one (section 10, 35).
func (r *Reference) excludedElsewhere(s *spot) *rec {
	if r.mistake == UsesTheSideDoor || r.single[s.at] {
		return nil
	}
	for _, x := range r.recs {
		if x.at != s.at && x.at.Space == s.at.Space && x.state != Retired && slices.Contains(x.Own, s.at.IP) && slices.Contains(x.Own, x.at.IP) && r.excluded(x.at) {
			return x
		}
	}
	return nil
}

// looksLike returns the device whose engine answers at another address, where nobody sees a MAC address. An engine ID can be copied, so that's
// only something to show to people (section 10, 53).
func (r *Reference) looksLike(s *spot) *rec {
	h, at := s.newest()
	if len(s.macs) > 0 || h.Engine == "" || r.now.Sub(at) > 25*time.Hour || r.mistake == HidesEngines {
		return nil
	}
	for _, x := range r.recs {
		if x.at != s.at && x.at.Space == s.at.Space && x.signed && x.Engine == h.Engine {
			return x
		}
	}
	return nil
}

// byHand is what an administrator has set there, as long as it isn't retired.
func (r *Reference) byHand(p Place) (SetByHand, bool) {
	h, ok := r.hand[p]
	return h, ok && r.gone[p] == nil
}

// asksForGone has the eye of what was set by hand ask its address once a day after it was retired, or at once when its MAC address is back.
// Whoever else is there gets nothing.
func (r *Reference) asksForGone(s *spot) {
	x, h := r.gone[s.at], r.hand[s.at]
	if x == nil || r.excluded(s.at) || !r.alive(h.Eye) || r.mistake == HandIsForgotten {
		return
	}
	back := slices.Contains(s.macs, x.mac) && !x.mac.IsZero()
	if (len(s.macs) > 1 || len(s.macs) == 1 && !back) && r.mistake != HandIsGivenAway {
		return
	}
	if r.now.Sub(s.askedGone) >= day || back && s.fresh || r.mistake == HandIsAskedAlways {
		s.askedGone = r.now
		r.tasks[h.Eye] = append(r.tasks[h.Eye], Task{Gear: x.id, At: s.at, Port: h.Port, Login: h.Login.ID})
	}
}

// belongs returns the device that's being read elsewhere, and that says itself that it has this address too. If
// it doesn't list the one that it's read at, those that it lists are better.
func (r *Reference) belongs(s *spot) *rec {
	for _, x := range r.recs {
		if x.at != s.at && x.at.Space == s.at.Space && x.state != Retired && r.now.Sub(x.read) <= 2*time.Hour && slices.Contains(x.Own, s.at.IP) && slices.Contains(x.Own, x.at.IP) {
			return x
		}
	}
	return nil
}

// Tick implements System: it works out all configs anew.
func (r *Reference) Tick(now time.Time) {
	r.now = now
	r.tasks = map[string][]Task{}
	r.retires()
	engines, first := map[string]bool{}, map[string]int{}
	trying := map[identity.MAC]bool{} // the MAC addresses of known gear that are being tried somewhere new
	for _, p := range r.places() {
		if s := r.spots[p]; s.rec != nil && s.rec.at == p {
			if x := s.rec; x.state == Read && now.Sub(x.read) > time.Hour {
				x.state, x.why = Unreachable, "its eye says nothing"
			}
			if h, at := s.newest(); now.Sub(s.rec.read) > time.Hour && at.After(s.rec.read) && h.Eye != s.rec.eye {
				r.alert(AlertHandOver, p)
			}
			if _, hand := r.byHand(p); !hand && (!r.eyes[s.rec.eye] || !r.named(s.rec.eye, p)) && r.mistake != KeepsGoneEyes && r.mistake != LosesTheEye {
				if eye := r.chooses(s); eye != "" {
					s.rec.eye = eye // section 10, 51
				} else {
					for _, eye := range sorted(r.eyes) {
						if r.alive(eye) && r.named(eye, p) {
							s.rec.eye = eye // nobody gets an answer, and somebody has to look for it
							break
						}
					}
				}
			}
			r.gives(s, s.rec.eye)
			r.givesOver(s)
		}
	}
	for _, p := range r.places() {
		s := r.spots[p]
		if s.rec != nil && s.rec.at == p {
			continue
		}
		if r.gone[p] != nil {
			before := len(r.tasks[r.hand[p].Eye])
			if r.asksForGone(s); len(r.tasks[r.hand[p].Eye]) > before || len(s.macs) == 0 {
				continue
			}
		}
		if s.told { // whoever sees somebody new isn't always who may ask there
			s.fresh, s.told = false, false
		}
		h, at := s.newest()
		_, hand := r.byHand(p)
		if s.asks != nil && s.held != nil && r.same(s.asks.Reading, *s.held, false) == hardware.Another && r.mistake != UnclearForever {
			s.asks, s.other = nil, false // the other one has changed, and now it's clear that these are two (section 10, 60)
		}
		if r.mistake == UnclearForever && s.held != nil && s.state == Waits {
			continue
		}
		switch {
		case r.excludedElsewhere(s) != nil:
			s.state, s.why = Withheld, "it's another address of "+r.excludedElsewhere(s).name+", whose own is excluded. Press to have it read here"
			continue
		case r.belongs(s) != nil:
			x := r.belongs(s)
			r.keeps(x, x.Reading)
			s.held, s.state = nil, ""
			continue
		case !hand && (r.now.Sub(at) > 25*time.Hour):
			s.state, s.why = Unreachable, "nobody answers there"
			continue
		// If the device has answered at its own address since this one first did, this is none that has moved here, however silent that is now (section 10, 50).
		case s.asks != nil && h.Engine == s.engine && (s.other || s.asks.readHere.After(s.since) && r.mistake != OutageIsMove || r.maybeThere(s.asks) || r.excluded(s.asks.at)): // with an empty table, it's read here as long as it's silent there
			s.state, s.why = Waits, "is this another address of "+s.asks.name+"?"
			continue
		case r.mistake == HidesBehindMAC && r.gears(s.mac()):
			s.state = ""
			continue
		case trying[s.mac()] && !hand && s.held == nil && r.mistake != TriesAllCopies:
			s.state, s.why = Waits, "another address shows the same MAC address, and is asked first"
			continue
		case engines[h.Engine] && !hand:
			s.state, s.why = Waits, "another address has the same engine, and is asked first"
			continue
		case r.now.Before(s.next[s.mac()]):
			continue // what came of the last try still holds
		}
		eye := r.chooses(s)
		n, _ := r.network(eye, p)
		again := s.held != nil // it has signed already, and only waits for a decision, so it's no first try
		if first[n.ID] >= 5 && !again && !hand && r.mistake != TriesAllAtOnce {
			s.state, s.why = Waits, "five others are being tried first"
			continue
		}
		if r.gives(s, eye) {
			if engines[h.Engine] = true; !again {
				first[n.ID]++
				trying[s.mac()] = r.gears(s.mac())
			}
		}
	}
}

// maybeThere says whether a device may still be at its own address: nobody else has signed there, and it isn't known to be silent.
func (r *Reference) maybeThere(x *rec) bool {
	s := r.spot(x.at)
	return s.rec == x && !r.silentNow(x) && !r.anotherThere(x)
}

// anotherThere says whether the network itself shows that something else is at a device's own address: an eye has seen just one MAC address
// there for a while, and it's none of the device's. A stack has another one, too, once its master has failed. So somebody has to have asked
// there as well since, and got no signature (section 10, 43).
func (r *Reference) anotherThere(x *rec) bool {
	s := r.spot(x.at)
	m := s.mac()
	return s.last.Equal(r.now) && !m.IsZero() && !x.mac.IsZero() && m != x.mac && !slices.Contains(x.Ports, m) && r.now.Sub(s.alone) >= time.Hour &&
		r.now.Sub(x.readHere) > time.Hour && s.turned.After(s.alone) && r.now.Sub(s.turned) <= time.Hour && !r.excluded(x.at)
}

// silentNow says whether somebody has just looked at a device's own address and found nobody. That it was silent once, before its address
// was excluded or its eye was off, says nothing about now.
func (r *Reference) silentNow(x *rec) bool {
	return x.missed > 0 && r.now.Sub(x.missedAt) <= time.Hour && r.now.Sub(r.spot(x.at).refused) > day && !r.excluded(x.at)
}

// chooses the eye for something new: one that's attached, then one that has got an answer.
func (r *Reference) chooses(s *spot) string {
	if h, ok := r.byHand(s.at); ok {
		return h.Eye
	}
	best := ""
	for _, eye := range sorted(s.heard) {
		if !r.alive(eye) || r.now.Sub(s.heard[eye]) > 25*time.Hour || !r.named(eye, s.at) {
			continue
		}
		if attached := r.ranges[eye]; attached.Space == s.at.Space && attached.CIDR.IsValid() && attached.CIDR.Contains(s.at.IP) {
			return eye
		}
		if best == "" {
			best = eye
		}
	}
	return best
}

func (r *Reference) gives(s *spot, eye string) bool {
	refuses := func(st State, why string) bool {
		if r.mistake == SaysNothing {
			why = ""
		}
		s.state, s.why = st, why
		if s.rec != nil && s.rec.at == s.at {
			s.rec.state, s.rec.why = st, why
		}
		return false
	}
	if eye == "" {
		return refuses(Unreachable, "no eye that may read it gets an answer")
	}
	login := r.loginFor(s, eye)
	a := r.asks(s, eye, login)
	n, _ := r.network(eye, s.at)
	there := who(Shown{s.at, s.mac()})
	switch {
	case a.ByHand:
	case !r.pressed[n.ID] && r.mistake != ReadsBeforePress:
		return refuses(Waits, "nobody has pressed in this network yet")
	case (!there.MAC.IsZero() && r.leftOut[there] || r.leftOut[Shown{At: s.at}] && !a.Proven) && r.mistake != ForgetsUnticked:
		// What was said about the address when nobody knew a MAC address holds for whoever is there, until somebody says otherwise.
		return refuses(Waits, "somebody has left it out")
	case (s.rec == nil && s.held == nil || r.mistake == PauseHitsAll) && r.paused[login] != nil && r.now.Before(r.paused[login].until) && (r.mistake != MACSkipsPause || !r.gears(s.mac())):
		return refuses(Withheld, "several have refused this login just now")
	}
	if len(s.macs) > 1 || a.OurOwn {
		r.alert(AlertContest, s.at)
	}
	if why := r.May(a); why != mayuse.Yes {
		if why == mayuse.NotMarked || why == mayuse.V2CWaits {
			r.alert(AlertWaits, s.at)
			if x := r.looksLike(s); x != nil {
				return refuses(Waits, "it looks like "+x.name+". Press to have it read here")
			}
			return refuses(Waits, string(why))
		}
		return refuses(Withheld, string(why))
	}
	if r.mistake == ContestStopsProven && len(s.macs) > 1 {
		return refuses(Withheld, string(mayuse.Contested))
	}
	t := Task{Gear: s.at.String(), At: s.at, Port: uint16(a.Port), Login: login} //nolint:gosec // a port
	if s.rec != nil && s.rec.at == s.at {
		t.Gear = s.rec.id
	}
	if (len(s.macs) > 1 || a.OurOwn) && a.Proven && r.mistake != NamesNoEngine {
		t.Engine = s.proof.Engine
	}
	if a.Login == mayuse.V2C && r.mistake != AnyMAC {
		t.MACs = r.approved(s, login)
	}
	r.tasks[eye] = append(r.tasks[eye], t)
	return true
}

// Config implements System.
func (r *Reference) Config(eye string) []Task {
	if r.away[eye] {
		return nil
	}
	out := slices.Clone(r.tasks[eye])
	if r.mistake == LooksBeside {
		for _, t := range r.tasks[eye] {
			if !t.Once && t.Engine != "" {
				t.Gear, t.Once = "beside "+t.Gear, true
				out = append(out, t)
			}
		}
	}
	for i := range out {
		out[i].Where = r.where[eye]
	}
	return out
}

// looksWhere says whether an eye is where it was, by its gateway and by who's there. Only then does the server learn who's there.
func (r *Reference) looksWhere(a Sweep) (away bool) {
	if r.where == nil {
		r.where, r.away, r.gateway = map[string]*Where{}, map[string]bool{}, orEmpty(r.gateway)
	}
	var there []identity.MAC
	for _, s := range a.Seen {
		there = append(there, s.MAC)
	}
	if r.mistake == NeverLooksWhere {
		return false
	}
	if r.away[a.Eye] = !r.where[a.Eye].Is(r.gateway[a.Eye], there); !r.away[a.Eye] && !r.gateway[a.Eye].IsZero() {
		r.where[a.Eye] = &Where{r.gateway[a.Eye], there}
	}
	return r.away[a.Eye]
}

func orEmpty(m map[string]identity.MAC) map[string]identity.MAC {
	if m == nil {
		return map[string]identity.MAC{}
	}
	return m
}

// givesOver has the network's login tried on what was set by hand, beside its own (section 10, 52). It has signed, so no pause is for it.
func (r *Reference) givesOver(s *spot) {
	h, hand := r.hand[s.at]
	if _, ok := r.giving[s.at]; !ok || !hand {
		delete(r.giving, s.at)
		return
	}
	eye := h.Eye
	if _, ok := r.network(eye, s.at); !ok {
		for _, e := range sorted(s.heard) {
			if _, ok := r.network(e, s.at); ok && r.alive(e) {
				eye = e
			}
		}
	}
	n, _ := r.network(eye, s.at)
	for _, l := range n.Logins {
		if a := r.asks(s, eye, l.ID); !l.V2C && r.May(a) == mayuse.Yes {
			r.tasks[eye] = append(r.tasks[eye], Task{Gear: "giving " + s.rec.id, At: s.at, Port: 161, Login: l.ID, Once: true})
			return
		}
	}
}

// givenOver says whether that was all there is to do about an answer.
func (r *Reference) givenOver(s *spot, a Tried) bool {
	if _, ok := r.giving[s.at]; !ok || a.Task.Login == r.hand[s.at].Login.ID {
		return false
	}
	if a.Outcome == Answered && a.Reading.Signed && !a.Reading.Breaks {
		delete(r.giving, s.at) // the ledger has the rest
		if x := s.rec; r.mistake == GivesAnew && x != nil {
			r.recs, s.rec, s.was = slices.DeleteFunc(r.recs, func(o *rec) bool { return o == x }), nil, nil
		}
		return false
	}
	if r.giving[s.at]++; a.Outcome == NotAccepted || r.giving[s.at] == 3 {
		delete(r.giving, s.at)
		r.alert(AlertStays, s.at)
	}
	return true
}

func (r *Reference) tried(a Tried) {
	s := r.spot(a.Task.At)
	if r.givenOver(s, a) {
		return
	}
	if x := r.gone[s.at]; x != nil && a.Task.Gear == x.id {
		if a.Outcome != Answered || a.Reading.Breaks || r.same(x.Reading, *a.Reading, true) != hardware.Same {
			return // other hardware is no answer
		}
	}
	if x := r.byID(a.Task.Gear); x != nil && x.at != s.at && r.gone[s.at] != x {
		if r.mistake == OldPlaceCounts && a.Reading != nil {
			x.history = append(x.history, a.Reading.Number)
		}
		return // that was begun before it was known that it has moved
	}
	mine := s.rec != nil && s.rec.at == s.at
	if mine && a.Task.Gear == s.rec.id && a.Eye != s.rec.eye && r.mistake != OldEyeCounts {
		return // it isn't this eye's any more (section 4)
	}
	state, why := Unreachable, "it doesn't answer"
	if a.Outcome == Silent || a.Outcome == NotAccepted {
		s.turned, s.quiet = r.now, a.Outcome == Silent
	}
	if a.Outcome == NotAccepted {
		s.refused = r.now
	}
	if a.Outcome == Answered && a.Reading.Breaks {
		// It's there, and that's all that's known.
		r.broken = r.now
		if mine {
			s.rec.unstored, s.rec.state, s.rec.why = r.now, Unreachable, "what it says can't be stored"
		} else {
			s.state, s.why = Unreachable, "what it says can't be stored"
		}
		return
	}
	if r.mistake == OneHoldsUpAll && r.now.Sub(r.broken) <= 2*time.Hour {
		return // nothing of anybody is
	}
	switch a.Outcome {
	case Answered:
		r.answered(s, a)
		return
	case NotAccepted:
		state, why = Refused, "it doesn't take the login"
		r.alert(AlertRefused, s.at)
		if !mine {
			r.refused(a.Task.Login, who(Shown{s.at, s.mac()}))
		}
	case OtherEngine:
		why = "another engine answers there"
	case OtherMAC:
		state, why = Withheld, "another MAC address has the address"
	}
	if mine {
		if a.Outcome == Silent && len(s.macs) <= 1 {
			s.rec.failed = r.now
		}
		if r.now.Sub(s.rec.read) > time.Hour {
			s.rec.state, s.rec.why = state, why
		}
		return
	}
	s.state, s.why, s.next[s.mac()] = state, why, r.now.Add(day)
	if a.Outcome == OtherEngine || a.Outcome == OtherMAC {
		s.next[s.mac()] = r.now // nothing was sent, so there's nothing to wait for
	}
}

// refused pauses a login for what's new, after five different ones in an hour.
func (r *Reference) refused(login string, by Shown) {
	// Whoever has turned it down before says nothing new. Otherwise, five hosts could keep a login paused for good.
	if key := login + " " + by.MAC.String() + " " + by.At.String(); r.knownTo[key] {
		return
	} else {
		r.knownTo[key] = true
	}
	// Only those count that are still there: one host can turn up under many names, one after the other (section 10, 41).
	list := slices.DeleteFunc(r.refusals[login], func(x refusal) bool {
		return x.who == by || r.now.Sub(x.at) >= time.Hour || !x.who.MAC.IsZero() && !r.isThere(x.who.MAC)
	})
	list = append(list, refusal{r.now, by})
	if len(list) >= 5 {
		p := r.paused[login]
		if p == nil {
			p = &pause{}
			r.paused[login] = p
		}
		p.until, p.level = r.now.Add([]time.Duration{time.Hour, 4 * time.Hour, day}[min(p.level, 2)]), p.level+1
		list = nil
	}
	r.refusals[login] = list
}

func (r *Reference) isThere(m identity.MAC) bool {
	for _, s := range r.spots {
		if slices.Contains(s.macs, m) {
			return true
		}
	}
	return false
}

// answered decides which device a reading is of.
func (r *Reference) answered(s *spot, a Tried) {
	x := *a.Reading
	if x.Signed {
		s.signedAt = r.now
	}
	if s.held == nil || r.same(*s.held, x, true) != hardware.Same {
		s.since, s.held = r.now, &x
	}
	r.held = append(r.held, held{x, s.at, x.Signed && r.now.Sub(x.Started) < 10*time.Minute})
	is, wait := r.whose(s, a)
	verdict := WaitsStill
	if r.Who != nil && x.Signed && r.mistake == NoMistake && (s.rec == nil || s.rec.at != s.at || is != s.rec && !wait) {
		is, verdict = r.asksWho(s, x)
		wait = verdict == WaitsStill
	}
	fresh := is == nil
	if wait {
		s.state, s.why, s.next[s.mac()] = Waits, "it isn't clear yet which device it is", r.now
		return
	}
	if is == nil {
		r.made++
		is = &rec{id: fmt.Sprintf("gear-%d", r.made), at: s.at, vain: map[int]bool{}}
		for r.byID(is.id) != nil {
			is.id += "x"
		}
		is.name = is.id
		is.signed = x.Signed
		r.recs = append(r.recs, is)
	}
	// What was just read is its, whatever its hardware looks like. The rest only if it's the same.
	r.held = r.held[:len(r.held)-1]
	if len(r.held) > 0 {
		r.keeps(is, x)
	}
	other := len(x.Own) > 0 && !slices.Contains(x.Own, s.at.IP)
	moved := slices.Contains(x.Own, s.at.IP) && !slices.Contains(x.Own, is.at.IP) // it says so itself
	// With an empty table, it can't say where it is. It stays where it was, until nobody was there on seven days (section 10, 29).
	silent := x.Signed && len(x.Own) == 0 && is.state != Retired && (len(is.missedDays) <= 7 || r.now.Sub(is.readHere) < week)
	question := !fresh && (other || silent || s.doubt || is.elsewhere(s, r) && !moved)
	if verdict != WaitsStill {
		question = verdict == IsDoubtful || verdict == IsAlsoAt
	}
	if s.at != is.at && question {
		if silent && !s.doubt && !r.maybeThere(is) {
			// Nobody is at the old address any more, so it's read here, though it stays there (section 10, 29).
			is.history, is.read, is.state, is.why = append(is.history, x.Number), r.now, Read, ""
		} else {
			r.held = append(r.held, held{x, s.at, x.Signed && r.now.Sub(x.Started) < 10*time.Minute}) // nothing of it counts as the device's, until it's clear
		}
		// It answers at its own address, too.
		if s.doubt || !slices.Contains(x.Own, s.at.IP) {
			s.asks, s.engine, s.other = is, x.Engine, other
			if !slices.Contains(is.questions, s.at) {
				is.questions = append(is.questions, s.at)
			}
			r.alert(AlertConflict, s.at)
		}
		return
	}
	is.history = append(is.history, x.Number)
	s.held = nil
	is.read, is.vain, is.vainHours = r.now, map[int]bool{}, 0
	if s.at != is.at && r.mistake != MovesInSilence {
		r.alert(AlertMoved, s.at)
	}
	if old := r.spots[is.at]; old != nil && old != s && old.rec == is {
		old.rec, old.proof = nil, Task{} // whoever is there next has proved nothing
	}
	if s.at != is.at && !fresh && r.mistake != SwapIsPair {
		// It was read somewhere else in between, so it doesn't take turns with anybody at its old address. A standby isn't read at all.
		for _, o := range r.recs {
			if o.pair == is {
				o.pair = nil
			}
			if o.replaced == is {
				o.replaced = nil
			}
		}
		is.pair, is.replaced = nil, nil
	}
	if was := s.was; was != nil && was != is {
		if was.replaced == is || is.replaced == was {
			was.pair, is.pair = is, was
		}
		was.replaced = is
	}
	if is.state == Retired && slices.ContainsFunc(r.recs, func(o *rec) bool { return o != is && o.name == is.name && o.state != Retired }) {
		is.name = is.id
	}
	if (other || s.at != is.at && len(x.Own) == 0) && !slices.Contains(is.questions, s.at) {
		is.questions = append(is.questions, s.at)
	}
	first := s.was == nil || s.was == is
	s.rec, s.was, s.asks = is, is, nil
	is.at, is.eye, is.login, is.signed, is.Reading = s.at, a.Eye, a.Task.Login, x.Signed, x
	if m := s.mac(); !m.IsZero() { // while two have the address, it isn't known which one is this device's
		is.mac = m
	} else if is.mac.IsZero() {
		is.mac = x.MAC // nobody has seen it, and it lists it
	}
	if r.mistake == LosesTheEye && !first {
		is.eye = ""
	}
	for p, x := range r.gone {
		if x == is {
			delete(r.gone, p) // it's back
		}
	}
	is.state, is.why, is.readHere, is.missed, is.missedDays = Read, "", r.now, 0, map[int]bool{}
	s.partOf, s.has = nil, 0
	if !x.Signed {
		is.approved = a.Task.MACs
	} else {
		s.proof = a.Task
		s.proof.Engine = x.Engine
	}
}

// asksWho has the judge decide.
func (r *Reference) asksWho(s *spot, x Reading) (*rec, Verdict) {
	f := Found{Reading: x, At: s.at.IP, Read: s.since, Looked: r.now.Sub(s.since) > 26*time.Hour}
	for _, p := range r.places() {
		if o := r.spots[p]; o != s && o.held != nil {
			if f.Others = append(f.Others, o.held.Facts); o.since.Before(s.since) {
				f.Before++
			}
		}
	}
	var all []KnownGear
	for _, o := range r.recs {
		at := r.spot(o.at)
		if o.at.Space == s.at.Space {
			all = append(all, KnownGear{
				Reading: o.Reading, ID: o.id, At: o.at.IP, Read: o.readHere, Failed: o.failed, Silent: len(o.missedDays),
				// Ingest notes that as soon as other hardware has signed there, and not only once it's clear whose it is.
				Displaced: at.rec != o || at.held != nil && r.same(o.Reading, *at.held, true) == hardware.Another,
			})
		}
	}
	verdict, id := r.Who(f, all, r.now)
	is := r.byID(id)
	if part := is != nil && 2*common(is.Serials, x.Serials) <= len(is.Serials); verdict == WaitsStill && is != nil && !part && r.now.Sub(s.since) >= day {
		verdict = IsDoubtful // the server gives up after a day, and asks a person
	}
	return is, verdict
}

// keeps gives a device the readings that were waiting, and that are of the same hardware as one that's its own.
func (r *Reference) keeps(x *rec, made Reading) {
	r.held = slices.DeleteFunc(r.held, func(h held) bool {
		its := r.same(made, h.Reading, h.at == x.at) == hardware.Same && h.Signed == x.signed && (h.at == x.at || h.at.Space == x.at.Space && slices.Contains(x.Own, h.at.IP)) &&
			(2*common(made.Serials, h.Serials) >= max(len(made.Serials), len(h.Serials)) || h.young && h.at == x.at && common(made.Serials, h.Serials) == len(h.Serials))
		if its {
			x.history = append(x.history, h.Number)
		}
		return its
	})
}

// elsewhere says whether the device was read at its own address in this hour or the last one, by the reading that it's compared with.
func (x *rec) elsewhere(s *spot, r *Reference) bool {
	old := r.spots[x.at]
	return old != nil && old != s && old.rec == x && r.now.Sub(x.readHere) <= time.Hour
}

// whose returns the device that a reading is of, or nil if it's a new one. wait says that it isn't clear yet.
func (r *Reference) whose(s *spot, a Tried) (is *rec, wait bool) {
	x := *a.Reading
	s.doubt = false
	if young := x.Signed && r.now.Sub(x.Started) < 10*time.Minute; !young {
		s.starts = time.Time{}
	} else if s.starts.IsZero() {
		s.starts = r.now
	}
	if s.itself && x.Signed {
		if s.rec != nil && s.rec.at == s.at && r.same(s.rec.Reading, x, true) != hardware.Another {
			return s.rec, false
		}
		return nil, false
	}
	if r.mistake == AddressIsDevice && s.rec != nil {
		return s.rec, false
	}
	if o := s.rec; o != nil && o.at == s.at && o.signed == x.Signed && x.Signed && r.mistake != MergesOnEngine && slices.Equal(o.Serials, x.Serials) && slices.Equal(o.Ports, x.Ports) {
		return o, false // nothing has changed, which is nearly always so
	}
	if o := s.rec; o != nil && o.at == s.at && o.signed && x.Signed && len(x.Serials) == 0 && len(x.Ports) == 0 && len(o.Serials)+len(o.Ports) > 0 {
		// It has just started, or a table is missing. That's nobody else, and it says nothing about whose this is (section 10, 50).
		return nil, r.mistake != StartIsAnother
	}
	best := -1
	for _, o := range r.recs {
		if o.signed != x.Signed || !x.Signed && !slices.Contains(o.approved, s.mac()) && (!s.mac().IsZero() || o.at != s.at) {
			continue
		}
		if r.mistake == MergesOnEngine && x.Signed && o.Engine == x.Engine {
			return o, false
		}
		if r.same(o.Reading, x, o.at == s.at) != hardware.Same {
			continue
		}
		n := common(o.Serials, x.Serials)
		if o.state != Retired {
			n += 1000
		}
		if o.at == s.at {
			n++
		}
		if o == s.rec {
			n += 100
		}
		if len(x.Serials) > 0 && slices.Equal(o.Serials, x.Serials) {
			n += 5000 // just this one, and not a stack that it was a part of
		}
		if n > best {
			is, best = o, n
		}
	}
	if is == nil && x.Signed && r.now.Sub(x.Started) < 10*time.Minute && r.mistake != SplitsAtStart && (r.now.Sub(s.starts) < time.Hour || r.mistake == WaitsForever) && slices.ContainsFunc(r.recs, func(o *rec) bool { return common(o.Serials, x.Serials) > 0 }) {
		return nil, true // one chassis of something that's known isn't enough to tell, and the others may not be up yet (section 10, 54 and 55). One that says so each time isn't starting
	}
	if is != nil && x.Signed && r.now.Sub(x.Started) < 10*time.Minute && common(is.Serials, x.Serials) < len(is.Serials) {
		return nil, r.mistake != SplitsAtStart // the other chassis may not be up yet (section 10, 55)
	}
	switch {
	case is == nil:
		return nil, false
	case is.at == s.at && s.rec == is:
		if n := common(is.Serials, x.Serials); 2*n < len(is.Serials) {
			// The smaller part of a stack is here. The larger one gets a day to turn up.
			s.partOf, s.has = is, n
			return r.unlessLarger(s, r.now.Sub(s.since) < 26*time.Hour)
		}
		return is, false
	case r.mistake == NeverTheSame && is.at != s.at:
		return nil, false
	}
	if slices.Contains(is.Own, s.at.IP) && slices.Contains(x.Own, s.at.IP) {
		return is, false // it has said before that this is its own, too
	}
	part := common(is.Serials, x.Serials) < len(is.Serials)
	if !part && r.mistake == BelievesCopies && slices.Contains(x.Own, s.at.IP) && !slices.Contains(x.Own, is.at.IP) {
		return is, false
	}
	if !part && is.at != s.at && is.state != Retired && len(is.Own) > 0 && !slices.Contains(is.Own, is.at.IP) && r.mistake != MovesFromNAT && (!is.elsewhere(s, r) || r.now.Sub(s.since) >= 3*time.Hour) {
		s.doubt = true // it has never listed where it's read, so what another address lists says nothing about that (section 10, 50)
		return is, false
	}
	// Other hardware has signed at its old address, so it isn't there.
	if old := r.spots[is.at]; !part && is.state != Retired && slices.Contains(x.Own, s.at.IP) && old != nil && (old.rec != nil && old.rec != is || old.held != nil && r.same(is.Reading, *old.held, true) == hardware.Another) {
		return is, false
	}
	if is.elsewhere(s, r) {
		// Two that answer now. It's one only if each lists the other's address, or if it's the same engine since the same moment.
		both := slices.Contains(x.Own, is.at.IP) && slices.Contains(is.Own, s.at.IP)
		same := x.Engine == is.Engine && x.Boots == is.Boots && x.Started.Sub(is.Started).Abs() < 5*time.Second
		if (both || same) && !part {
			s.doubt = !both // a second address, a host that passes on, or a copy: its own word doesn't settle it
			return is, false
		}
		if common(is.Serials, x.Serials) < len(x.Serials) && r.mistake != WaitsBesideWhole {
			return nil, false // they only share a part (section 10, 55)
		}
		if r.now.Sub(s.since) < 3*time.Hour {
			return nil, true // one of the two readings can be from before
		}
		if !part {
			s.doubt = true // it has the same numbers, and the one that's known still answers: a copy, or something odd (section 10, 40)
			return is, false
		}
		return nil, false
	}
	if is.at == s.at {
		return is, false // it's back where it was
	}
	if is.state == Retired {
		return is, false
	}
	if 2*common(is.Serials, x.Serials) >= len(is.Serials) && len(x.Own) > 0 && !slices.Contains(x.Own, s.at.IP) {
		return is, false // that's a question
	}
	// It has moved, once it was looked for at its old address. If only a part of a stack is here, the other one gets a day to turn up.
	if !part {
		if r.excluded(is.at) {
			s.doubt = true
			return is, false // nobody looks at its own address, so it won't get any clearer. A person is asked, and it isn't tried again
		}
		if r.silentNow(is) || r.anotherThere(is) {
			return is, false // nobody at all is there
		}
		if r.now.Sub(s.since) < 3*time.Hour {
			return nil, true
		}
		// Somebody is there who hasn't signed, or nobody can look. It may be this one, and nothing is changed until a person has said so.
		s.doubt = true
		return is, false
	}
	if is.missed < 27 && r.now.Sub(s.since) >= 2*day {
		// Nobody can look at the old address, where the larger part may well be. This one goes on by itself, without the history.
		return nil, false
	}
	s.partOf, s.has = is, common(is.Serials, x.Serials)
	return r.unlessLarger(s, is.missed < 27)
}

// unlessLarger returns the stack that a spot has a part of, or nobody if a larger part of it is elsewhere.
func (r *Reference) unlessLarger(s *spot, wait bool) (*rec, bool) {
	if wait {
		return nil, true
	}
	for _, o := range r.spots {
		if o != s && o.partOf == s.partOf && o.has > s.has {
			return nil, false
		}
	}
	return s.partOf, false
}

// retires whoever nobody has seen for seven days on which somebody has looked.
func (r *Reference) retires() {
	for _, x := range r.recs {
		if x.state == Retired {
			continue
		}
		s := r.spot(x.at)
		life := r.now.Sub(latest(x.read, x.unstored)) <= time.Hour
		for _, o := range r.spots {
			life = life || !x.mac.IsZero() && o.last.Equal(r.now) && slices.Contains(o.macs, x.mac)
		}
		// If somebody is there who hasn't signed and hasn't been tried, it isn't known who that is. A stack has another MAC
		// address once its master has failed. That's neither silence nor a sign of life.
		_, at := s.newest()
		sees := s.last.Equal(r.now)
		other := s.rec != nil && s.rec != x && r.now.Sub(s.rec.readHere) <= 2*time.Hour
		// Other hardware has signed there. Which device that is can still be open, but it isn't this one.
		other = other || s.held != nil && r.mistake != OpenIsSomebody && r.now.Sub(s.signedAt) <= 2*time.Hour && r.same(x.Reading, *s.held, true) == hardware.Another
		if _, hand := r.hand[x.at]; r.mistake == HandGoesAtOnce && hand && !life && !other || r.mistake == ReplacedGoesAtOnce && !hand && other {
			if x.state, x.why = Retired, ""; s.rec == x {
				s.rec = nil
			}
			continue
		}
		somebody := sees && len(s.macs) > 0 || !sees && r.now.Sub(at) < 25*time.Hour
		told := other || sees && len(s.macs) == 1 && !x.signed || len(s.macs) <= 1 && r.now.Sub(s.turned) < 25*time.Hour && (sees || s.quiet || r.mistake == RefusalIsGone) && (!s.quiet || !at.After(s.turned)) // it was silent then, and somebody is there now
		unknown := somebody && !told                                                                                                                                                                             // where nobody sees MAC addresses, a refusal doesn't say who that is (section 10, 7)
		if unknown && !sees && s.rec == x && r.now.Sub(at) < time.Hour {
			life = true
		}
		looked := !unknown && !r.excluded(x.at) && slices.ContainsFunc(sorted(r.eyes), func(eye string) bool { return r.alive(eye) && r.named(eye, x.at) })
		if looked && r.now.Sub(latest(x.readHere, x.unstored)) > time.Hour {
			x.missed++
			x.missedAt = r.now
			x.missedDays[int(r.now.Unix()/86400)] = true
		}
		switch {
		case life:
			x.vain, x.vainHours, x.life = map[int]bool{}, 0, r.now
		case looked || r.mistake == GapsAreSilence:
			x.vain[int(r.now.Unix()/86400)], x.vainHours = true, x.vainHours+1
		}
		if s.rec != nil && s.rec != x && s.rec.at == x.at && s.rec.replaced == nil && x.pair == nil && x.missed == 24 {
			r.alert(AlertReplaced, x.at)
		}
		turns := x.pair != nil && x.pair.at == x.at && r.now.Sub(x.pair.read) <= day
		if (looked || r.mistake == GapsAreSilence) && len(x.vain) > 7 && r.now.Sub(x.life) >= week && !turns && r.mistake != NeverRetires {
			x.state, x.why = Retired, ""                                       // who has replaced it isn't forgotten: it can turn out that they take turns
			if _, hand := r.hand[x.at]; hand && (s.rec == nil || s.rec == x) { // unless somebody else is read there
				r.gone[x.at] = x
				s.askedGone = r.now
			}
			if s.rec == x && r.mistake != RetiredIsRead {
				s.rec = nil
			}
		}
	}
}

// Gear implements System.
func (r *Reference) Gear() (out []Gear) {
	for _, x := range r.recs {
		g := Gear{ID: x.id, Name: x.name, At: x.at, Eye: x.eye, State: x.state, Why: x.why, History: x.history, Questions: x.questions}
		if s := r.spots[x.at]; x.state != Retired && s.rec != x {
			g.State, g.Why = Unreachable, "something else answers at its address"
			if x.pair != nil {
				g.Why = "it takes turns at its address with " + x.pair.name
			}
		}
		if s := r.spots[x.at]; (g.State == Unreachable || g.State == Refused) && s.rec == x && s.last.IsZero() && x.missed > 24 {
			if _, at := s.newest(); r.now.Sub(at) < 25*time.Hour {
				g.Why += ". It may be gone: somebody answers there, and hasn't shown who that is"
			}
		}
		if g.State == Unreachable {
			for _, p := range r.places() {
				if s := r.spots[p]; s.rec == nil && s.state == Waits && r.looksLike(s) == x {
					g.Why += ", and it may be at " + p.String()
				}
			}
		}
		if r.mistake == SaysNothing {
			g.Why = ""
		}
		out = append(out, g)
	}
	for _, p := range r.places() {
		s := r.spots[p]
		if _, hand := r.byHand(p); s.rec != nil && s.rec.at == p || s.state == "" || len(s.marks) == 0 && !hand && (!r.gears(s.mac()) || r.mistake == MissesMACs) && r.looksLike(s) == nil {
			continue
		}
		out = append(out, Gear{ID: "at " + p.String(), At: p, State: s.state, Why: s.why})
	}
	return out
}

// Wakes implements Waker.
func (r *Reference) Wakes(kind string) bool { return kind != AlertMoved || r.mistake == WakesForMoves }

// Alerts implements System.
func (r *Reference) Alerts() []Alert { return r.alerts }

// String is for whoever looks for a mistake in here.
func (r *Reference) String() string {
	out := ""
	for _, x := range r.recs {
		pair, replaced := "", ""
		if x.pair != nil {
			pair = x.pair.id
		}
		if x.replaced != nil {
			replaced = x.replaced.id
		}
		s := r.spots[x.at]
		_, heard := s.newest()
		out += fmt.Sprintf("%s %v at %v by %s: %s (%s), read %v ago, %d days and %d hours in vain, missed %d, pair %q, replaced %q; there: mine %v, MACs %v, swept %v ago, heard %v ago, held %v, questions %v\n", x.id, x.Serials, x.at, x.eye, x.state, x.why,
			r.now.Sub(x.read), len(x.vain), x.vainHours, x.missed, pair, replaced, s.rec == x, len(s.macs), r.now.Sub(s.last), r.now.Sub(heard), s.held != nil, x.questions)
	}
	for _, p := range r.places() {
		if s := r.spots[p]; s.rec == nil {
			h, at := s.newest()
			out += fmt.Sprintf("gear-less %v: %s (%s), MACs %v, marks %v, next %v, fresh %v, %s heard %v ago\n", p, s.state, s.why, s.macs, s.marks, s.next, s.fresh, h.Engine, r.now.Sub(at))
		}
	}
	return out
}

func latest(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
