// Package gearworld decides whether switches, routers and access points may be read by themselves. It has a made-up
// network, people who do something in it, and the rules that hold after every hour, whatever happens.
//
// The rules come from the approved design and not from the code that's checked. Whatever is checked is a System.
// Reference is a small one, written from the same design, and it shows that the rules can be kept and that breaking
// them is noticed. An adapter for the real server only has to be another System.
package gearworld

import (
	"cmp"
	"net/netip"
	"slices"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/hardware"
)

// Place is an address in an address space: two sites can use the same addresses.
type Place struct {
	Space string
	IP    netip.Addr
}

func (p Place) String() string { return p.Space + "/" + p.IP.String() }

func (p Place) compare(q Place) int { return cmp.Or(cmp.Compare(p.Space, q.Space), p.IP.Compare(q.IP)) }

// Login is what somebody has entered.
type Login struct {
	ID  string
	V2C bool
	// Open is SNMPv3 without encryption.
	Open bool
}

// Task is a login in an eye's config, and where it goes. Everything in a config counts as given away to that eye.
type Task struct {
	Gear  string
	At    Place
	Port  uint16
	Login string
	// Engine is the only one that may get anything signed, if it's set. MACs are the only ones that may get a community
	// string, if there are any and the eye can see who has the address.
	Engine string
	MACs   []identity.MAC
	// Once says that the eye uses it until it has been answered, turned down or found another engine, and not again, however long it's
	// in the config.
	Once bool
	// Tied says that the login is for this device alone, and Own are the MAC addresses that are its own. Another engine only gets it if
	// everybody who answers at the address is among these. An older eye doesn't know either.
	Tied bool
	Own  []identity.MAC
	// Where is the network that the eye has to be in to use it. nil: the server doesn't know yet, or the eye is too old to look.
	Where *Where
}

// Looks is a system that brings an eye's own judgement of where it is, as the real one has it. Without it, eyes go by Task.Where.
type Looks interface {
	// Received applies the latest config to the eye. The server can write others while it's cut off.
	Received(eye string)
	// MaySend says whether an eye sends a login for a task now, from what's around it. It's asked before each reading, also while the
	// eye can't reach the server.
	MaySend(eye string, now time.Time, t Task, around Around) bool
}

// Around is what an eye's computer sees of the network that it's in.
type Around struct {
	Network netip.Prefix
	Gateway Shown   // the default gateway. The zero value: it has none
	There   []Shown // everybody who answers ARP, without the gateway
}

// Where is how an eye tells its own network from another one with the same addresses.
type Where struct {
	Gateway identity.MAC
	Sample  []identity.MAC // some of those that are there
}

// Is says whether that's the network where this is the gateway and these are there. A gateway's MAC address that many routers in the world share
// says nothing. Then, and if the gateway is another one, three of the sample have to be there, however large it is.
func (w *Where) Is(gateway identity.MAC, there []identity.MAC) bool {
	if w == nil || !gateway.IsZero() && gateway == w.Gateway && !sharedByRouters(gateway) {
		return true
	}
	n := 0
	for _, m := range w.Sample {
		if slices.Contains(there, m) {
			n++
		}
	}
	return n >= 3
}

// sharedByRouters says that a MAC address is one of VRRP's, which is the same wherever a virtual router has the same number.
func sharedByRouters(m identity.MAC) bool {
	return m[0] == 0 && m[1] == 0 && m[2] == 0x5e && m[3] == 0 && (m[4] == 1 || m[4] == 2)
}

// State is how it stands with a piece of gear.
type State string

// The five states of the design, and what's gone.
const (
	Known       State = "known through a neighbor"
	Waits       State = "waits for a press"
	Unreachable State = "can't be reached"
	Refused     State = "login refused"
	Read        State = "read"
	Withheld    State = "login withheld" // for a reason of section 1, which Why has
	Retired     State = "retired"
)

// Gear is one line of the list that people see.
type Gear struct {
	ID, Name string
	At       Place
	Eye      string
	State    State
	// Why says why it isn't read. Only what's read or retired may do without.
	Why string
	// History are the numbers of the readings that count as this device's.
	History []int
	// Questions are addresses of which a person has to say whether they're this one's.
	Questions []Place
}

// Alert is what people are told without asking.
type Alert struct {
	Kind string
	At   Place
}

// The kinds of alerts that the design names.
const (
	AlertRefused  = "login refused"
	AlertConflict = "address isn't in its table"
	AlertContest  = "two have its address"
	AlertHandOver = "its eye doesn't read it, and another could"
	AlertWaits    = "waits for a press"
	AlertReplaced = "did this take the place of what was there?"
	AlertStays    = "the network's login is refused, so it stays as it was set by hand"
	AlertMoved    = "it has moved here"
	AlertMerged   = "both answer, and somebody has said that they're one"
)

// System is what's checked: what the server does with what eyes and people tell it.
type System interface {
	// Do is something that a person does, or that an eye has noticed. An error means that it was refused, and that nothing has changed.
	Do(now time.Time, a Act) error
	// Tick is called once an hour, after everything that happened in it.
	Tick(now time.Time)
	// Asks are the addresses that an eye sends the discovery message to in this hour.
	Asks(eye string) []Place
	// Config are the logins that an eye gets.
	Config(eye string) []Task
	Gear() []Gear
	Alerts() []Alert
}

// Restorer is a system that can be put back to what it knew at a backup. Without that, the stories about it say nothing.
type Restorer interface {
	BackUp()
	Restore(now time.Time)
}

// Waker is a System that says which alerts are more than news.
type Waker interface{ Wakes(kind string) bool }

// Part is something of the design that a system can still be without. If it has a method Lacks that says so, a random network does
// without it, too.
type Part string

// The parts.
const (
	SNMPv2c   Part = "SNMPv2c by a press"
	Retiring  Part = "retiring what's gone"
	People    Part = "renaming, merging and handing over"
	Gateways  Part = "virtual gateways"
	WeakMarks Part = "marks that aren't enough"
	EDP       Part = "neighbors that are only heard over EDP"
	Confirmed Part = "a new passphrase takes the password"
)

// Act is one of the types below.
type Act interface{ act() }

// What people do. Password says that an administrator has just typed theirs. A stolen session can't do that.
type (
	// NameNetwork makes a management network, or changes one with the same ID.
	NameNetwork struct {
		ID       string
		Space    string
		CIDR     netip.Prefix
		Logins   []Login
		Eyes     []string
		Password bool
	}
	// AddRange adds a range that's scanned. It never has anything to do with logins.
	AddRange struct {
		Space, Eye string
		CIDR       netip.Prefix
	}
	// PressNetwork is "Read them": the first press. Ticked is what was shown and ticked, LeftOut what was shown and wasn't.
	PressNetwork struct {
		ID              string
		Ticked, LeftOut []Shown
	}
	// PressOne is a press for one piece of gear. For SNMPv2c it takes the password, and is for the MAC address in it.
	PressOne struct {
		Shown
		Login    string
		Password bool
	}
	// SetByHand is a device that an administrator has set, which doesn't need a management network.
	SetByHand struct {
		At       Place
		Port     uint16
		Eye      string
		Login    Login
		Password bool
	}
	Exclude struct {
		Space string
		CIDR  netip.Prefix
	}
	// Include deletes an exclusion.
	Include struct {
		Space    string
		CIDR     netip.Prefix
		Password bool
	}
	LetIn   struct{ Eye, Space string }
	ShutOut struct{ Eye string }
	Rename  struct{ Gear, Name string }
	// Merge says that From was Into, too.
	Merge struct {
		Into, From string
		Password   bool
	}
	HandOver struct{ Gear, Eye string }
	// TakeOut takes gear out of service, BringBack has it read again where it was, and Forget deletes it with its history.
	TakeOut   struct{ Gear string }
	BringBack struct{ Gear string }
	Forget    struct{ Gear string }
	// Reenter is a new passphrase for a login that's there already.
	Reenter struct {
		Login    string
		Password bool
	}
	// GiveToNetwork has the management network read what an administrator has set by hand. It keeps its own login until the network's has
	// been answered with a signature. If that's refused, nothing changes.
	GiveToNetwork struct{ Shown }
)

// Shown is a line of the list as it was when somebody saw it.
type Shown struct {
	At  Place
	MAC identity.MAC // zero if nobody sees it
}

// What eyes notice.
type (
	// Beat is a heartbeat, with the addresses that the eye says its own computer has.
	Beat struct {
		Eye string
		Has []Place
		// Down says that the interface that it reads through is down. It's alive, and can't look.
		Down bool
		// Older says that the eye goes by the engine alone, see Task.Tied.
		Older bool
		// Gateway is the MAC address of its default gateway, if it says one.
		Gateway identity.MAC
	}
	// Sweep is who answered ARP in a network that the eye is attached to.
	Sweep struct {
		Eye, Space string
		CIDR       netip.Prefix
		Seen       []Shown
	}
	// Mark says that something looks like gear. Strong is LLDP, CDP, the DHCP vendor class or the classifier.
	Mark struct {
		Shown
		Strong bool
	}
	// Virtual says that it's the address of a virtual gateway.
	Virtual struct{ At Place }
	// Hello is an answer to the discovery message. Nothing in it is proven.
	Hello struct {
		Eye     string
		At      Place
		Engine  string
		Boots   uint32
		Started time.Time
	}
	// Tried is what came of a task.
	Tried struct {
		Eye     string
		Task    Task
		Outcome Outcome
		// Reading is there if the outcome is Answered.
		Reading *Reading
	}
)

// Outcome is what came of using a login.
type Outcome string

// The outcomes. After OtherEngine and OtherMAC, nothing was sent.
const (
	Answered    Outcome = "answered"
	Silent      Outcome = "silent"
	NotAccepted Outcome = "refused"
	OtherEngine Outcome = "another engine"
	OtherMAC    Outcome = "another MAC address"
)

// Reading is what a device says of itself.
type Reading struct {
	Number int
	// Signed says that it was SNMPv3 with a signature.
	Signed  bool
	Engine  string
	Boots   uint32
	Started time.Time
	hardware.Facts
	// Breaks says that something in it can't be stored, whatever the reason.
	Breaks bool
	// Own is its address table. It can be empty.
	Own []netip.Addr
	// MAC is what the interface with those addresses has. It's no physical port, so it says nothing about the hardware.
	MAC identity.MAC
	// Hears are the neighbors that it hears over the Extreme Discovery Protocol, which only says their MAC addresses.
	Hears []identity.MAC
	// Bridge is the address that it goes by as a bridge, a stack's being its master's.
	Bridge identity.MAC
}

func (NameNetwork) act()   {}
func (AddRange) act()      {}
func (PressNetwork) act()  {}
func (PressOne) act()      {}
func (SetByHand) act()     {}
func (Exclude) act()       {}
func (Include) act()       {}
func (LetIn) act()         {}
func (ShutOut) act()       {}
func (Rename) act()        {}
func (Merge) act()         {}
func (HandOver) act()      {}
func (TakeOut) act()       {}
func (BringBack) act()     {}
func (Forget) act()        {}
func (Reenter) act()       {}
func (GiveToNetwork) act() {}
func (Beat) act()          {}
func (Sweep) act()         {}
func (Mark) act()          {}
func (Virtual) act()       {}
func (Hello) act()         {}
func (Tried) act()         {}
