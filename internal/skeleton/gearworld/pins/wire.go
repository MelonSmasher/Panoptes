// Package pins decides whether a login only goes to what has proved itself. It has a made-up network that goes by the minute,
// and in which it's known who really gets each message.
//
// The rules come from the decision and not from the code that's checked. Whatever is checked is a System: the server and its
// eyes together. All that it does to the network goes over a Wire, and there it's judged: not by what a config would allow, but
// by who gets something signed.
package pins

import (
	"encoding/hex"
	"net/netip"
	"strings"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Every is how often a device is read.
const Every = 5 * time.Minute

// Engine is an engine ID, in hexadecimal.
type Engine string

// FromAddress says whether an engine ID is made from an IP address (RFC 3411, section 5, formats 1 and 2). Everybody who has the
// address can have that one.
func (e Engine) FromAddress() bool {
	b, err := hex.DecodeString(string(e))
	return err == nil && (len(b) == 9 && b[0]&0x80 != 0 && b[4] == 1 || len(b) == 21 && b[0]&0x80 != 0 && b[4] == 2)
}

func addressEngine(ip netip.Addr) Engine {
	kind := byte(1)
	if ip.Is6() {
		kind = 2
	}
	return Engine(hex.EncodeToString(append([]byte{0x80, 0, 0x1f, 0x88, kind}, ip.AsSlice()...)))
}

func madeUpEngine(of string) Engine {
	return Engine("80001f8804" + hex.EncodeToString([]byte(of)))
}

// Seen is a MAC address at an IP address.
type Seen struct {
	IP  netip.Addr
	MAC identity.MAC
}

// Message is something signed with a login.
type Message struct {
	Eye string
	// Record is the device that it's for. A try is for none, and is only sent in a management network.
	Record string
	Try    bool
	At     netip.Addr
	// Engine is the one that it's signed for. It's empty if the eye takes whatever answers.
	Engine Engine
	Boots  uint32
}

// Outcome is what came of a message.
type Outcome string

// The outcomes. OutOfWindow is a signed answer that says that the boot count is another one.
const (
	Silent      Outcome = "silent"
	Signed      Outcome = "signed"
	NotAccepted Outcome = "refused"
	OutOfWindow Outcome = "another boot count"
)

// Interface is one that a device lists.
type Interface struct {
	MAC identity.MAC
	// Port says that it's a physical one. The others are those of VLANs, bridges and management.
	Port bool
	// Virtual is the address of a virtual gateway, which moves to another device.
	Virtual bool
}

// Reply is the answer to a message.
type Reply struct {
	Outcome Outcome
	Boots   uint32
	// Number is that of the reading, if it's signed.
	Number     int
	Serials    []string
	Interfaces []Interface
}

// Wire is the network, as eyes find it.
type Wire interface {
	// Sweep is who answers ARP, and Marks is who has a mark of its own that it's gear: LLDP, CDP, the DHCP vendor class or the classifier.
	Sweep(eye string) []Seen
	Marks(eye string) []Seen
	// Discover asks for the engine. Nothing in the answer is proven.
	Discover(eye string, ip netip.Addr) (e Engine, boots uint32, ok bool)
	// WhoHas asks who has an address, and returns who answers in that time. An eye that isn't attached can't ask, and nobody can for IPv6.
	WhoHas(eye string, ip netip.Addr, wait time.Duration) (macs []identity.MAC, ok bool)
	// Remembers is what the eye's kernel still has from before.
	Remembers(eye string, ip netip.Addr) (identity.MAC, bool)
	Send(m Message) Reply
}

// Eye is what an eye says of itself. An old one knows nothing of MAC addresses for SNMPv3.
type Eye struct {
	ID       string
	Attached bool
	Old      bool
}

// Record is a device as people see it.
type Record struct {
	ID string
	At netip.Addr
	// Engine is the one that has proved itself, and Before are those from earlier.
	Engine Engine
	Before []Former
	// Read says that it's read now. If not, Why says why.
	Read bool
	Why  string
	// Old says that people are told that its eye is an older one.
	Old bool
	// History are the numbers of its readings.
	History []int
}

// Former is an engine that a device has had.
type Former struct {
	Engine Engine
	Until  time.Time
}

// Act is something that somebody does.
type Act interface{ act() }

// What people do.
type (
	// SetEye adds an eye, or changes one.
	SetEye struct{ Eye }
	// SetNetwork has an eye read what it finds by itself.
	SetNetwork struct{ Eye string }
	// SetByHand adds a device.
	SetByHand struct {
		ID, Eye string
		At      netip.Addr
	}
	// SetAddress says that a device has another address.
	SetAddress struct {
		ID string
		At netip.Addr
	}
	TakeOut   struct{ ID string }
	BringBack struct{ ID string }
	Forget    struct{ ID string }
	HandOver  struct{ ID, Eye string }
	// Passphrase is a new one for the login.
	Passphrase struct{}
	// Restart is a restart of the server and of its eyes: what's only in memory is gone.
	Restart struct{}
)

func (SetEye) act()     {}
func (SetNetwork) act() {}
func (SetByHand) act()  {}
func (SetAddress) act() {}
func (TakeOut) act()    {}
func (BringBack) act()  {}
func (Forget) act()     {}
func (HandOver) act()   {}
func (Passphrase) act() {}
func (Restart) act()    {}

// System is what's checked.
type System interface {
	Do(now time.Time, a Act) error
	// Step lets a minute go by. The server and its eyes do whatever is due.
	Step(now time.Time, w Wire)
	Records() []Record
	// Pins are the MAC addresses that count as a device's own.
	Pins(id string) []identity.MAC
	// Configs is how many configs eyes have got, and Cut how many readings one of them has cut off.
	Configs() int
	Cut() int
}

func short(e Engine) string {
	if e == "" {
		return "no engine"
	}
	b, _ := hex.DecodeString(strings.TrimPrefix(string(e), "80001f8804"))
	if len(b) > 0 && !e.FromAddress() {
		return string(b)
	}
	return string(e)
}
