package indexer

import (
	"context"
	"net/netip"
	"time"

	"github.com/melonsmasher/panoptes/internal/ingest/single"
)

// Key names a device.
type Key struct{ OrgID, DeviceID string }

// Source reads devices from where the truth about them is kept.
//
// A device's version has to grow with every change to anything in its Device, apart from a
// LastSeen that has only moved a little. The index refuses a document unless its version is
// higher than what it has. The change and the new version have to be committed together, and
// followed by an index trigger.
type Source interface {
	// Devices returns the devices with these keys, in any order. Each one is as it was at a
	// single moment, its version included. It leaves out the ones that don't exist, but not
	// the ones that are gone.
	Devices(ctx context.Context, keys []Key) ([]Device, error)
	// Page returns the first devices after a key, at most limit of them, in the order of
	// their keys. It leaves out devices that are gone. The zero Key comes before all others.
	Page(ctx context.Context, after Key, limit int) ([]Device, error)
	// Current is like Page, but returns only the states. It also leaves out devices that OpenSearch refuses as they are.
	Current(ctx context.Context, after Key, limit int) ([]State, error)
	// States is like Devices, but returns only the states. One that somebody deleted is among them, and gone.
	States(ctx context.Context, keys []Key) ([]State, error)
	// PutGaps notes what the index lacks of these devices now, for people to see. Each device that was
	// written is in there, also if it lacks nothing.
	PutGaps(ctx context.Context, gaps []Gap) error
}

// Lacks is what an index doesn't have of a device.
type Lacks string

const (
	// Nothing means that it has everything.
	Nothing Lacks = ""
	// Some means that a document only holds so much, and the rest was left out.
	Some Lacks = "some"
	// Details means that OpenSearch refused the document, and took it without services and names.
	Details Lacks = "details"
	// All means that it refused that too.
	All Lacks = "all"
)

// Gap is what the index lacks of a device.
type Gap struct {
	Key
	Version int64
	Lacks   Lacks
	// Services is how many services were left out.
	Services int
}

// State says which version of a device is current, and whether it has a document.
type State struct {
	Key
	Version int64
	// Gone means that the device was merged into another one or retired, so it isn't in the
	// index, and can still come back. Or it was deleted, and can't.
	Gone bool
}

// Device is what the index needs to know about a device.
type Device struct {
	Reading        *single.SearchValues `json:"reading,omitempty"`
	SupportEnd     string               `json:"support_end,omitempty"`
	SupportRegular string               `json:"support_regular,omitempty"`
	State

	// Provisional means it's known only by an address, and Stale that it hasn't been seen
	// lately. A device can be both.
	Provisional, Stale bool

	MACs       []string // in lower case, with colons
	Randomized bool
	// Vendors are the companies that registered its MAC addresses.
	Vendors []string
	// ProbableVendors are who probably made it, for MAC addresses that nobody registered. A device that's read for
	// somebody who may only see some address spaces has none: what speaks for them can be from elsewhere.
	ProbableVendors []string
	// Site is where it was found, if that's known.
	Site *Ref
	// Eyes are those that have seen it.
	Eyes []Ref
	Tags []string
	// GivenTags are the ones that it has because a rule's search finds it. A device that's read for somebody who may only
	// see some address spaces has none: what the search found can be in another one.
	GivenTags []string
	// Note is what users wrote about it. A device that's read for somebody who may only see some address
	// spaces has none: nobody knows what it says about the others.
	Note string
	// Type is what kind of device it is: what a user says, or else the rules. Empty: unknown.
	Type string
	// Facts are its maker, its model and what it runs, as far as it says so itself.
	Facts []Fact
	// OwnWiFi is the Wi-Fi that it's on by its own sign-in. A device that's read for somebody who may only see some address
	// spaces has none.
	OwnWiFi string
	// Known says that a user has marked it as known.
	Known bool
	// Visitor says that it has only been seen in networks for visitors, and that nobody has decided anything about it.
	Visitor bool

	// Person is whoever has it or mainly uses it, Ownership whose it is (company, personal or unknown), and Use how many people
	// use it: see package whose. They're empty if nobody has ever signed in on it. Only administrators get to see them, and a device
	// that's read for somebody who may only see some address spaces has none.
	// PersonID is the permanent ID of their account, or the name again if somebody has only typed that.
	Person, PersonID, Ownership, Use string
	// PersonName and PersonDepartment are what a directory says about them.
	PersonName, PersonDepartment string
	// SigninRefused is when somebody was last refused on it as they signed in to the network, and SigninReasons are all reasons, in the last 90
	// days. It's for administrators only as well. That a computer introduces itself at its login screen and is refused is ordinary, and isn't here.
	SigninRefused time.Time
	SigninReasons []string

	FirstSeen, LastSeen time.Time
	// ArrivedAt is FirstSeen if its arrival was news. For one that had been a visitor, it's when it was first seen
	// in another network.
	ArrivedAt time.Time

	Names []Name
	// DHCP needn't have the hostname, which is among the names.
	DHCP DHCP
	// Bindings are its open ones, plus the ones that closed last. It doesn't hurt to have
	// more closed ones than the document shows.
	Bindings []Binding
	// Locations are where its MAC addresses are plugged in.
	Locations   []Location
	Services    []Service
	DeviceVulns []Vulnerability
	// SNMP is what it says about itself, if it's polled.
	SNMP SNMP
}

// Fact is something about a device besides its type: see package classify.
type Fact struct {
	// Fact is maker, model, firmware, os or virtual.
	Fact string `json:"fact"`
	// Value is a key of classify.Systems for os. It's empty if there are several.
	Value   string   `json:"value,omitempty"`
	Several []string `json:"several,omitempty"`
	// Version is a system's.
	Version string `json:"version,omitempty"`
	// Probably says that it isn't certain.
	Probably bool `json:"probably,omitempty"`
}

// The sources of names, best first. The first one that has a name gives the primary name.
var nameSources = []string{"user", "settings", "snmp", "dhcp", "lease", "sign_in", "mdns", "netbios", "rdns"}

// Name is something the device is called.
type Name struct {
	Name string `json:"name"`
	// Source is one of nameSources. A polled device has a name in the settings, and says one over SNMP.
	Source   string    `json:"source"`
	LastSeen time.Time `json:"last_seen,omitzero"`
}

// Binding is an address that the device holds, or once held.
type Binding struct {
	Space Ref
	IP    netip.Addr
	Open  bool
	// Contested means that another host uses the address too.
	Contested           bool
	FirstSeen, LastSeen time.Time
	// Rank says which address to show first: the one with the lowest.
	Rank int
}
