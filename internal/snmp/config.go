package snmp

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Defaults for what a Device leaves out.
const (
	DefaultPort           = 161
	DefaultTimeout        = 2 * time.Second
	DefaultMaxRepetitions = 25
)

// Profile is a family of devices that keep the same facts in the same tables.
type Profile string

// The profiles.
const (
	// ProfileAuto picks one from what the device says it is.
	ProfileAuto Profile = ""
	// ProfileStandard is for devices that follow the standard MIBs.
	ProfileStandard Profile = "standard"
	// ProfileCiscoIOS is for Cisco's Catalyst switches, with IOS or IOS-XE. They keep VLANs in
	// Cisco's own tables, and a forwarding table for each VLAN in a context of its own.
	ProfileCiscoIOS Profile = "cisco-ios"
	// ProfileExtremeEXOS is for Extreme's switches with EXOS, which is now called Switch Engine.
	// What they leave out of the standard tables is in Extreme's own.
	ProfileExtremeEXOS Profile = "extreme-exos"
)

// Config is which devices to read. The eye's runtime makes one from the desired config that it
// gets from the server.
type Config struct {
	// Version is the version of the desired config, for the envelopes of what's collected.
	Version uint64
	Devices []Device
	// Changing has the ID of the change of its login for each device that has one, also for those that aren't in Devices
	// right now. What's remembered about any other change is forgotten.
	Changing map[string]string
	// Exclude is never touched. A device in there is left alone, and its health says so.
	Exclude []netip.Prefix
	// Scanned are the networks that are scanned in each device's address space, by its ID. A router for one of
	// those has its neighbor cache read every minute, as long as that's quick and Intervals doesn't say otherwise.
	Scanned map[string][]netip.Prefix
	// Anchors are the addresses that those networks are reached by, where the eye isn't attached to them. Mostly,
	// each is the router's own.
	Anchors map[string][]netip.Addr
}

// Validate returns an error if Apply wouldn't take the config. A single device that's wrong is
// enough for that. Whoever wants the others to be read anyway has to leave that one out.
func (c *Config) Validate() error {
	var errs []error
	ids := map[string]bool{}
	for i := range c.Devices {
		d := &c.Devices[i]
		errs = append(errs, d.validate())
		if ids[d.ID] {
			errs = append(errs, fmt.Errorf("device %q is there twice", d.ID))
		}
		ids[d.ID] = true
	}
	for _, p := range c.Exclude {
		if !p.IsValid() {
			// It can't be skipped: whatever it was meant for would then be asked.
			errs = append(errs, fmt.Errorf("exclusion: %v isn't a prefix", p))
		}
	}
	return errors.Join(errs...)
}

func (c *Config) excludes(d *Device) bool {
	at := d.address().Addr()
	for _, p := range c.Exclude {
		if p.Contains(at) {
			return true
		}
	}
	return false
}

// defaultIntervals are for devices whose config doesn't have others. Forwarding tables and
// neighbor caches forget within minutes. The rest hardly ever changes.
var defaultIntervals = map[envelopev1.Method]time.Duration{
	envelopev1.Method_METHOD_SNMP_SYSTEM:     time.Hour,
	envelopev1.Method_METHOD_SNMP_INTERFACES: 15 * time.Minute,
	envelopev1.Method_METHOD_SNMP_ADDRESSES:  time.Hour,
	envelopev1.Method_METHOD_SNMP_LLDP:       15 * time.Minute,
	envelopev1.Method_METHOD_SNMP_CDP:        15 * time.Minute,
	envelopev1.Method_METHOD_SNMP_EDP:        15 * time.Minute,
	envelopev1.Method_METHOD_SNMP_FDB:        5 * time.Minute,
	envelopev1.Method_METHOD_SNMP_NEIGHBORS:  5 * time.Minute,
}

// DefaultInterval is how often a method runs, unless a device's config says otherwise. The
// poller can take longer, and for forwarding tables, it goes by how long the switch keeps
// them.
func DefaultInterval(m envelopev1.Method) time.Duration { return defaultIntervals[m] }

// Device is an infrastructure device: a switch, a router or an access point.
type Device struct {
	// ID is the device's ID in the eye's config.
	ID string
	// Address is where its agent listens. Port 0 means DefaultPort.
	Address     netip.AddrPort
	Credentials Credentials
	// Change is set while the credentials are being changed, and nobody knows whether the device has the new ones.
	Change *Change
	// EngineID is the SNMPv3 engine that's expected there. If another one answers, the device isn't sent
	// anything that's signed. If it's empty, a session is with whichever engine answers first.
	EngineID []byte
	// MAC is the device that may be sent the credentials, if it's set. Right before anything is sent, everybody
	// on the network is asked who has the address. Only if this one does, and nobody else, does anything go out.
	// It's for SNMPv2c, where whoever is at the address can read the community string.
	MAC net.HardwareAddr
	// MACs is the full list of approved MAC addresses (for stacks and failover pairs, up to 8). When set, every
	// answering MAC at the address must be in this list.
	MACs []net.HardwareAddr
	// Tied says that the SNMPv3 credentials are for this device alone, whether or not anybody else is known to have its address. If
	// EngineID answers, that's it. If another engine does, everybody on the network is asked who has the address, and only if
	// all that answer are among OwnMACs, the session is with that engine: some devices make up another ID whenever they start. Without
	// an EngineID, it has never signed anything. Then nothing goes out if a MAC address answers that isn't among OwnMACs, or without those, if two do.
	Tied    bool
	OwnMACs []net.HardwareAddr
	// ShownEngineID is one that nobody but this device has. If it's set, a community string only goes to whoever has just named it.
	ShownEngineID []byte
	// Ways are the interfaces that anything may be sent to it through.
	Ways    Ways
	Profile Profile

	// VRFs are the ones to read a router's neighbors and addresses in, besides its global
	// table. A device doesn't say by itself which ones it has.
	VRFs []VRF

	// Timeout is how long to wait for an answer the first time. Later tries wait twice as long.
	Timeout time.Duration
	// MaxRepetitions is how many rows to ask for at once. It goes down by itself for a device
	// that can't answer that many.
	MaxRepetitions int
	// Intervals replace the defaults of DefaultInterval, by method. A minute is the least.
	Intervals map[envelopev1.Method]time.Duration
	// Off are methods that never run. METHOD_SNMP_SYSTEM always does: it's what tells one kind
	// of device from another.
	Off []envelopev1.Method
	// FirstLook is for a device of which nobody knows yet whether it takes the credentials, or which one it is. What it
	// is, its interfaces and its addresses are read once each. Then it's left alone, and so it is once it has turned down
	// the credentials, or another engine has answered: whoever keeps trying can lock an account.
	FirstLook bool
	// Careful is what somebody has said about the neighbors that some devices can't be asked for safely.
	Careful Careful
	// PortHealth has it asked once an hour how many frames went wrong on each port, and how much power each gives. If only this is
	// different in another config, the device goes on undisturbed.
	PortHealth bool
	// KnownMaker is who made it, if it's one of package makers.
	KnownMaker string
}

// Ways says through which of the host's interfaces something may be sent to an address.
type Ways struct {
	// Only are the names of the only ones, if there are any.
	Only []string
	// Not are those that it isn't if there's no router on the way: another host has the address on their network.
	Not []string
}

// VRF is a separate routing table of a router, which it serves in a context of its own.
type VRF struct {
	// Name is the VRF's name on the router.
	Name string
	// Context is what the router calls its SNMP context. If it's empty, that's Name.
	Context string
	// Community is the community string that the router ties to the context, for SNMPv2c. If
	// it's empty, the device's own is used, with @ and the context's name after it.
	Community Secret
}

func (d *Device) address() netip.AddrPort {
	return netip.AddrPortFrom(d.Address.Addr().Unmap(), cmp.Or(d.Address.Port(), DefaultPort))
}

func (d *Device) allowedMACs() []net.HardwareAddr {
	if len(d.MACs) > 0 {
		return d.MACs
	}
	if len(d.MAC) > 0 {
		return []net.HardwareAddr{d.MAC}
	}
	return nil
}

func (d *Device) validate() error {
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if d.ID == "" {
		bad("a device has no ID")
	}
	if a := d.Address.Addr(); !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		bad("device %q: %v isn't the address of a device", d.ID, a)
	}
	if n := len(d.MAC); n != 0 && n != 6 {
		bad("device %q: its MAC address has %d bytes", d.ID, n)
	}
	for _, m := range d.MACs {
		if n := len(m); n != 6 {
			bad("device %q: an approved MAC address has %d bytes", d.ID, n)
		}
	}
	for _, m := range d.OwnMACs {
		if n := len(m); n != 6 {
			bad("device %q: a MAC address of its own has %d bytes", d.ID, n)
		}
	}
	if n := len(d.EngineID); n != 0 && (n < minEngineID || n > maxEngineID) {
		bad("device %q: its engine ID has %d bytes", d.ID, n)
	}
	if err := d.Credentials.validate(); err != nil {
		bad("device %q: %w", d.ID, err)
	}
	if d.Change != nil {
		if err := d.Change.validate(d); err != nil {
			bad("device %q: %w", d.ID, err)
		}
	}
	if _, ok := profiles[d.Profile]; !ok && d.Profile != ProfileAuto {
		bad("device %q: there's no profile %q", d.ID, d.Profile)
	}
	if d.Timeout < 0 {
		bad("device %q: the timeout is negative", d.ID)
	}
	if d.MaxRepetitions < 0 {
		bad("device %q: the number of rows to ask for is negative", d.ID)
	}
	names := map[string]bool{}
	for _, v := range d.VRFs {
		if v.Name == "" || names[v.Name] {
			bad("device %q: the VRF name %q is empty, or there twice", d.ID, v.Name)
		}
		names[v.Name] = true
	}
	for m, every := range d.Intervals {
		if _, ok := collectors[m]; !ok || every < minGap {
			bad("device %q: %v can't run every %v", d.ID, m, every)
		}
	}
	return errors.Join(errs...)
}
