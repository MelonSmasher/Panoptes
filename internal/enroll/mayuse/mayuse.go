// Package mayuse decides whether a login may go to an address through an eye. It's the one place where that's decided:
// what it refuses isn't in any eye's config.
//
// A login goes to whoever is at the address. SNMPv2c gives it away as it is, and SNMPv3 gives whoever gets a message
// something to guess the passphrase from. An eye that's in the wrong hands has every login in its config.
package mayuse

// Version is what a login is for.
type Version int

const (
	// V2C is a community string, which anybody can read who gets it.
	V2C Version = iota
	// V3Open is a user of SNMPv3 without encryption.
	V3Open
	// V3 is a user of SNMPv3 with encryption.
	V3
)

// Port is the one that gear in a management network is asked at.
const Port = 161

// Asked is everything that the answer depends on. The zero value is refused, and so is whatever somebody has left out:
// what speaks for it is true if it's so, and what speaks against it has to be looked up by the caller.
type Asked struct {
	Login Version
	Port  int

	// ByHand says that an administrator has set exactly this device, address, port and eye, with the password. That
	// isn't overruled by what we only conclude, such as that it's a virtual gateway's address: people do read routers
	// there, and routers that an eye runs on, and somebody can have changed a device to SNMPv2c. Only if two have the
	// address, nobody can know which of them the administrator has meant.
	ByHand bool
	// LeftAlone says that somebody has its network left alone. That's only for what nobody has set by hand.
	LeftAlone bool
	// Network is the management network that the address is in, or nil.
	Network *Network

	// EyeLetIn says that an administrator has let the eye's key in, and hasn't shut it out since.
	EyeLetIn bool
	// AddressOver says that a community string's device hasn't answered for a week since somebody said that it may be
	// asked, and that nobody can tell who has its address: no approved MAC address is seen there, and the eye can't ask for
	// it. Somebody else can have the address by now.
	AddressOver bool
	// OtherHardware says that something else has answered a community string at the address than what somebody has pressed
	// for, by its serial numbers or its ports. Whoever wants that one read says so again.
	OtherHardware bool
	// NoGear says of a community string that was sent by itself that Panoptes has stopped, because the device is no network gear.
	NoGear bool
	// EyeSaysWhere says that the eye tells which addresses its own computer has. Older ones don't.
	EyeSaysWhere bool
	// Unreachable is why the eye can't or mustn't reach the address in that address space, or "".
	Unreachable string

	// Restored says that this is from a backup, and that nobody has said since then that it still holds.
	Restored bool
	// Excluded, by an exclusion.
	Excluded bool
	// ExcludedOther says that another address of the device is excluded, by an exclusion of just that address: whoever has
	// done that means the device. It isn't so for what somebody has pressed for since, who knew that. It's only asked where
	// nobody has set the device by hand.
	ExcludedOther bool
	// Deleted says that somebody has deleted this very device, and that nobody has pressed for it since. It's only asked where
	// nobody has set the device by hand.
	Deleted bool
	// OldLogin says that the database was restored from a backup, that the device got another login after that, and that nobody has entered it
	// again. The device was out of service at the backup, so nobody knows who has got the old login since.
	OldLogin bool
	// Contested says that several have the address right now, ContestedSilent that a contest's sweeping eye went
	// silent and fewer than 3 ARP sweeps have seen it settled since, and Unsettled that it isn't known who does.
	Contested, ContestedSilent, Unsettled bool
	// NoApprovedMAC says that an SNMPv2c device on an attached IPv4 network has no approved MAC address yet.
	NoApprovedMAC bool
	// MACNotSeen says that nobody sees an approved MAC address at the address of an SNMPv2c device in a management network,
	// that its eye can't look itself, because there's a router in between, and that the device doesn't go on answering there either.
	MACNotSeen bool
	// OtherMAC says that a different MAC address holds the address now than any approved MAC for SNMPv2c on an attached IPv4 network, or
	// anywhere if the device is read after a press.
	OtherMAC bool
	// NotSeenNow says that an eye is attached to the device's IPv4 network and has swept it, the polling eye isn't attached,
	// and nobody sees an approved MAC at the address right now, whichever device that one is taken for. Once two sweeps
	// have missed it, the device's own word doesn't count.
	NotSeenNow bool
	// ApprovedPair says that an SNMPv2c failover pair read by an attached eye has all contesting MAC addresses in its approved list.
	ApprovedPair bool
	// Virtual says that it's the address of a virtual gateway, which moves from one router to another.
	Virtual bool
	// OurOwn says that the computer of an eye or a worker has it, by what those say. An eye can only say so of the
	// networks that it looks at.
	OurOwn bool

	// Proven says that the device has answered with a signature at this address, so it's known which engine it is. Another login
	// doesn't change that: it only goes to that one.
	Proven bool
	// TookV3 says that it has ever answered to any login with a signature. An answer to the question for its engine is
	// none: devices with nothing but SNMPv2c give that too.
	TookV3 bool

	// Marked says that something strong says it's a switch, a router or an access point: LLDP or CDP, the vendor class
	// in DHCP, or the classifier. The maker of its MAC address isn't.
	Marked bool
	// Pressed says that somebody has pressed for just this device. For SNMPv2c, that's the device with one MAC address.
	Pressed bool
}

// Network is what a management network says, as an administrator has set it with the password.
type Network struct {
	// HasLogin and HasEye say whether it names the login and the eye.
	HasLogin, HasEye bool
}

// Reason is why a login may not be used. Empty: it may.
type Reason string

// The reasons, in the order in which they're looked at.
const (
	Yes             Reason = ""
	NotLetIn        Reason = "eye_not_let_in"
	Restored        Reason = "restored_from_a_backup"
	Unreachable     Reason = "unreachable"
	Excluded        Reason = "excluded"
	Contested       Reason = "contested_address"
	ContestedSilent Reason = "contested_silent_eye"
	NoApprovedMAC   Reason = "no_approved_mac"
	OtherMAC        Reason = "other_mac"
	MACNotSeen      Reason = "mac_not_seen"
	NotSeen         Reason = "not_seen_now"
	AddressOver     Reason = "address_needs_another_press"
	OtherHardware   Reason = "other_hardware"
	NoGear          Reason = "no_gear"
	// NoAnswer is only for what's listed. See the api.
	NoAnswer      Reason = "never_answered"
	OurOwn        Reason = "our_own_address"
	Virtual       Reason = "virtual_address"
	Unsettled     Reason = "unsettled_address"
	TookV3        Reason = "took_v3_before"
	NotNamed      Reason = "not_in_a_management_network"
	OtherLogin    Reason = "login_not_for_this_network"
	OtherEye      Reason = "eye_not_for_this_network"
	OtherPort     Reason = "other_port"
	OldEye        Reason = "eye_too_old"
	LeftAlone     Reason = "network_left_alone"
	NotMarked     Reason = "waits_for_a_press"
	V2CWaits      Reason = "v2c_waits_for_a_press"
	ExcludedOther Reason = "other_address_excluded"
	Deleted       Reason = "somebody_deleted_it"
	OldLogin      Reason = "login_from_before_the_backup"
	// AnotherNetwork is only for what an eye hasn't read yet. See Elsewhere.
	AnotherNetwork Reason = "eye_in_another_network"
)

// Reasons are all of them. Each has its words in words.go.
var Reasons = []Reason{
	NotLetIn, Restored, Unreachable, Excluded, Contested, ContestedSilent, NoApprovedMAC, OtherMAC, MACNotSeen, NotSeen, AddressOver, OtherHardware, NoGear, NoAnswer, OurOwn, Virtual, Unsettled, TookV3, NotNamed, OtherLogin, OtherEye, OtherPort, OldEye, LeftAlone, NotMarked, V2CWaits, ExcludedOther, Deleted, OldLogin, AnotherNetwork,
}

// May says whether the login may be used, and if not, why.
func May(a Asked) Reason {
	// A device that has proved itself with a signature goes on while somebody else claims its address. Otherwise, anybody
	// could have it left alone by claiming that. Another one can't answer in its place without knowing the passphrase, and
	// the config names the engine that has signed: see Device.Only. A virtual address does move to another device.
	provenV3 := a.Login == V3 && a.Proven
	approvedPair := a.Login == V2C && a.ApprovedPair
	switch {
	case !a.EyeLetIn:
		return NotLetIn
	case a.Restored:
		return Restored
	case a.Unreachable != "":
		return Unreachable
	case a.Excluded:
		return Excluded
	case a.Deleted && !a.ByHand:
		return Deleted
	case a.OldLogin:
		return OldLogin
	case a.Contested && !provenV3 && !approvedPair:
		return Contested
	case a.ContestedSilent && !provenV3 && !approvedPair:
		return ContestedSilent
	case a.OtherHardware && a.Login == V2C && !a.ByHand:
		return OtherHardware
	case a.NoGear && a.Login == V2C && !a.ByHand:
		return NoGear
	case a.NoApprovedMAC && a.Login == V2C:
		return NoApprovedMAC
	case a.OtherMAC && a.Login == V2C:
		return OtherMAC
	case a.NotSeenNow && a.Login == V2C:
		return NotSeen
	case a.Login == V2C && a.AddressOver:
		return AddressOver
	case a.ByHand:
		return Yes
	case a.MACNotSeen && a.Login == V2C:
		return MACNotSeen
	case a.LeftAlone:
		return LeftAlone
	case a.ExcludedOther:
		return ExcludedOther
	case a.OurOwn && !provenV3:
		return OurOwn
	case a.Virtual:
		return Virtual
	case a.Unsettled && !provenV3:
		return Unsettled
	case a.Login == V2C && a.TookV3:
		return TookV3
	case a.Network == nil:
		return NotNamed
	case !a.Network.HasLogin:
		return OtherLogin
	case !a.Network.HasEye:
		return OtherEye
	case a.Port != Port:
		return OtherPort
	case !a.EyeSaysWhere:
		return OldEye
	case a.Pressed, provenV3: // what has been read with a signature needs no neighbor to go on saying what it is
		return Yes
	case a.Login == V2C: // whatever says that it's gear
		return V2CWaits
	case !a.Marked:
		return NotMarked
	}
	return Yes
}
