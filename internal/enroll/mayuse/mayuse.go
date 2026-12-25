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
	// Network is the management network that the address is in, or nil.
	Network *Network

	// EyeLetIn says that an administrator has let the eye's key in, and hasn't shut it out since.
	EyeLetIn bool
	// EyeSaysWhere says that the eye tells which addresses its own computer has. Older ones don't.
	EyeSaysWhere bool
	// Unreachable is why the eye can't or mustn't reach the address in that address space, or "".
	Unreachable string

	// Excluded, by an exclusion.
	Excluded bool
	// ExcludedOther says that another address of the device is excluded, by an exclusion of just that address: whoever has
	// done that means the device. It isn't so for what somebody has pressed for since, who knew that. It's only asked where
	// nobody has set the device by hand.
	ExcludedOther bool
	// Contested says that several have the address right now, ContestedSilent that a contest's sweeping eye went
	// silent and fewer than 3 ARP sweeps have seen it settled since, and Unsettled that it isn't known who does.
	Contested, ContestedSilent, Unsettled bool
	// NoApprovedMAC says that an SNMPv2c device on an attached IPv4 network has no approved MAC address yet.
	NoApprovedMAC bool
	// OtherMAC says that a different MAC address holds the address now than any approved MAC for SNMPv2c on an attached IPv4 network.
	OtherMAC bool
	// NotSeenNow says that an eye is attached to the device's IPv4 network, the polling eye isn't attached,
	// and nobody sees an approved MAC at the address right now.
	NotSeenNow bool
	// ApprovedPair says that an SNMPv2c failover pair read by an attached eye has all contesting MAC addresses in its approved list.
	ApprovedPair bool
	// Virtual says that it's the address of a virtual gateway, which moves from one router to another.
	Virtual bool
	// OurOwn says that the computer of an eye or a worker has it, by what those say. An eye can only say so of the
	// networks that it looks at.
	OurOwn bool

	// Proven says that the device has answered with a signature to just this login, and that nothing else was found
	// there since.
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
	Unreachable     Reason = "unreachable"
	Excluded        Reason = "excluded"
	Contested       Reason = "contested_address"
	ContestedSilent Reason = "contested_silent_eye"
	NoApprovedMAC   Reason = "no_approved_mac"
	OtherMAC        Reason = "other_mac"
	NotSeen         Reason = "not_seen_now"
	OurOwn          Reason = "our_own_address"
	Virtual         Reason = "virtual_address"
	Unsettled       Reason = "unsettled_address"
	TookV3          Reason = "took_v3_before"
	NotNamed        Reason = "not_in_a_management_network"
	OtherLogin      Reason = "login_not_for_this_network"
	OtherEye        Reason = "eye_not_for_this_network"
	OtherPort       Reason = "other_port"
	OldEye          Reason = "eye_too_old"
	NotEncrypted    Reason = "not_encrypted"
	NotMarked       Reason = "waits_for_a_press"
	V2CWaits        Reason = "v2c_waits_for_a_press"
	ExcludedOther   Reason = "other_address_excluded"
)

// Reasons are all of them, for those who have to say each in words.
var Reasons = []Reason{
	NotLetIn, Unreachable, Excluded, Contested, ContestedSilent, NoApprovedMAC, OtherMAC, NotSeen, OurOwn, Virtual, Unsettled, TookV3, NotNamed, OtherLogin, OtherEye, OtherPort, OldEye, NotEncrypted, NotMarked, V2CWaits, ExcludedOther,
}

// Words says it to people, in a sentence that ends without a period. Empty for Yes.
func (r Reason) Words() string {
	return map[Reason]string{
		NotLetIn:        "no administrator has let in the keys of its eye",
		Unreachable:     "its eye can't get there",
		Excluded:        "its address is excluded",
		Contested:       "two devices have its address, and nobody knows which of them would get the login",
		ContestedSilent: "two devices had its address before the eye that sweeps its network went silent, and fewer than three sweeps have seen it settled since",
		NoApprovedMAC:   "no MAC address has been approved for this device yet",
		OtherMAC:        "another MAC address has its address now instead of an approved one",
		NotSeen:         "not seen at the moment; read again as soon as it's back",
		OurOwn:          "its address is that of a computer that an eye or a worker runs on",
		Virtual:         "its address is a virtual gateway's, which moves from one router to another",
		Unsettled:       "nobody knows yet which device has its address",
		TookV3:          "it has taken SNMPv3 before, so it isn't asked over SNMPv2c",
		NotNamed:        "its address isn't in a management network",
		OtherLogin:      "its management network doesn't take this login",
		OtherEye:        "its management network isn't read by this eye",
		OtherPort:       "in a management network, only port 161 is asked",
		OldEye:          "its eye is too old for management networks, and has to be upgraded",
		NotEncrypted:    "in a management network, SNMPv3 has to be encrypted",
		NotMarked:       "nothing says for sure that it's a switch, a router or an access point, so somebody has to say so",
		ExcludedOther:   "another of its addresses is excluded, and that means the whole device",
		V2CWaits:        "SNMPv2c isn't encrypted, so somebody has to say that it may be read",
	}[r]
}

// Help is what somebody can do about it, as a request that ends without a period.
func (r Reason) Help() string {
	switch r {
	case Yes:
		return ""
	case Contested:
		return "find out which two devices have the address, and give one of them another — or if they are a failover pair that share the address on purpose, approve both MAC addresses on this page (a pair is only read by an eye in the same network). The login goes out again by itself after that. A device that has once been read over encrypted SNMPv3 is read all the while"
	case ContestedSilent:
		return "bring the silent eye back online so three ARP sweeps within 14 days see the address settled, or revoke that eye or change its range, or merge the two devices if they're one (with sweep intervals longer than 7 days, only a person can end the hold)"
	case NoApprovedMAC:
		return "approve the device's MAC address on its page once it is seen on the network"
	case OtherMAC:
		return "if the hardware was replaced, a stack master changed, or it's a failover pair, approve the new MAC address on its page"
	case ExcludedOther:
		return "take the exclusion back, or tick the device in the list of network gear to have it read at this address all the same"
	case NotSeen:
		return "wait until an eye attached to its network sees an approved MAC address at this address, check that the switch and that eye are online, or delete that eye's attached range (which asks for your password) if the eye is gone"
	case Unreachable:
		return "choose an eye that has a network there"
	}
	return "look at the device's settings"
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
	case a.Unreachable != "":
		return Unreachable
	case a.Excluded:
		return Excluded
	case a.Contested && !provenV3 && !approvedPair:
		return Contested
	case a.ContestedSilent && !provenV3 && !approvedPair:
		return ContestedSilent
	case a.NoApprovedMAC && a.Login == V2C:
		return NoApprovedMAC
	case a.OtherMAC && a.Login == V2C:
		return OtherMAC
	case a.NotSeenNow && a.Login == V2C:
		return NotSeen
	case a.ByHand:
		return Yes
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
	case a.Login == V3Open:
		return NotEncrypted
	case a.Pressed, provenV3: // what has been read with a signature needs no neighbor to go on saying what it is
		return Yes
	case !a.Marked:
		return NotMarked
	case a.Login == V2C:
		return V2CWaits
	}
	return Yes
}
