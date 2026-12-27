package mayuse

import (
	"net/netip"
	"strings"
)

// About is what the words for a reason depend on, besides the reason itself. The zero value is right for whatever isn't in
// the settings yet.
type About struct {
	// Record says that the device has settings of its own, so it was read, or should be. Whatever is only found has none.
	Record bool
	// Single says that the device is an approved printer, battery backup or storage box rather than network gear.
	Single bool
	// V2C says that its login is a community string.
	V2C bool
	// Approved are the MAC addresses that somebody has approved for that, and Current is the one that has its address now,
	// or "" if nobody knows.
	Approved []string
	Current  string
	// Excluded is the address that's meant by ExcludedOther, and At the one where the device could be read all the same.
	Excluded, At netip.Addr
}

// This file is the one place that says to people why a login isn't sent, and what helps. Whoever shows it adds no promise
// and no advice of their own.

// Because says why, in words that fit behind "because" and end without a period. Empty for Yes.
func (r Reason) Because(a About) string {
	switch {
	case r == OtherMAC && a.Current != "" && len(a.Approved) > 0:
		return "another MAC address, " + a.Current + ", has its address now instead of the approved " + strings.Join(a.Approved, ", ")
	case r == ExcludedOther && a.Excluded.IsValid():
		return "its address " + a.Excluded.String() + " is excluded, and that means the whole device"
	}
	return map[Reason]string{
		NotLetIn:        "nobody has let in its eye yet",
		Restored:        "a backup was restored, and its address can be another device's by now",
		Unreachable:     "its eye can't get there",
		Excluded:        "its address is excluded",
		Contested:       "two devices have its address, and nobody knows which of them would get the login",
		ContestedSilent: "two devices had its address when one of the eyes there went silent, and it hasn't been clear since which of them has it",
		NoApprovedMAC:   "no MAC address has been approved for this SNMPv2c device yet",
		OtherMAC:        "another MAC address has its address now instead of an approved one",
		MACNotSeen:      "nobody sees its MAC address at its address now, and its eye is behind a router and can't look itself",
		NotSeen:         "it isn't seen at the moment",
		AddressOver:     "it hasn't answered over SNMPv2c for a week, and nobody can tell which device has its address by now",
		OtherHardware:   "other hardware answers at its address than what was read there over SNMPv2c",
		NoGear:          "it was read by itself, and it's no switch, router or access point",
		NoAnswer:        "it hasn't answered the community string of its network",
		OurOwn:          "its address is that of a computer that an eye or a worker runs on",
		Virtual:         "its address is a virtual gateway's, which moves from one router to another",
		Unsettled:       "nobody knows yet which device has its address",
		TookV3:          "it has answered over SNMPv3 before, so it isn't asked over SNMPv2c, which anybody can listen to",
		NotNamed:        "its address isn't in a network with gear",
		OtherLogin:      "its network doesn't take this login",
		OtherEye:        "its network isn't read by this eye",
		OtherPort:       "in a network with gear, only port 161 is asked",
		OldEye:          "its eye is too old for networks with gear",
		LeftAlone:       "its network is left alone",
		NotMarked:       "nothing says for sure that it's a switch, a router or an access point, so somebody has to say so",
		V2CWaits:        "SNMPv2c isn't encrypted, so somebody has to say that it may be read",
		ExcludedOther:   "another of its addresses is excluded, and that means the whole device",
		Deleted:         "it looks like one that somebody has deleted",
		OldLogin:        "its login has changed since the backup that was restored",
		AnotherNetwork:  "its eye is in another network than before",
	}[r]
}

// ByItself says that the login goes out again without anybody doing something in Panoptes, once the network is as it should be.
func (r Reason) ByItself(a About) bool {
	switch r {
	case Contested: // without an approved MAC address, a community string still waits for that
		return a.Single || !a.V2C || len(a.Approved) > 0
	case NotSeen, MACNotSeen, Unsettled:
		return true
	}
	return false
}

// Help is what somebody can do about it, as a request that ends without a period. For what's read, it also says if that goes
// on by itself afterwards. Empty for Yes.
func (r Reason) Help(a About) string {
	help := r.help(a)
	if a.Record && r.ByItself(a) {
		help += ". It's read again by itself once that's settled"
	}
	return help
}

func (r Reason) help(a About) string {
	const gear, exclusions = "under Settings, Network gear", "under Settings, Exclusions"
	device := gear
	if a.Record {
		device += ", at this device"
	}
	switch r {
	case NotLetIn:
		return "let the eye in under Settings, Eyes"
	case Restored:
		return "if it's still the same device, press \"Change how it's read\", test it and save it. For all devices with this login at once, enter the login again under Settings, SNMP logins"
	case Unreachable:
		if a.Single {
			return "choose an eye that has a network there"
		}
		return "choose an eye that has a network there " + device
	case Excluded:
		return "take the exclusion back " + exclusions + ", if it should be read"
	case Contested:
		const find = "find out which two have the address, and give one of them another"
		switch {
		case a.Single || !a.V2C: // a pair is only known by its approved MAC addresses, and only a community string goes by those
			return find
		case len(a.Approved) == 0:
			return find + ". Then approve the MAC address of the right one, or both if they're a pair that shares it on purpose, " + device
		}
		return find + ". If they're a pair that shares it on purpose, approve both MAC addresses " + device + ", and have an eye read it that's in the same network"
	case ContestedSilent:
		return "bring that eye back, or shut it out under Settings, Eyes, if it's gone for good. If the two are one device, merge them"
	case NoApprovedMAC:
		if a.Single {
			return "once the device is seen on the network with its MAC address, press \"Change how it's read\", test it and save it"
		}
		if a.Current != "" {
			return a.Current + " holds its address now. Approve it " + device + ", if that's the device"
		}
		return "approve its MAC address " + device + ", once it has been seen"
	case OtherMAC:
		if a.Single {
			return "if the device was replaced, press \"Change how it's read\", test it and save it"
		}
		return "if that's still the same device, for example with new hardware, approve the new MAC address " + device + ". If not, find out what has its address"
	case NotSeen:
		return "check that the device is on, and that the eye in its network is online. If that eye is gone for good, delete its network under Settings, Ranges"
	case MACNotSeen:
		return "read the router of its network over SNMP too, or put an eye into that network"
	case AddressOver:
		return "read it again " + gear + ", if it's still the same device"
	case OtherHardware:
		return "read it again " + gear + ", if it was replaced. If not, take it out of service"
	case NoGear:
		return "read it all the same " + gear + ", if you want its ports"
	case NoAnswer:
		return "see whether SNMP is on there, and which community string it takes. Then read it again " + gear
	case OurOwn:
		return "check at which address the device should be read, or add it as a single one " + gear
	case Virtual:
		return "read the device at an address of its own, or add it as a single one " + gear
	case Unsettled:
		return "wait for the next sweep"
	case TookV3:
		return "check why SNMPv3 stopped working on the device, or choose SNMPv2c " + device
	case NotNamed:
		return "add or widen its network " + gear
	case OtherLogin:
		return "add this login to the network, or choose another one, " + gear
	case OtherEye:
		return "add this eye to the network, or choose another one, " + gear
	case OtherPort:
		return "use port 161 on the device, or add it as a single one " + gear
	case OldEye:
		return "upgrade that eye"
	case LeftAlone:
		return "have gear looked for in its network again " + gear
	case NotMarked:
		return "have it read " + gear + ", if it's one"
	case V2CWaits:
		return "choose an SNMPv3 login for the network " + gear
	case ExcludedOther:
		at := "this address"
		if a.At.IsValid() {
			at = a.At.String()
		}
		return "take the exclusion back " + exclusions + ", or have it read at " + at + " all the same " + gear
	case Deleted:
		return "have it read after all " + gear
	case OldLogin:
		return "enter its login again " + device
	case AnotherNetwork:
		return "put that eye back into its network"
	}
	return ""
}
