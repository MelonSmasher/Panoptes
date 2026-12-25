package classify

import (
	"cmp"
	"maps"
	"slices"
)

// Virtual is the fact that a device is a virtual machine, and on what. It's no type: a virtual firewall is a firewall.
// Its value is a key of Hypervisors, OtherHypervisor, or NotVirtual if a user says so.
const Virtual = "virtual"

const (
	// OtherHypervisor is for one that nobody knows.
	OtherHypervisor = "other"
	// NotVirtual is what only a user says of a device. As a rule's word, it says that the device runs virtual machines
	// itself. Then it's none, as far as anybody can tell: such a computer has addresses like theirs as well.
	NotVirtual = "no"
)

// hypervisors are what virtual machines run on, by a key that never changes.
var hypervisors = map[string]string{
	"bhyve": "bhyve", "hyper-v": "Hyper-V", "kvm": "KVM", "nutanix": "Nutanix", "parallels": "Parallels", "proxmox": "Proxmox", "virtualbox": "VirtualBox", "vmware": "VMware", "xen": "Xen",
}

// Hypervisors returns their keys, in alphabetical order.
func Hypervisors() []string { return slices.Sorted(maps.Keys(hypervisors)) }

// HypervisorName returns the name for people, such as "Hyper-V". It's empty for OtherHypervisor and NotVirtual.
func HypervisorName(key string) string { return hypervisors[key] }

func canBeVirtual(v string) bool {
	return hypervisors[v] != "" || v == OtherHypervisor || v == NotVirtual
}

// hypervisorSystems are what the computers run that virtual machines are on.
var hypervisorSystems = []string{"esxi", "proxmox"}

// HypervisorProbably is the Version of the fact Virtual if it's certain that the device is a virtual machine, and only
// probable on what: its address says that, and a machine keeps its address when it moves to another hypervisor. If the
// whole fact is only probable, this isn't set.
const HypervisorProbably = "probably"

// containersToo are the hypervisors whose blocks of addresses are also for containers. Those have the kernel of the computer
// that they're on, so its kernel says nothing about them.
var containersToo = []string{"proxmox", OtherHypervisor}

// virtual says whether the device is a virtual machine. By its address alone that's only probable: some hosts and some
// containers have such addresses too. If the device says so as well, it's certain. One that runs virtual machines itself
// isn't one, unless something that only a virtual machine has speaks against that.
func virtual(all []said, system *Fact) *Fact {
	if system != nil && !system.Probably && slices.Contains(hypervisorSystems, system.Value) {
		return nil
	}
	var best, own, address *said // own is its own word
	var reasons []FactReason
	host := 0.0
	for i := range all {
		x := &all[i]
		v := x.says[Virtual]
		switch {
		case v == "" || passedOn(*x):
			continue
		case v == NotVirtual:
			host = max(host, x.rule.strength())
			continue
		case x.rule.sources&fromVendor != 0:
			address = x
		case own == nil || x.rule.strength() > own.rule.strength():
			own = x
		}
		reasons = append(reasons, FactReason{Rule: x.rule.ID, Says: cmp.Or(HypervisorName(v), "virtual machine"), Strength: x.rule.strength(), Because: x.because})
		if best == nil || better(x, best) {
			best = x
		}
	}
	if best == nil || host >= Certainly || host > 0 && (own == nil || own.rule.strength() < Certainly) {
		return nil
	}
	from := best
	if own != nil {
		from = own
	}
	sure := from.rule.strength()
	if own != nil && address != nil && !slices.Contains(containersToo, address.says[Virtual]) {
		sure = strengths["certain"]
	}
	if sure < enough {
		return nil
	}
	slices.SortStableFunc(reasons, func(a, b FactReason) int {
		return cmp.Or(cmp.Compare(b.Strength, a.Strength), cmp.Compare(a.Rule, b.Rule))
	})
	f := &Fact{Fact: Virtual, Value: best.says[Virtual], Confidence: sure, Probably: sure < Certainly, Clue: from.from.Clue, Rule: from.rule.ID, Reasons: reasons}
	if !f.Probably && best.rule.strength() < Certainly && f.Value != OtherHypervisor {
		f.Version = HypervisorProbably
	}
	return f
}

// better says whether one knows more about what a virtual machine runs on: one that names it goes before one that doesn't.
func better(a, b *said) bool {
	knows := func(x *said) bool { return x.says[Virtual] != OtherHypervisor }
	if knows(a) != knows(b) {
		return knows(a)
	}
	return a.rule.strength() > b.rule.strength()
}

// guestOf gives a rule what the device runs on, by its address.
type guestOf struct{}

func (guestOf) parts(key string) map[string]string { return map[string]string{Virtual: key} }
