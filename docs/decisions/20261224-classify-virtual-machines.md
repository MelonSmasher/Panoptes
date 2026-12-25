# Virtual machines are a fact and no type

**Context.** Many devices in an office are virtual machines, and Panoptes only said that their address is registered to
VMware or Proxmox. People want to see that at a glance, search for it, and put a tag on them.

**Decision.** Whether a device is a virtual machine, and on what, is a fact beside its maker, model, firmware and system.

- **It's no type.** A virtual firewall stays a firewall. Only where Panoptes would say "computer", or nothing, it says
  "virtual machine" instead.
- **An address alone makes it probable that it's one at all:** "probably a virtual machine, on VMware". Hypervisors give their
  guests addresses from blocks of their own, and `internal/identity/macrules.go` has them, because two neighbors in such a
  block are two machines. The company's name isn't enough: Microsoft's and Nutanix' addresses are on real things as well.
  - Of 00:50:56, VMware keeps the fourth byte from 40 to 7f for the hosts themselves, and Workstation gives its host c0.
  - Of 58:9c:fc, only 00:00:00/28 is bhyve's. FreeBSD gives the rest to its own interfaces, such as the bridge of a firewall on
    real hardware (`sys/net/ieee_oui.h`).
  - Of 00:15:5d, Hyper-V gives to guests and to the host alike. A server with teamed network cards can have no other.
- **It doesn't count if the device also has an address of real hardware.** A computer that runs virtual machines has interfaces
  with addresses like theirs.
- **What the device says itself makes it certain:** a network card that only virtual machines have (polled over SNMP), an
  appliance that's only sold as a virtual machine, or a Mac's model. A kernel that's made for virtual machines does so together
  with the address, but not in a block that containers use as well: they have the kernel of the computer that they're on.
  `internal/classify/rules/virtual.yaml` has these rules.
- **What it runs on can be less certain.** A machine keeps its address when it moves to another hypervisor. So if only the
  address names that, it's "virtual machine, probably on VMware".
- **A hypervisor is none.** If a device says that it's ESXi or Proxmox VE, it's no virtual machine, whatever its address. The
  title of a page counts less: it has to be on the hypervisor's port, not from a proxy, and it never beats a network card that
  only virtual machines have.
- **People can correct it,** also to "no".
- **`virtual:` finds the probable ones as well,** unlike `os:` and `maker:`. Nearly all are only probable, because nothing but the
  address speaks for them. A search that left them out would find almost nothing, and nobody would see why.

**What it doesn't know.**

- Containers of Proxmox, LXD and Incus have addresses from the same blocks, so some are called virtual machines.
- 00:16:3e is Xen's, but LXC and Incus before 6.11 use it as well, and Incus has 10:66:6a since. For both, it says "probably a virtual machine", and not on what.
- Proxmox VE before 8.1, and anybody who sets an address by hand, use blocks that say nothing.
- A hypervisor that runs in a virtual machine isn't found to be one.
- A Windows server that runs Hyper-V with teamed network cards is called "probably a virtual machine", unless it's polled.

**When it's installed.** 00:1a:4a, 50:6b:8d and 10:66:6a are new among the blocks where two neighbors are two machines, as those of
VMware, Hyper-V and Proxmox were before. A polled virtual router on Nutanix, oVirt or Incus with several network cards can be
split once: a card that it doesn't list with an address, or that's gone from its list, becomes a device of its own. Its name, tags
and notes stay with the polled one. Whoever sees that can merge the two again, and that stays. All devices are looked at again, and the index is built anew.
