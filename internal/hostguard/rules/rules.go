// Package rules decides what the host firewall guard lets through. It turns the host
// configuration into an nftables table, as text, and does nothing else: no files, no
// commands, no kernel. The files in testdata are complete examples of the result.
//
// The eye host has an address on every VLAN, so without these rules it would be a way
// around the segmentation between them. The table:
//
//   - keeps other traffic from passing through the host into or out of a VLAN
//   - keeps the devices on a VLAN from opening connections to the host
//   - limits the worker container to what the configuration lists
//
// It never touches traffic on a management interface that has nothing to do with a VLAN
// or the worker, and it has no output rules, so it can't cut off the host itself.
//
// Changes here need the owner's approval.
package rules

import (
	"fmt"
	"net/netip"
	"strings"
)

// TableName is the inet table the guard owns. Nothing else should add to it: whatever
// differs from what Table returns is replaced.
const TableName = "panoptes_hostguard"

// Table returns the nftables table for a host, as a table block that nft can load. The
// same configuration always gives the same text. It fails if the configuration doesn't
// pass Validate.
//
// The chains are the same whatever the configuration says, so that one version of the
// table can replace another by swapping the rules inside them. The base chains then stay
// attached the whole time, and no packet passes between the old rules and the new.
func Table(h Host) (string, error) {
	if err := h.Validate(); err != nil {
		return "", err
	}
	t := &table{}
	t.line("table inet %s {", TableName)
	t.forward(h)
	t.blank()
	t.input(h)
	t.blank()
	t.vlanInput()
	t.blank()
	t.workerForward(h)
	t.blank()
	t.workerInput(h)
	t.blank()
	t.workerServices(h)
	t.line("}")
	return t.String(), nil
}

// table collects lines. In the methods below, one call to line is one line of the table.
type table struct{ strings.Builder }

func (t *table) line(format string, args ...any) { _, _ = fmt.Fprintf(t, format+"\n", args...) }
func (t *table) blank()                          { t.line("") }

// Base chains run at this priority. Docker, firewalld and ufw filter at 0 or later. An
// accept here only ends this table's part: their chains still see the packet. A drop is
// final.
const priority = "filter - 10"

// forward is about traffic passing through the host. That includes ports that Docker
// publishes, because their packets are redirected to a container and then forwarded.
func (t *table) forward(h Host) {
	t.line("\t# Traffic passing through this host, including to and from containers.")
	t.line("\tchain forward {")
	t.line("\t\ttype filter hook forward priority %s; policy accept;", priority)
	w := h.Worker
	if w != nil && len(w.VLANs) > 0 {
		t.blank()
		t.line("\t\t# Answers to connections the worker opened to a VLAN it may use.")
		t.line("\t\tiifname %s oifname %s ct direction reply ct state established,related accept", quoted(w.VLANs), quoted([]string{w.Bridge}))
	}
	if len(h.VLANs) > 0 {
		t.blank()
		if w == nil {
			t.line("\t\t# Nothing comes out of a VLAN, and nothing goes into one.")
			t.line("\t\tiifname %s counter drop", quoted(h.VLANs))
			t.line("\t\toifname %s counter drop", quoted(h.VLANs))
		} else {
			t.line("\t\t# Nothing else comes out of a VLAN, and only the worker goes into one.")
			t.line("\t\tiifname %s counter drop", quoted(h.VLANs))
			t.line("\t\tiifname != %s oifname %s counter drop", quoted([]string{w.Bridge}), quoted(h.VLANs))
		}
	}
	if w != nil {
		t.blank()
		t.line("\t\tiifname %s goto worker_forward", quoted([]string{w.Bridge}))
	}
	t.line("\t}")
}

// input is about traffic to the host's own addresses, whichever interface they're on.
func (t *table) input(h Host) {
	t.line("\t# Traffic to this host's own addresses.")
	t.line("\tchain input {")
	t.line("\t\ttype filter hook input priority %s; policy accept;", priority)
	if len(h.VLANs) > 0 || h.Worker != nil {
		t.blank()
	}
	if len(h.VLANs) > 0 {
		t.line("\t\tiifname %s goto vlan_input", quoted(h.VLANs))
	}
	if h.Worker != nil {
		t.line("\t\tiifname %s goto worker_input", quoted([]string{h.Worker.Bridge}))
	}
	t.line("\t}")
}

// vlanInput doesn't stop the eye from seeing anything: it captures packets before
// nftables gets them.
//
// Only the answering direction of a connection is let in. So a connection that a device
// opened to the host while the table was gone is cut when the table returns, as long as
// the kernel was tracking connections in the meantime. If it wasn't, because every rule on
// the host had been flushed, it takes whoever sends first after that for the one who
// opened the connection. One where that's the host lives on until it's closed.
func (t *table) vlanInput() {
	t.line("\t# From a VLAN to this host.")
	t.line("\tchain vlan_input {")
	t.line("\t\t# Answers to connections this host opened, and errors about them.")
	t.line("\t\tct direction reply ct state established,related accept")
	t.neighborDiscovery()
	t.line("\t\t# Multicast membership (IGMP and MLD), so that switches keep delivering the eye's groups.")
	t.line("\t\tip protocol igmp accept")
	t.line("\t\ticmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } accept")
	t.line("\t\tcounter drop")
	t.line("\t}")
}

// neighborDiscovery lets the kernel resolve and answer for IPv6 addresses. A hop limit of
// 255 proves the packet came from the link itself. Router advertisements and redirects
// aren't in the list, so they never reach the kernel.
func (t *table) neighborDiscovery() {
	t.line("\t\t# IPv6 neighbor discovery, but not router advertisements or redirects.")
	t.line("\t\ticmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept")
}

func (t *table) workerForward(h Host) {
	w := h.Worker
	if w == nil {
		t.noWorker("worker_forward")
		return
	}
	t.line("\t# From the worker to anything but this host's own addresses.")
	t.line("\tchain worker_forward {")
	if closed := without(h.VLANs, w.VLANs); len(closed) > 0 {
		t.line("\t\t# VLANs the worker may not use at all.")
		t.line("\t\toifname %s counter drop", quoted(closed))
	}
	t.line("\t\tjump worker_services")
	// One rule per range, not a set: on some kernels a lookup in a new interval set can
	// miss for a moment while the table is replaced, and a miss here would let through
	// what these rules exist to stop.
	t.line("\t\t# Never allowed, whatever the entries below cover: central services, loopback,")
	t.line("\t\t# link-local, multicast and cloud metadata. This host's own addresses don't get")
	t.line("\t\t# here; see worker_input.")
	for _, a := range w.central() {
		t.line("\t\t%s daddr %s counter drop", family(a), a)
	}
	for _, n := range never {
		t.line("\t\t%s daddr %s counter drop", family(n.Addr()), n)
	}
	if len(w.VLANs) > 0 {
		t.line("\t\t# VLANs the worker may use.")
		t.line("\t\toifname %s accept", quoted(w.VLANs))
	}
	if len(w.Routed) > 0 {
		t.line("\t\t# Ranges the worker may reach through other interfaces.")
		for _, r := range w.Routed {
			t.line("\t\toifname %s %s daddr %s accept", quoted([]string{r.Interface}), family(r.To.Addr()), r.To)
		}
	}
	t.line("\t\tcounter drop")
	t.line("\t}")
}

// workerInput has no exception for the worker's VLANs or routed ranges, so an address of
// this host inside one of them stays closed.
func (t *table) workerInput(h Host) {
	if h.Worker == nil {
		t.noWorker("worker_input")
		return
	}
	t.line("\t# From the worker to any of this host's own addresses.")
	t.line("\tchain worker_input {")
	t.neighborDiscovery()
	t.line("\t\tjump worker_services")
	t.line("\t\tcounter drop")
	t.line("\t}")
}

// workerServices matches the address the worker dialed, before Docker redirects a
// published port to a container. The same rules then work whether the service is on
// another host, behind a published port, or behind Docker's userland proxy.
func (t *table) workerServices(h Host) {
	w := h.Worker
	if w == nil {
		t.noWorker("worker_services")
		return
	}
	t.line("\t# What the worker always needs. These match the address it dialed, before any")
	t.line("\t# published port is redirected to a container.")
	t.line("\tchain worker_services {")
	t.line("\t\t# NATS")
	for _, e := range w.NATS {
		t.service(e.Addr(), "tcp", e.Port())
	}
	t.line("\t\t# The api's agent endpoint")
	for _, e := range w.Agent {
		t.service(e.Addr(), "tcp", e.Port())
	}
	if len(w.Resolvers) > 0 {
		t.line("\t\t# DNS")
		for _, a := range w.Resolvers {
			t.service(a, "udp", 53)
			t.service(a, "tcp", 53)
		}
	}
	t.line("\t}")
}

func (t *table) service(a netip.Addr, proto string, port uint16) {
	t.line("\t\tmeta l4proto %s ct original %s daddr %s ct original proto-dst %d accept", proto, family(a), a, port)
}

func (t *table) noWorker(chain string) {
	t.line("\t# Unused: no worker is configured.")
	t.line("\tchain %s {", chain)
	t.line("\t}")
}

// central returns the addresses of central services, each once.
func (w *Worker) central() []netip.Addr {
	var all []netip.Addr
	seen := map[netip.Addr]bool{}
	add := func(a netip.Addr) {
		if !seen[a] {
			seen[a] = true
			all = append(all, a)
		}
	}
	for _, e := range w.NATS {
		add(e.Addr())
	}
	for _, e := range w.Agent {
		add(e.Addr())
	}
	for _, a := range w.Central {
		add(a)
	}
	return all
}

// without returns the names in list that aren't in remove.
func without(list, remove []string) []string {
	var rest []string
	for _, name := range list {
		found := false
		for _, r := range remove {
			found = found || r == name
		}
		if !found {
			rest = append(rest, name)
		}
	}
	return rest
}

func family(a netip.Addr) string {
	if a.Is4() {
		return "ip"
	}
	return "ip6"
}

// quoted writes interface names as nft expects them: one name, or a set of them.
func quoted(names []string) string {
	if len(names) == 1 {
		return `"` + names[0] + `"`
	}
	return `{ "` + strings.Join(names, `", "`) + `" }`
}
