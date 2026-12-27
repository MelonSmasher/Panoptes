// Package home tells the eye's own networks from strange ones that have the same addresses. A computer can be carried away, a virtual
// machine moved, and a disk started elsewhere, and then the devices in the eye's config are somebody else's. None of them may get a login.
//
// This protects from accidents. Whoever knows the MAC address of the gateway can pretend to be there.
package home

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/melonsmasher/panoptes/internal/collect"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/snmp"
)

const (
	// enough is how many members have to be there. A strange network has none, because MAC addresses are unique. It's more than what's
	// carried along with an eye.
	enough = 3
	// fresh is how long an answer is good for.
	fresh = 10 * time.Second
	// silentAgain is how soon it looks again if it isn't clear where it is, and strangeAgain if it's somewhere else.
	silentAgain  = 10 * time.Second
	strangeAgain = 2 * time.Minute
	// fullAgain is how often everybody is asked while it isn't clear. In between, it's the gateways and a few others.
	fullAgain = time.Minute
	// sureAfter is how long others have to be there until that's said. Its own sweep has to have looked for the members at any address by then.
	// If there's none, sweepWithin is long enough. No login goes out meanwhile.
	sureAfter   = time.Minute
	sweepWithin = 5 * time.Minute
)

// Known is a network that the eye is attached to, as its config describes it.
type Known struct {
	ID        string `json:"id"`
	Interface string `json:"interface"`
	// Gateways prove by themselves which network it is. Of the Members, it takes three.
	Gateways []collect.Neighbor `json:"gateways,omitempty"`
	Members  []collect.Neighbor `json:"members,omitempty"`
	// UnknownYet means that nobody can say yet who's there.
	UnknownYet bool `json:"unknown_yet,omitempty"`
	// At is the interface that it was found on, if that's another one than Interface: the host has given it another name, or somebody has
	// moved the cable.
	At string `json:"at,omitempty"`
}

func (k *Known) on() string { return cmp.Or(k.At, k.Interface) }

// counts is whether anything could show that it's this network, or it's known that nobody can say yet. Any other one is as if there was none.
func (k *Known) counts() bool { return len(k.Gateways) > 0 || len(k.Members) >= enough || k.UnknownYet }

// proving returns it without those whose MAC address others have too.
func (k Known) proving() Known {
	is := func(n collect.Neighbor) bool { return shared(n.MAC) }
	k.Gateways, k.Members = slices.DeleteFunc(slices.Clone(k.Gateways), is), slices.DeleteFunc(slices.Clone(k.Members), is)
	return k
}

// State is what's known about where an interface is.
type State int

// The states. No login goes through an interface that isn't Own.
const (
	// NotKnown means that nobody answers, or that it's still looking.
	NotKnown State = iota
	Own
	// Another means that others are there. Then no login goes anywhere.
	Another
)

// Check is what the eye has found out about one network.
type Check struct {
	ID, Interface string
	State         State
	Since         time.Time
	Gateways      []collect.Neighbor
	Members       int
}

// Host is what this needs of the computer and its networks. It's in internal/collect, but for tests.
type Host struct {
	Attachments func() ([]collect.Attachment, error)
	// Allows returns why nothing may be sent through an interface now, or nil.
	Allows  func(name string) error
	Carrier func(index int) (changes uint32, ready bool, err error)
	Ask     func(ctx context.Context, name string, about []collect.Neighbor, done func([]collect.Neighbor) bool) ([]collect.Neighbor, error)
	SendsTo func(index int, ip netip.Addr) (identity.MAC, bool, error)
	WayTo   func(netip.Addr) (collect.Way, error)
}

// RealHost is this computer. Whoever sends the questions has to add Ask.
func RealHost() Host {
	return Host{
		Attachments: collect.Attachments, Carrier: collect.CarrierChanges, SendsTo: collect.SendsTo, WayTo: collect.WayTo,
	}
}

// Options are what a Keeper needs.
type Options struct {
	Host Host
	// File is where it remembers the networks, and which devices were read through them.
	File string
	// Owner is whose networks they are. Those of another one don't count.
	Owner string
	// Sweep has the eye look for everybody on an interface now, to call Heard with who answers.
	Sweep func(name string)
	// Back is called when logins may go out again.
	Back func()
	Log  *slog.Logger
}

// Keeper knows which networks are the eye's own, and looks whether it's in them. All of its methods can be called at the same time.
type Keeper struct {
	o Options

	// reading is held by whoever reads the host's interfaces.
	reading lock

	mu       sync.Mutex
	kept     kept
	excluded func(netip.Addr) bool
	// interfaces are those that the eye has a range on.
	interfaces []string
	places     map[string]*place // by the interface's name
	// asking has a lock for each interface, held by whoever asks there. Nobody waits for the answers on another interface.
	asking map[string]lock
	// routers are the ones that something was sent to lately, by the interface, besides those that the host has for everything.
	routers map[string]map[netip.Addr]snmp.Moment
	around  map[string]collect.Attachment
	seen    snmp.Moment // when around was looked up
	turn    int         // where search goes on. Only Watch uses it
	version int         // counts the changes of kept.Networks
	set     bool        // whether there's been a config: before that, nobody knows who mustn't be asked
}

// place is an interface that some of the networks are on.
type place struct {
	state State
	// strange means that others are there, also before that's said.
	strange bool
	since   time.Time // of what's said
	doubt   time.Time // since when it hasn't been its own. Zero: it is, or nobody has looked yet
	swept   bool      // its own sweep has looked for them since
	looked  snmp.Moment
	at      signature
	found   bool // whether it was there when it was looked at
	there   []collect.Neighbor
	members int
	// last are the members that answered last, and moved is where some were found, by their MAC addresses.
	last  []identity.MAC
	gates []identity.MAC // the gateways that did
	moved map[identity.MAC]netip.Addr
	sends map[netip.Addr]snmp.Moment // when the kernel was last asked where it sends for each router
	// missing are the routers that haven't answered when something was about to go there. Whoever waits for them is told once they do.
	missing map[netip.Addr]bool
	full    snmp.Moment // when everybody was last asked
	sought  snmp.Moment // when its networks were last looked for elsewhere
}

// signature is what an answer is only good for.
type signature struct {
	index   int
	changes uint32
	ready   bool
	addrs   string
}

func signed(a collect.Attachment) signature {
	return signature{a.Index, a.Changes, a.Ready, fmt.Sprint(a.Addrs, a.Routers)}
}

// lock is a mutex that isn't waited for any longer than a context lasts.
type lock chan struct{}

func newLock() lock { return make(lock, 1) }

func (l lock) take(ctx context.Context) error {
	select {
	case l <- struct{}{}:
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

func (l lock) free() { <-l }

// New returns a Keeper with what it remembers.
func New(o Options) *Keeper {
	k := &Keeper{o: o, reading: newLock(), asking: map[string]lock{}, places: map[string]*place{}, routers: map[string]map[netip.Addr]snmp.Moment{}, excluded: func(netip.Addr) bool { return false }}
	k.kept = k.load()
	return k
}

// Settings are what a config says about where the eye is.
type Settings struct {
	Networks []Known
	// Over are the IDs of networks that aren't the eye's any more.
	Over []string
	// Devices are the IDs of all that it reads, and Interfaces those that it has a range on.
	Devices, Interfaces []string
	// Excluded says who mustn't be asked.
	Excluded func(netip.Addr) bool
}

// Set takes over what a config says. Only one that says that a network is over opens anything. If it's missing, or nothing is left that could
// tell it from others, what's known goes on counting: the server can have been restored from before it knew that.
func (k *Keeper) Set(c Settings) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.excluded, k.interfaces, k.set = c.Excluded, c.Interfaces, true
	changed := false
	forget := func(gone func(id, name string) bool) {
		for id, names := range k.kept.Through {
			left := slices.DeleteFunc(slices.Clone(names), func(name string) bool { return gone(id, name) })
			if len(left) == len(names) {
				continue
			}
			if changed = true; len(left) == 0 {
				delete(k.kept.Through, id)
			} else {
				k.kept.Through[id] = left
			}
		}
	}
	forget(func(id, _ string) bool { return !slices.Contains(c.Devices, id) })
	var next []Known
	for _, old := range k.kept.Networks {
		i := slices.IndexFunc(c.Networks, func(n Known) bool { return n.ID == old.ID })
		if !slices.Contains(c.Over, old.ID) && (i < 0 || old.counts() && !ptr(c.Networks[i].proving()).counts()) {
			next = append(next, old)
		}
	}
	for _, n := range c.Networks {
		if slices.ContainsFunc(next, func(o Known) bool { return o.ID == n.ID }) {
			continue
		}
		n = n.proving()
		if i := slices.IndexFunc(k.kept.Networks, func(o Known) bool { return o.ID == n.ID }); i >= 0 && k.kept.Networks[i].Interface == n.Interface {
			n.At = k.kept.Networks[i].At // the config doesn't know that
		}
		next = append(next, n)
	}
	slices.SortFunc(next, func(a, b Known) int { return cmp.Compare(a.ID, b.ID) })
	if !slices.EqualFunc(next, k.kept.Networks, sameNetwork) {
		before := k.marked()
		k.kept.Networks = next
		changed = true
		k.version++
		marked := k.marked()
		maps.DeleteFunc(k.places, func(name string, _ *place) bool { return marked[name] == nil })
		for _, p := range k.places {
			p.looked = snmp.Moment{} // what was found out was about others
		}
		forget(func(_, name string) bool { return before[name] != nil && marked[name] == nil }) // that network is over
	}
	if changed {
		k.save()
	}
}

func ptr(n Known) *Known { return &n }

func sameNetwork(a, b Known) bool {
	return a.ID == b.ID && a.Interface == b.Interface && a.UnknownYet == b.UnknownYet && slices.Equal(a.Gateways, b.Gateways) && slices.Equal(a.Members, b.Members)
}

// marked are the networks that count, by interface. k.mu is held.
func (k *Keeper) marked() map[string][]Known {
	out := map[string][]Known{}
	for _, n := range k.kept.Networks {
		if n.counts() {
			out[n.on()] = append(out[n.on()], n)
		}
	}
	return out
}

var (
	errAnother = errors.New("the eye is in another network than before")
	errNowhere = errors.New("the eye can't tell yet whether it's in its own network")
)

// looks is how often May looks before it says no. At home, an answer can have become too old while others waited, a config can have come, or the
// gateway can have missed a question.
const looks = 3

// May returns nil if a login for a device may leave for an address now. Otherwise nothing may be sent. It's asked before each message, and
// asks the network if the last answer is too old. Without a device, nothing is remembered about the way.
func (k *Keeper) May(ctx context.Context, device string, to netip.Addr) (err error) {
	for range looks {
		again := false
		if again, err = k.may(ctx, device, to); err == nil || !again || ctx.Err() != nil {
			return err
		}
	}
	return err
}

// may is May once. again is whether it can be otherwise after another look.
func (k *Keeper) may(ctx context.Context, device string, to netip.Addr) (again bool, err error) {
	k.mu.Lock()
	marked, set := k.marked(), k.set
	k.mu.Unlock()
	if len(marked) == 0 {
		return false, nil
	}
	if !set {
		return false, errNowhere
	}
	way, err := k.o.Host.WayTo(to)
	if err != nil {
		return false, fmt.Errorf("looking up the way: %w", err)
	}
	if marked[way.Interface] != nil && way.Router.Is4() {
		k.note(way.Interface, way.Router)
	}
	// What's known about one interface says enough about it. For one that nothing is known of, all of them count.
	about := marked
	if marked[way.Interface] != nil {
		about = map[string][]Known{way.Interface: marked[way.Interface]}
	}
	if err := k.refresh(ctx, about); err != nil {
		return false, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	for name := range about {
		if k.places[name] == nil {
			return true, errNowhere
		}
	}
	if marked[way.Interface] == nil {
		return k.unmarked(device, way, marked)
	}
	p := k.places[way.Interface]
	switch {
	case p.strange:
		return false, errAnother
	case !p.found:
		return false, fmt.Errorf("%w: interface %s isn't there any more", errNowhere, way.Interface)
	case p.state != Own || !p.looked.Within(fresh):
		return p.state == Own, errNowhere
	}
	if changes, ready, err := k.o.Host.Carrier(way.Index); err != nil || !ready || changes != p.at.changes || way.Index != p.at.index {
		return true, errNowhere
	}
	if way.Router.Is4() && !k.excluded(way.Router) { // ARP says nothing about the others, and one that's excluded isn't asked
		if err := k.checkRouter(p, way); err != nil {
			return true, err
		}
	}
	k.remember(device, way.Interface)
	return false, nil
}

// unmarked decides about an interface that nothing is known of, such as that of a VPN, a mobile stick, or a network that's too small to be
// recognized. A device that was read through it before still is, as long as the interface has the same addresses and routers as it had then, or the
// eye is certainly at home: a laptop without its cable can be in anybody's Wi-Fi. Another one only is if the eye is certainly at home, and if it was never read
// through another interface, or is in a network that the eye has a range on.
//
// Nothing goes out there while others are in any network that's known: nobody can tell whether the eye was carried away, or only that network has
// changed. The same goes if an interface is gone and no other network proves that the eye is at home: its disk can be in another computer.
// k.mu is held.
func (k *Keeper) unmarked(device string, way collect.Way, marked map[string][]Known) (again bool, err error) {
	gone, proven, old := "", false, false
	for name := range marked {
		p := k.places[name]
		if p.strange {
			return false, errAnother
		}
		if !p.found {
			gone = name
		}
		if p.state == Own {
			recent := p.looked.Within(fresh)
			proven, old = proven || recent, old || !recent
		}
	}
	if gone != "" && !proven {
		return false, fmt.Errorf("%w: interface %s isn't there any more", errNowhere, gone)
	}
	names := k.kept.Through[device]
	a := k.around[way.Interface]
	if changes, _, err := k.o.Host.Carrier(way.Index); err != nil || a.Index != way.Index || a.Changes != changes {
		k.seen = snmp.Moment{} // it has changed since
		return true, fmt.Errorf("%w, and %s has just changed", errNowhere, way.Interface)
	}
	look := looksOf(a)
	if device != "" && slices.Contains(names, way.Interface) {
		if before, known := k.kept.Looks[way.Interface]; !proven && (!known || before != look) {
			return old, fmt.Errorf("%w, and %s has other addresses or routers than it had there", errNowhere, way.Interface)
		}
		if proven {
			k.picture(way.Interface, look)
		}
		return false, nil
	}
	for name := range marked {
		if p := k.places[name]; p.state != Own || !p.looked.Within(fresh) {
			return p.state == Own, fmt.Errorf("%w, and nothing is known about %s", errNowhere, way.Interface)
		}
	}
	if len(names) > 0 && (!way.Direct || !slices.Contains(k.interfaces, way.Interface)) {
		return false, fmt.Errorf("the way to the device leads through %s now, and it was read through %s", way.Interface, strings.Join(names, " and "))
	}
	k.remember(device, way.Interface)
	k.picture(way.Interface, look)
	return false, nil
}

// looksOf is what tells one network behind an interface from another without asking anybody. Of IPv6 only the networks count, because a host
// gives itself new addresses in them all the time.
func looksOf(a collect.Attachment) string {
	var all []string
	for _, p := range a.Addrs {
		switch ip := p.Addr().Unmap(); {
		case ip.Is4():
			all = append(all, p.String())
		case !ip.IsLinkLocalUnicast():
			all = append(all, p.Masked().String())
		}
	}
	for _, r := range a.Routers {
		if r.Is4() {
			all = append(all, "via "+r.String())
		}
	}
	slices.Sort(all)
	return strings.Join(slices.Compact(all), ", ")
}

// picture notes how an interface looks while the eye is certainly at home. k.mu is held.
func (k *Keeper) picture(name, look string) {
	if before, known := k.kept.Looks[name]; known && before == look {
		return
	}
	if k.kept.Looks == nil {
		k.kept.Looks = map[string]string{}
	}
	k.kept.Looks[name] = look
	k.save()
}

// remember notes that a device is read through an interface while the eye is at home. k.mu is held.
func (k *Keeper) remember(device, name string) {
	if device == "" || slices.Contains(k.kept.Through[device], name) {
		return
	}
	if k.kept.Through == nil {
		k.kept.Through = map[string][]string{}
	}
	k.kept.Through[device] = append(k.kept.Through[device], name)
	k.save()
}

const (
	// routerKept is for how long a router is asked after something was last sent to it, and maxRouters how many there can be on an interface.
	routerKept = time.Hour
	maxRouters = 64
)

// note has a router asked from now on whenever the eye looks at an interface. A network can have others than the host's default one.
func (k *Keeper) note(name string, router netip.Addr) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.excluded(router) {
		return
	}
	all := k.routers[name]
	if all == nil {
		all = map[netip.Addr]snmp.Moment{}
		k.routers[name] = all
	}
	if _, known := all[router]; !known {
		maps.DeleteFunc(all, func(_ netip.Addr, used snmp.Moment) bool { return !used.Within(routerKept) })
		if len(all) >= maxRouters {
			return
		}
		if p := k.places[name]; p != nil && !slices.ContainsFunc(p.there, func(n collect.Neighbor) bool { return n.IP == router }) {
			p.looked = snmp.Moment{} // nobody has asked this one yet
		}
	}
	all[router] = snmp.Now()
}

// checkRouter returns an error if the kernel would send to somebody else than whoever has just answered for the router. It asks at most once a
// second, because a large network has many neighbors. k.mu is held.
func (k *Keeper) checkRouter(p *place, way collect.Way) error {
	if p.sends[way.Router].Within(time.Second) {
		return nil
	}
	now := snmp.Now()
	mac, known, err := k.o.Host.SendsTo(way.Index, way.Router)
	if err != nil {
		return fmt.Errorf("looking up the gateway: %w", err)
	}
	if known && !slices.Contains(p.there, collect.Neighbor{IP: way.Router, MAC: mac}) {
		if !p.looked.Within(time.Second) {
			p.looked = snmp.Moment{} // it may have come back since, or be a new one
		}
		if p.missing == nil {
			p.missing = map[netip.Addr]bool{}
		}
		p.missing[way.Router] = true
		return fmt.Errorf("%w: its host sends to %s, and that isn't who has answered", errNowhere, mac)
	}
	if p.sends == nil {
		p.sends = map[netip.Addr]snmp.Moment{}
	}
	p.sends[way.Router] = now
	return nil
}

// refresh looks at every place that isn't known well enough. If it's clear that one isn't the eye's own, that's Watch's business.
func (k *Keeper) refresh(ctx context.Context, marked map[string][]Known) error {
	if err := k.lookAround(ctx, true); err != nil {
		return err
	}
	return k.lookAt(ctx, marked, func(name string, p *place) bool {
		return p == nil || p.at != signed(k.around[name]) || p.state == Own && !p.looked.Within(fresh)
	})
}

// flapped is whether the carrier of any place has come or gone since it was looked at.
func (k *Keeper) flapped() bool {
	k.mu.Lock()
	var all []signature
	for _, p := range k.places {
		if p.found {
			all = append(all, p.at)
		}
	}
	k.mu.Unlock()
	return slices.ContainsFunc(all, func(at signature) bool {
		changes, ready, err := k.o.Host.Carrier(at.index)
		return err != nil || changes != at.changes || ready != at.ready
	})
}

// lookAround reads the host's interfaces, at most once a second. If carrier is set, it also does if one has lost its carrier since.
func (k *Keeper) lookAround(ctx context.Context, carrier bool) error {
	if err := k.reading.take(ctx); err != nil {
		return err
	}
	defer k.reading.free()
	if carrier && k.flapped() {
		k.mu.Lock()
		k.seen = snmp.Moment{}
		k.mu.Unlock()
	}
	k.mu.Lock()
	recent := k.seen.Within(time.Second)
	k.mu.Unlock()
	if recent {
		return nil
	}
	now := snmp.Now()
	list, err := k.o.Host.Attachments()
	if err != nil {
		return fmt.Errorf("looking at the host's interfaces: %w", err)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.around, k.seen = map[string]collect.Attachment{}, now
	for _, a := range list {
		k.around[a.Name] = a
	}
	return nil
}

// lookAt looks at those of the places that are due, all at the same time. due is asked with k.mu held, and once more when nobody else asks there
// any more.
func (k *Keeper) lookAt(ctx context.Context, marked map[string][]Known, due func(name string, p *place) bool) error {
	var all sync.WaitGroup
	for name, networks := range marked {
		all.Go(func() {
			k.mu.Lock()
			if !due(name, k.places[name]) {
				k.mu.Unlock()
				return
			}
			asking := k.asking[name]
			if asking == nil {
				asking = newLock()
				k.asking[name] = asking
			}
			k.mu.Unlock()
			if asking.take(ctx) != nil {
				return
			}
			defer asking.free()
			k.mu.Lock()
			now := due(name, k.places[name])
			k.mu.Unlock()
			if now {
				k.look(ctx, name, networks)
			}
		})
	}
	all.Wait()
	return context.Cause(ctx)
}

// look asks who's on an interface, and says what that means.
func (k *Keeper) look(ctx context.Context, name string, networks []Known) {
	k.mu.Lock()
	a, found := k.around[name]
	excluded, version := k.excluded, k.version
	routers := slices.Clone(a.Routers)
	for r, used := range k.routers[name] {
		if used.Within(routerKept) && !slices.Contains(routers, r) {
			routers = append(routers, r)
		}
	}
	var last []identity.MAC
	moved := map[identity.MAC]netip.Addr{}
	athome, everybody := false, true
	var gates []identity.MAC
	if p := k.places[name]; p != nil {
		last = p.last
		maps.Copy(moved, p.moved)
		athome, gates = p.state == Own && p.at == signed(a), p.gates
		everybody = p.state == Own || p.at != signed(a) || !p.full.Within(fullAgain)
	}
	k.mu.Unlock()

	began := snmp.Now()
	r := answers{}
	var full snmp.Moment
	if found && a.Ready {
		routers = slices.DeleteFunc(routers, excluded)
		done := func(all []collect.Neighbor) bool { // once it's clear where it is, and who the routers are
			so := answers{slices.Concat(r.all, all)}
			return so.own(networks) && !slices.ContainsFunc(routers, func(ip netip.Addr) bool {
				return !slices.ContainsFunc(so.all, func(n collect.Neighbor) bool { return n.IP == ip })
			})
		}
		ask := func(about []collect.Neighbor) {
			about = slices.DeleteFunc(about, func(n collect.Neighbor) bool { return excluded(n.IP) })
			if len(about) == 0 || ctx.Err() != nil {
				return
			}
			got, err := k.o.Host.Ask(ctx, name, about, done)
			if err != nil {
				k.o.Log.DebugContext(ctx, "couldn't ask who's in the network", "interface", name, "error", err)
				return
			}
			r.add(got)
		}
		if len(last) == 0 {
			last = some(networks)
		}
		// A question to one alone has its MAC address in it. A strange switch would send it to everybody, and tell them who's at the eye's home.
		if athome || !everybody {
			these := networks
			if athome {
				these = answering(networks, gates)
			}
			ask(questions(these, routers, last, moved, athome))
		}
		if everybody && !r.own(networks) {
			full = snmp.Now()
			ask(questions(networks, routers, nil, moved, false))
		}
	}
	if ctx.Err() != nil {
		return // whoever asked has gone, and that says nothing
	}
	k.say(name, a, found, began, full, version, networks, r)
}

// say notes what the answers mean.
func (k *Keeper) say(name string, a collect.Attachment, found bool, began, full snmp.Moment, version int, networks []Known, r answers) {
	now := time.Now()
	k.mu.Lock()
	if version != k.version {
		k.mu.Unlock()
		return // another config has come, and this is about the one before
	}
	p := k.places[name]
	if p == nil {
		p = &place{since: now}
		k.places[name] = p
	}
	was, wasStrange, same := p.state, p.strange, p.at == signed(a)
	p.at, p.found, p.looked, p.there, p.members, p.sends = signed(a), found, began, r.all, r.members(networks), nil
	if full != (snmp.Moment{}) {
		p.full = full
	}
	waited := len(p.missing)
	maps.DeleteFunc(p.missing, func(ip netip.Addr, _ bool) bool {
		return slices.ContainsFunc(r.all, func(n collect.Neighbor) bool { return n.IP == ip })
	})
	unknown := slices.ContainsFunc(networks, func(n Known) bool { return n.UnknownYet })
	switch {
	case r.own(networks):
		p.state, p.strange, p.doubt, p.swept = Own, false, time.Time{}, false
		p.last, p.gates = r.who(networks), r.gateways(networks)
	default:
		first := p.doubt.IsZero()
		if first {
			p.doubt = now
		}
		// Strangers who are silent for once are still there. And if nobody knows yet who's there, nobody is a stranger.
		p.strange = !unknown && (r.others(networks) || wasStrange && same)
		doubted := now.Sub(p.doubt)
		if p.state = NotKnown; p.strange && doubted >= sureAfter && (p.swept || doubted >= sweepWithin) {
			p.state = Another
		}
		if first && found && a.Ready && k.o.Sweep != nil {
			go k.o.Sweep(name)
		}
	}
	if p.state != was {
		p.since = now
	}
	state, strange, answers := p.state, p.strange, len(p.missing) < waited
	k.mu.Unlock()
	if state == Own && was == Own && answers && k.o.Back != nil {
		go k.o.Back()
	}
	switch {
	case state == Own && (was != Own || wasStrange):
		k.o.Log.Info("the eye is in its own network", "interface", name)
		if k.o.Back != nil {
			go k.o.Back()
		}
	case state == Another && was != Another:
		k.o.Log.Error("the eye is in another network than before, so it sends no login to anybody", "interface", name)
	case strange && !wasStrange:
		k.o.Log.Warn("others are in the network than before, so no login goes out until it's clear where the eye is", "interface", name)
	}
}

// Heard takes who has answered a whole sweep that the eye has made on an interface. If a new router has given everybody another address,
// that's where they are now.
func (k *Keeper) Heard(name string, started time.Time, all []collect.Neighbor) {
	k.mu.Lock()
	defer k.mu.Unlock()
	p := k.places[name]
	if p == nil || p.doubt.IsZero() || started.Before(p.doubt) {
		return
	}
	if p.moved == nil {
		p.moved = map[identity.MAC]netip.Addr{}
	}
	for _, n := range k.marked()[name] {
		for _, m := range slices.Concat(n.Gateways, n.Members) {
			if i := slices.IndexFunc(all, func(o collect.Neighbor) bool { return o.MAC == m.MAC }); i >= 0 {
				p.moved[m.MAC] = all[i].IP
			}
		}
	}
	p.swept = true
	if p.last = nil; len(p.moved) > 0 {
		p.last = slices.Collect(maps.Keys(p.moved))
	}
	p.looked = snmp.Moment{} // so it asks them there at once
}

// Watch looks again and again while the eye isn't in all of its networks, or isn't reading anything, until ctx ends.
func (k *Keeper) Watch(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if k.watch(ctx) {
				k.search(ctx)
			}
		}
	}
}

// idleAgain is how often it looks while nothing is read.
const idleAgain = time.Minute

// watch looks at each place whose turn it is. It returns whether everything could be looked at.
func (k *Keeper) watch(ctx context.Context) bool {
	k.mu.Lock()
	marked, set := k.marked(), k.set
	k.mu.Unlock()
	if len(marked) == 0 || !set {
		return false
	}
	if err := k.lookAround(ctx, false); err != nil {
		k.o.Log.DebugContext(ctx, "couldn't look at the host's network", "error", err)
		return false
	}
	return k.lookAt(ctx, marked, func(name string, p *place) bool {
		if p == nil {
			return true
		}
		again := map[State]time.Duration{Own: idleAgain, NotKnown: silentAgain, Another: strangeAgain}[p.state]
		if len(p.missing) > 0 {
			again = min(again, silentAgain)
		}
		return p.at != signed(k.around[name]) || !p.looked.Within(again)
	}) == nil
}

// searched is how many interfaces are asked at once for networks that aren't where they were. If there are more, the rest has its turn the
// next times.
const searched = 8

// search looks for networks on the host's other interfaces that aren't where they were: the host has given an interface another name, two have
// swapped theirs, or somebody has moved a cable. Where one is found, it is from now on, and so is what was read through it. Whoever wants to
// read doesn't wait for it.
func (k *Keeper) search(ctx context.Context) {
	k.mu.Lock()
	version, excluded := k.version, k.excluded
	var lost []Known
	for name, networks := range k.marked() {
		if p := k.places[name]; p != nil && p.state != Own && !p.sought.Within(fullAgain) {
			p.sought = snmp.Now()
			lost = append(lost, slices.DeleteFunc(slices.Clone(networks), func(n Known) bool { return n.UnknownYet })...)
		}
	}
	var others []string
	for name, a := range k.around {
		// One that's certainly another network of the eye's needn't be asked.
		if p := k.places[name]; a.Outside && a.Ready && len(a.Addrs) > 0 && (p == nil || p.state != Own) {
			others = append(others, name)
		}
	}
	k.mu.Unlock()
	if len(lost) == 0 {
		return
	}
	others = slices.DeleteFunc(others, func(name string) bool { return k.o.Host.Allows(name) != nil })
	slices.Sort(others)
	if len(others) > searched {
		from := k.turn % len(others)
		k.turn = from + searched
		others = slices.Concat(others[from:], others[:from])[:searched]
	}
	all := make([]answers, len(others))
	var asking sync.WaitGroup
	for i, name := range others {
		here := slices.DeleteFunc(slices.Clone(lost), func(n Known) bool { return n.on() == name })
		about := slices.DeleteFunc(questions(here, nil, nil, nil, false), func(n collect.Neighbor) bool { return excluded(n.IP) })
		if len(about) == 0 {
			continue
		}
		asking.Go(func() {
			got, err := k.o.Host.Ask(ctx, name, about, nil)
			if err != nil {
				k.o.Log.DebugContext(ctx, "couldn't look for a network", "interface", name, "error", err)
				return
			}
			all[i].add(got)
		})
	}
	asking.Wait()
	found := map[string]string{}
	for i, name := range others {
		for _, n := range lost {
			if n.on() != name && found[n.ID] == "" && all[i].own([]Known{n}) {
				found[n.ID] = name
			}
		}
	}
	if len(found) > 0 {
		k.settle(version, found)
	}
}

// settle notes on which interfaces networks were found, by their IDs.
func (k *Keeper) settle(version int, found map[string]string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if version != k.version {
		return
	}
	now := map[string]string{} // the new name of each interface, by the old one
	for i := range k.kept.Networks {
		n := &k.kept.Networks[i]
		if p := k.places[n.on()]; p != nil && p.state == Own {
			continue // it has come back meanwhile
		}
		if at := found[n.ID]; at != "" {
			k.o.Log.Info("a network of the eye's is on another interface now", "network", n.ID, "was", n.on(), "is", at)
			now[n.on()] = at
			if n.At = at; at == n.Interface {
				n.At = ""
			}
		}
	}
	for id, names := range k.kept.Through {
		var next []string
		for _, name := range names {
			if name = cmp.Or(now[name], name); !slices.Contains(next, name) {
				next = append(next, name)
			}
		}
		k.kept.Through[id] = next
	}
	k.version++
	marked := k.marked()
	for name := range k.places {
		if marked[name] == nil || now[name] != "" || slices.Contains(slices.Collect(maps.Values(now)), name) {
			delete(k.places, name) // it's looked at anew
		}
	}
	k.save()
}

// Checks says how it stands with each network.
func (k *Keeper) Checks() []Check {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []Check
	for name, networks := range k.marked() {
		for _, n := range networks {
			c := Check{ID: n.ID, Interface: name}
			if p := k.places[name]; p != nil {
				c.State, c.Since, c.Members = p.state, p.since, p.members
				for _, a := range p.there {
					if slices.ContainsFunc(n.Gateways, func(g collect.Neighbor) bool { return g.IP == a.IP || g.MAC == a.MAC }) || slices.Contains(k.around[name].Routers, a.IP) {
						c.Gateways = append(c.Gateways, a)
					}
				}
			}
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b Check) int { return cmp.Compare(a.ID, b.ID) })
	return out
}
