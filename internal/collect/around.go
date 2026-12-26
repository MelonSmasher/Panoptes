package collect

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"github.com/melonsmasher/panoptes/internal/eye/dump"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// Attachment is one of the host's interfaces, as it is now.
type Attachment struct {
	Name  string
	Index int
	// Ready means that it's switched on and has a carrier.
	Ready bool
	// Changes is how often its carrier has come and gone.
	Changes uint32
	Addrs   []netip.Prefix // each with its own host bits
	// Routers are where the host sends what isn't for its own networks.
	Routers []netip.Addr
	// Outside means that it leads out of the host, to a network where neighbors can be asked for. See hostState.outside.
	Outside bool
}

// Attachments lists the host's interfaces. It only asks the kernel.
func Attachments() ([]Attachment, error) {
	host, err := readHost()
	if err != nil {
		return nil, err
	}
	routes, err := dump.Whole(func() ([]netlink.Route, error) { return netlink.RouteList(nil, netlink.FAMILY_V4) })
	if err != nil {
		return nil, fmt.Errorf("listing the host's routes: %w", err)
	}
	routers := map[int][]netip.Addr{}
	add := func(index int, gw []byte) {
		if ip, ok := netip.AddrFromSlice(gw); ok && !ip.IsUnspecified() && !slices.Contains(routers[index], ip.Unmap()) {
			routers[index] = append(routers[index], ip.Unmap())
		}
	}
	for _, r := range routes {
		if r.Dst != nil {
			if ones, _ := r.Dst.Mask.Size(); ones != 0 {
				continue
			}
		}
		add(r.LinkIndex, r.Gw)
		for _, hop := range r.MultiPath {
			add(hop.LinkIndex, hop.Gw)
		}
	}
	var out []Attachment
	for _, l := range host.links {
		slices.SortFunc(routers[l.index], netip.Addr.Compare)
		out = append(out, Attachment{Name: l.name, Index: l.index, Ready: l.ready, Changes: l.flaps, Addrs: l.addrs, Routers: routers[l.index], Outside: host.outside(l)})
	}
	return out, nil
}

// CarrierChanges is how often the carrier of an interface has come and gone, and whether it has one now. It's one short question to the
// kernel, for asking it often.
func CarrierChanges(index int) (changes uint32, ready bool, err error) {
	req := nl.NewNetlinkRequest(unix.RTM_GETLINK, unix.NLM_F_ACK)
	about := nl.NewIfInfomsg(unix.AF_UNSPEC)
	about.Index = int32(index) //nolint:gosec // the kernel's own number
	req.AddData(about)
	answer, err := req.Execute(unix.NETLINK_ROUTE, 0)
	if err != nil {
		return 0, false, fmt.Errorf("asking for an interface: %w", err)
	}
	if len(answer) == 0 || len(answer[0]) < unix.SizeofIfInfomsg {
		return 0, false, errors.New("the kernel says nothing about an interface")
	}
	flags := nl.DeserializeIfInfomsg(answer[0]).Flags
	attrs, err := nl.ParseRouteAttr(answer[0][unix.SizeofIfInfomsg:])
	if err != nil {
		return 0, false, fmt.Errorf("reading an interface: %w", err)
	}
	for _, at := range attrs {
		if at.Attr.Type == unix.IFLA_CARRIER_CHANGES && len(at.Value) == 4 {
			changes = binary.NativeEndian.Uint32(at.Value)
		}
	}
	return changes, flags&unix.IFF_UP != 0 && flags&unix.IFF_RUNNING != 0, nil
}

// SendsTo returns the MAC address that the kernel would send to for an address on an interface, or false if it would have to ask.
func SendsTo(index int, ip netip.Addr) (identity.MAC, bool, error) {
	mac, err := inCache(index, ip.Unmap())
	return identity.MAC(mac), mac.host(), err
}

// Neighbor is an address on a network, and who has it. Without a MAC address, that's not known.
type Neighbor struct {
	IP  netip.Addr
	MAC identity.MAC
}

// NeighborOf reads one as messages have it. It has to have an IPv4 address and a MAC address.
func NeighborOf(ip, mac []byte) (n Neighbor, ok bool) {
	a, ok := netip.AddrFromSlice(ip)
	if a = a.Unmap(); !ok || !a.Is4() || len(mac) != len(n.MAC) {
		return n, false
	}
	return Neighbor{a, identity.MAC(mac)}, true
}

const (
	// askTries is how often somebody is asked who doesn't answer, each time for askWait.
	askTries = 3
	askWait  = 400 * time.Millisecond
	// In any second, no more than ten of these questions leave on an interface, and five of them at once. Some switches shut a port on which
	// there are fifteen.
	asksPerSecond, asksAtOnce = 6, 5
)

// asksOn returns the limit of the questions about neighbors on an interface.
func (e *Engine) asksOn(name string) *limiter {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.asks[name] == nil {
		e.asks[name] = limitTo(e.queue, asksPerSecond, asksAtOnce)
	}
	return e.asks[name]
}

// AskNeighbors asks by ARP who has each of these IPv4 addresses, on one interface, and returns every answer that comes. A question with a
// MAC address goes to that one alone, so nobody else hears it, and the others go to everybody. It ends as soon as each has been
// answered, or done says that it's enough. What the kernel remembers is no answer: that's who had the address. The caller has to know that
// they may be asked. The rates of the interface and its ranges hold for this too.
func (e *Engine) AskNeighbors(ctx context.Context, name string, about []Neighbor, done func([]Neighbor) bool) ([]Neighbor, error) {
	e.mu.Lock()
	now := e.now
	e.mu.Unlock()
	if now == nil {
		return nil, ErrNotConfigured
	}
	g := &gate{kind: checks, link: now.limits[name], paces: e.pacesOn(name)}
	if g.link == nil {
		g.link = e.asksOn(name) // there's no range on it any more
	}
	return askNeighbors(ctx, name, about, done, func(ctx context.Context, to netip.Addr) error { return g.clearWithin(ctx, to, e.asksOn(name)) })
}

func askNeighbors(ctx context.Context, name string, about []Neighbor, done func([]Neighbor) bool, clear func(context.Context, netip.Addr) error) ([]Neighbor, error) {
	host, err := readHost()
	if err != nil {
		return nil, err
	}
	link, ok := host.link(name)
	if !ok || !link.ready || len(link.mac) != 6 {
		return nil, interfaceError("interface %s isn't there, or has no carrier", name)
	}
	questions, own := link.questionsAbout(about)
	if len(questions) == 0 {
		return nil, nil
	}
	conn, err := openPacket(link, arpReplies)
	if err != nil {
		return nil, linkError(link.name, err)
	}
	defer func() { _ = conn.Close() }()
	h := &hearing{asked: map[netip.Addr]bool{}, own: own, most: maxMACsPerIP * len(questions), done: done, news: make(chan struct{}, 1), failed: make(chan error, 1)}
	for _, q := range questions {
		h.asked[q.ip] = false
	}
	go h.listen(conn)
	for try := 0; try < askTries && !h.over(); try++ {
		for _, q := range questions {
			if h.over() {
				break
			}
			if h.has(q.ip) {
				continue
			}
			if err := clear(ctx, q.ip); err != nil {
				return nil, err
			}
			if err := conn.Send(q.frame); err != nil {
				return nil, linkError(link.name, err)
			}
		}
		for wait := time.After(askWait); !h.over(); {
			select {
			case <-h.news:
				continue
			case <-wait:
			case <-ctx.Done():
				return nil, context.Cause(ctx)
			case err := <-h.failed:
				return nil, linkError(link.name, err)
			}
			break
		}
	}
	return h.list(), nil
}

type question struct {
	frame []byte
	ip    netip.Addr
}

// questionsAbout are the frames for that, and own the host's addresses that the answers come to.
func (l hostLink) questionsAbout(about []Neighbor) (out []question, own map[netip.Addr]bool) {
	from := func(to netip.Addr) (from netip.Addr, ok bool) { // the address in its network, or any
		for _, a := range l.addrs {
			if !a.Addr().Is4() {
				continue
			}
			if from = a.Addr(); a.Contains(to) {
				break
			}
		}
		return from, from.IsValid()
	}
	own = map[netip.Addr]bool{}
	for _, n := range about {
		ip := n.IP.Unmap()
		me, ok := from(ip)
		if !ip.Is4() || !ok || me == ip {
			continue
		}
		to := broadcastMAC
		if !n.MAC.IsZero() {
			to = macAddr(n.MAC)
		}
		own[me] = true
		out = append(out, question{appendARP(nil, macAddr(l.mac), to, arpPacket{op: arpRequest, senderMAC: macAddr(l.mac), senderIP: me, targetIP: ip}), ip})
	}
	return out, own
}

// hearing is who has answered so far.
type hearing struct {
	own    map[netip.Addr]bool
	most   int
	done   func([]Neighbor) bool
	news   chan struct{}
	failed chan error

	mu    sync.Mutex
	asked map[netip.Addr]bool // and whether somebody has answered
	all   []Neighbor
}

func (h *hearing) listen(conn linkConn) {
	buf := make([]byte, maxFrame)
	for {
		n, err := conn.Receive(buf)
		if err != nil {
			h.failed <- err
			return
		}
		p, ok := parseARP(buf[:n])
		if !ok || p.op != arpReply || !h.own[p.targetIP] || !p.senderMAC.host() {
			continue
		}
		h.mu.Lock()
		is := Neighbor{p.senderIP, identity.MAC(p.senderMAC)}
		if _, asked := h.asked[is.IP]; asked && len(h.all) < h.most && !slices.Contains(h.all, is) {
			h.asked[is.IP], h.all = true, append(h.all, is)
		}
		h.mu.Unlock()
		select {
		case h.news <- struct{}{}:
		default:
		}
	}
}

func (h *hearing) has(ip netip.Addr) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.asked[ip]
}

// over is whether nobody has to be asked, or waited for, any more.
func (h *hearing) over() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.done != nil && h.done(slices.Clone(h.all)) {
		return true
	}
	for _, answered := range h.asked {
		if !answered {
			return false
		}
	}
	return true
}

func (h *hearing) list() []Neighbor {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.SortedFunc(slices.Values(h.all), func(a, b Neighbor) int {
		if c := a.IP.Compare(b.IP); c != 0 {
			return c
		}
		return slices.Compare(a.MAC[:], b.MAC[:])
	})
}
