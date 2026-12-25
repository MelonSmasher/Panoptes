package snmp

import (
	"context"
	"crypto/rand"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"iter"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/oklog/ulid/v2"
	"golang.org/x/net/ipv4"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

const (
	// AskRate is how many addresses of a network are asked in a second. A /24 takes five seconds, and a /16 not
	// quite half an hour.
	AskRate = 50
	// askSettle is how long the last ones have to answer.
	askSettle = 3 * time.Second
	// largestAsked is the largest network that's asked as a whole.
	largestAsked = 16
)

// Network is one in which every address is asked for its SNMPv3 engine.
type Network struct {
	// ID is what the config calls it, and Space the address space that it's in.
	ID, Space string
	Prefix    netip.Prefix
	// Every is from the start of one run to the start of the next.
	Every time.Duration
	// Rate is how many addresses are asked in a second. Zero, or more than the default, means the default.
	Rate int
	// Look is the ID of a look at only some of its addresses, which are Only. Empty: it's about all of them.
	Look string
	Only []netip.Addr
	// AllSent is called, if it's set, once the last question is out and only answers are waited for.
	AllSent func()
	// sent is called for each question once it has gone out, or with an error if it couldn't.
	sent func(netip.Addr, error)
}

// addresses are those that are asked, in order.
func (n *Network) addresses() iter.Seq[netip.Addr] {
	return func(yield func(netip.Addr) bool) {
		if n.Look != "" {
			only := slices.Clone(n.Only)
			slices.SortFunc(only, netip.Addr.Compare)
			for _, ip := range slices.Compact(only) {
				if n.Prefix.Contains(ip) && !edge(n.Prefix, ip) && !yield(ip) {
					return
				}
			}
			return
		}
		for ip := n.Prefix.Masked().Addr(); n.Prefix.Contains(ip); ip = ip.Next() {
			if !edge(n.Prefix, ip) && !yield(ip) {
				return
			}
		}
	}
}

// Validate returns an error if it can't be asked.
func (n *Network) Validate() error {
	switch {
	case n.ID == "":
		return errors.New("a network to ask has no ID")
	case !n.Prefix.IsValid() || !n.Prefix.Addr().Is4() || n.Prefix.Bits() < largestAsked:
		return fmt.Errorf("network %q: %v isn't an IPv4 network that's at most a /%d", n.ID, n.Prefix, largestAsked)
	case n.Every < minGap:
		return fmt.Errorf("network %q: it can't be asked every %v", n.ID, n.Every)
	}
	return nil
}

// AskNetwork asks every address of a network for its SNMPv3 engine, once, or only those of a look, and returns a
// snapshot of who has answered. One of a look says which addresses that's about, and can't be taken for a whole run.
// The question is the same as Discover's: there's no user in it, and nothing secret.
//
// may says whether an address is asked, and through which interface, by its number. Zero is for whichever the host takes.
// It's called right before each message, so it can look where that would go.
// guard returns an error while nothing may be sent. Whatever goes wrong, there's a snapshot that says so.
func AskNetwork(ctx context.Context, n Network, may func(netip.Addr) (int, bool), guard func() error) *envelopev1.SnapshotChunk {
	return n.snapshot(ctx, may, guard, nil)
}

func (n *Network) snapshot(ctx context.Context, may func(netip.Addr) (int, bool), guard func() error, listen func() (net.PacketConn, error)) *envelopev1.SnapshotChunk {
	started := time.Now()
	type question struct {
		ip netip.Addr
		at time.Time
	}
	var asked []question
	run := *n
	failed := 0
	run.sent = func(ip netip.Addr, err error) {
		if err != nil {
			failed++
			return
		}
		asked = append(asked, question{ip, time.Now()})
	}
	rows, err := askAll(ctx, run, may, guard, listen)
	h := &envelopev1.SnapshotHeader{
		SnapshotId: ulid.MustNew(ulid.Timestamp(started), rand.Reader).String(), Method: envelopev1.Method_METHOD_ENGINE_DISCOVERY,
		Target: &envelopev1.Target{Target: &envelopev1.Target_Range{Range: &envelopev1.RangeTarget{
			RangeId: n.ID, AddressSpaceId: n.Space,
			Prefix: &envelopev1.IpPrefix{NetworkIp: n.Prefix.Masked().Addr().AsSlice(), Length: uint32(n.Prefix.Bits())}, //nolint:gosec // at most 32
		}}},
		StartedAt: timestamppb.New(started), CompletedAt: timestamppb.Now(), Complete: err == nil,
	}
	if err != nil {
		h.Errors = []*envelopev1.SnapshotError{snapshotError(err)}
	}
	if n.Look != "" {
		target := &envelopev1.AddressesTarget{DiscoveryId: n.ID, LookId: n.Look, AddressSpaceId: n.Space}
		for _, q := range asked {
			// One that had no time to answer isn't silent.
			if time.Since(q.at) >= askSettle || slices.ContainsFunc(rows, func(r *envelopev1.EngineDiscoveryRow) bool { return slices.Equal(r.GetIp(), q.ip.AsSlice()) }) {
				target.AskedIps = append(target.AskedIps, q.ip.AsSlice())
			} else {
				target.UnsettledIps = append(target.UnsettledIps, q.ip.AsSlice())
			}
		}
		h.Target = &envelopev1.Target{Target: &envelopev1.Target_Addresses{Addresses: target}}
	}
	if r := h.GetTarget().GetRange(); r != nil {
		r.AskedAll = proto.Bool(err == nil && failed == 0)
		sent := make(map[netip.Addr]bool, len(asked))
		for _, q := range asked {
			sent[q.ip] = true
		}
		for _, p := range n.without(sent) {
			r.Skipped = append(r.Skipped, &envelopev1.IpPrefix{NetworkIp: p.Addr().AsSlice(), Length: uint32(p.Bits())}) //nolint:gosec // at most 32
		}
	}
	return &envelopev1.SnapshotChunk{ChunkCount: 1, Header: h, Rows: &envelopev1.SnapshotChunk_EngineDiscovery{EngineDiscovery: &envelopev1.EngineDiscoveryRows{Rows: rows}}}
}

// maxSkipped is in how many pieces a run says what it hasn't asked. A /16 can have tens of thousands.
const maxSkipped = 1000

// without returns the addresses that weren't sent anything, as few networks. If those are too many, they're rounded up:
// then somebody is asked once more, and nobody is taken for asked who wasn't.
func (n *Network) without(sent map[netip.Addr]bool) []netip.Prefix {
	var out []netip.Prefix
	add := func(p netip.Prefix) {
		out = append(out, p)
		for len(out) > 1 { // two halves of a network are that network
			a, b := out[len(out)-2], out[len(out)-1]
			whole := netip.PrefixFrom(a.Addr(), a.Bits()-1).Masked()
			if a.Bits() != b.Bits() || a == b || whole.Addr() != a.Addr() || !whole.Contains(b.Addr()) {
				return
			}
			out = append(out[:len(out)-2], whole)
		}
	}
	for ip := range n.addresses() {
		if !sent[ip] {
			add(netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	for bits := 31; len(out) > maxSkipped && bits >= n.Prefix.Bits(); bits-- {
		fine := out
		out = nil
		for _, p := range fine {
			if p.Bits() > bits {
				p = netip.PrefixFrom(p.Addr(), bits).Masked()
			}
			if len(out) == 0 || !out[len(out)-1].Contains(p.Addr()) {
				out = append(out, p)
			}
		}
	}
	return out
}

// askAll does the asking. listen opens a socket, and is only given by tests.
func askAll(ctx context.Context, n Network, may func(netip.Addr) (int, bool), guard func() error, listen func() (net.PacketConn, error)) ([]*envelopev1.EngineDiscoveryRow, error) {
	if listen == nil {
		listen = func() (net.PacketConn, error) { return new(net.ListenConfig).ListenPacket(ctx, "udp4", ":0") }
	}
	conn, err := listen()
	if err != nil {
		return nil, socketFailure(err)
	}
	var mu sync.Mutex
	asked := map[netip.Addr]uint32{} // what the question to each had for its number
	answers := map[netip.Addr]*envelopev1.EngineDiscoveryRow{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			size, from, err := conn.ReadFrom(buf)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			udp, ok := from.(*net.UDPAddr)
			if err != nil || !ok {
				time.Sleep(time.Millisecond) // if it goes on like that, it mustn't keep the host busy
				continue                     // such as that nothing listens at the address that was asked last
			}
			at := udp.AddrPort().Addr().Unmap()
			e, id, err := readEngine(buf[:size])
			mu.Lock()
			// Only what was asked counts, and the first answer of each: nobody can answer for somebody else without
			// taking their address, or add more than one row.
			if want, ok := asked[at]; ok && err == nil && id == want && udp.Port == DefaultPort && answers[at] == nil {
				answers[at] = &envelopev1.EngineDiscoveryRow{
					Ip: at.AsSlice(), Engine: &envelopev1.SnmpEngine{Id: e.ID, Boots: e.Boots, Seconds: uint32(e.Up / time.Second)}, //nolint:gosec // it came as one
					AnsweredAt: timestamppb.Now(),
				}
			}
			mu.Unlock()
		}
	}()
	err = func() error {
		look := newSentry(guard)
		rate := AskRate
		if n.Rate > 0 {
			rate = min(n.Rate, AskRate)
		}
		tick := time.NewTicker(time.Second / time.Duration(rate))
		defer tick.Stop()
		ready := false // to send one more
		for ip := range n.addresses() {
			if !ready {
				select {
				case <-tick.C:
				case <-ctx.Done():
					return context.Cause(ctx)
				}
			}
			if err := look.check(); err != nil {
				return err
			}
			through, ok := may(ip)
			if ready = !ok; ready {
				if ctx.Err() != nil {
					return context.Cause(ctx)
				}
				if err := guard(); err != nil {
					return guardFailure(err)
				}
				continue
			}
			var random [4]byte
			_, _ = rand.Read(random[:])
			id := binary.BigEndian.Uint32(random[:]) >> 1
			msg, err := discovery(int(id))
			if err != nil {
				return err
			}
			mu.Lock()
			asked[ip] = id
			mu.Unlock()
			// That nobody's there is no error, and neither is that a router says so. This is about the host: an
			// interface that's down, or a firewall. Then nobody was asked.
			_, err = sendThrough(conn, through, msg, &net.UDPAddr{IP: ip.AsSlice(), Port: DefaultPort})
			if err != nil {
				mu.Lock()
				delete(asked, ip)
				mu.Unlock()
			}
			if n.sent != nil {
				n.sent(ip, err)
			}
		}
		if n.AllSent != nil {
			n.AllSent()
		}
		select {
		case <-time.After(askSettle):
			return nil
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}()
	_ = conn.Close()
	<-done
	var rows []*envelopev1.EngineDiscoveryRow
	for ip := range n.addresses() {
		if r := answers[ip]; r != nil {
			rows = append(rows, r)
		}
	}
	return rows, err
}

// sendThrough sends a message out through one interface, by its number. With several equal routes, the host could choose
// another one otherwise than the one that was looked at.
func sendThrough(conn net.PacketConn, index int, msg []byte, to net.Addr) (int, error) {
	if _, real := conn.(*net.UDPConn); !real || index == 0 {
		return conn.WriteTo(msg, to)
	}
	return ipv4.NewPacketConn(conn).WriteTo(msg, &ipv4.ControlMessage{IfIndex: index}, to)
}

// edge is whether it's the first or the last address of a network, which nobody can have.
func edge(p netip.Prefix, ip netip.Addr) bool {
	return p.Bits() < 31 && (ip == p.Masked().Addr() || !p.Contains(ip.Next()))
}

// readEngine reads the engine and the message's number out of an answer in SNMPv3.
func readEngine(msg []byte) (e Engine, id uint32, err error) {
	var m v3Message
	if _, err := asn1.Unmarshal(msg, &m); err != nil {
		return e, 0, fmt.Errorf("reading an SNMPv3 message: %w", err)
	}
	_, sec, err := openV3(msg)
	if err != nil {
		return e, 0, err
	}
	if n := len(sec.EngineID); n < minEngineID || n > maxEngineID {
		return e, 0, fmt.Errorf("an engine ID of %d bytes", n)
	}
	return Engine{ID: append([]byte(nil), sec.EngineID...), Boots: number(sec.Boots), Up: time.Duration(number(sec.Time)) * time.Second}, number(m.Header.ID), nil
}
