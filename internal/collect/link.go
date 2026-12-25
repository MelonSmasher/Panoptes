package collect

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/mdlayher/packet"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// A linkConn sends and receives whole Ethernet frames on one interface.
type linkConn interface {
	Send(frame []byte) error
	// Receive waits for a frame. It fails with net.ErrClosed once the connection is closed,
	// and with unix.ENETDOWN if the interface went down since the last call.
	Receive(buf []byte) (int, error)
	// Dropped returns how many frames the kernel had to drop since the last call, because
	// they weren't read in time.
	Dropped() (uint32, error)
	// Join makes the interface take in frames that are sent to groups, until the connection is
	// closed.
	Join(linkGroups) error
	Close() error
}

// linkGroups are groups of the link layer.
type linkGroups struct {
	join []macAddr
	all  bool // every group there is
}

// packetConn is a linkConn on an AF_PACKET socket, which needs CAP_NET_RAW and nothing else.
// It sees frames before the host's firewall does.
type packetConn struct {
	*packet.Conn
	index int
}

// openPacket opens a socket that gets the frames that the filter accepts.
func openPacket(l hostLink, filter []bpf.Instruction) (linkConn, error) {
	raw, err := bpf.Assemble(append(ownFrames(), filter...))
	if err != nil {
		return nil, fmt.Errorf("assembling the capture filter: %w", err)
	}
	// All protocols, because a socket for one protocol gets its frames only after the kernel
	// has taken the VLAN tag off, and then another VLAN's frames look like this one's.
	c, err := packet.Listen(&net.Interface{Index: l.index, Name: l.name, HardwareAddr: l.mac},
		packet.Raw, unix.ETH_P_ALL, &packet.Config{Filter: raw})
	if err != nil {
		return nil, fmt.Errorf("opening a packet socket on %s: %w", l.name, err)
	}
	return packetConn{c, l.index}, nil
}

// ownFrames is the start of every filter. It drops what this host sends, and what belongs to
// a VLAN when the socket is on the port that carries it: that's another network, and it's
// collected on the VLAN's own interface.
func ownFrames() []bpf.Instruction {
	return []bpf.Instruction{
		bpf.LoadExtension{Num: bpf.ExtType},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: unix.PACKET_OUTGOING, SkipTrue: 4},
		bpf.LoadExtension{Num: bpf.ExtVLANTagPresent},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0, SkipTrue: 3},
		bpf.LoadExtension{Num: bpf.ExtVLANTag},
		bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x0fff, SkipFalse: 1}, // VLAN 0 only sets a priority
		bpf.RetConstant{Val: 0},
	}
}

// maxFrame is the most of a frame that's read. It's more than any interface's MTU, because a
// host can put packets together before it hands them to a socket.
const maxFrame = 64 << 10

func (c packetConn) Send(frame []byte) error {
	_, err := c.WriteTo(frame, &packet.Addr{HardwareAddr: net.HardwareAddr(frame[:6])})
	return err
}

func (c packetConn) Receive(buf []byte) (int, error) {
	n, _, err := c.ReadFrom(buf)
	return n, err
}

func (c packetConn) Join(g linkGroups) error {
	for _, m := range g.join {
		if err := c.JoinGroup(m[:]); err != nil {
			return err
		}
	}
	if !g.all {
		return nil
	}
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var inner error
	err = rc.Control(func(fd uintptr) {
		mreq := unix.PacketMreq{Ifindex: int32(c.index), Type: unix.PACKET_MR_ALLMULTI}                //nolint:gosec // it came from the kernel
		inner = unix.SetsockoptPacketMreq(int(fd), unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &mreq) //nolint:gosec // descriptors are small
	})
	return errors.Join(err, inner)
}

func (c packetConn) Dropped() (uint32, error) {
	s, err := c.Stats()
	if err != nil {
		return 0, err
	}
	return s.Drops, nil
}

// A station is the eye on one attached link, for the length of one run. Everything a run
// sends there goes through one of its methods, and each of them asks the gate first.
type station struct {
	clk  Clock
	conn linkConn
	gate *gate
	mac  net.HardwareAddr // the eye's own
}

// onLink runs work with a station on a link. Meanwhile, every frame that the filter accepts
// goes to receive, one at a time. The frame is only good until receive returns.
//
// It returns why the work, or the link, failed.
func (e *Engine) onLink(
	ctx context.Context, l hostLink, g *gate, filter []bpf.Instruction,
	receive func(frame []byte, at time.Time), work func(context.Context, *station) error,
) error {
	conn, err := e.openLink(l, filter)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, maxFrame)
		for {
			n, err := conn.Receive(buf)
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					cancel(linkError(l.name, err))
				}
				return
			}
			receive(buf[:n], e.clk.Now())
		}
	}()

	err = work(ctx, &station{clk: e.clk, conn: conn, gate: g, mac: l.mac})
	dropped, statErr := conn.Dropped()
	closeErr := conn.Close()
	<-done
	switch {
	case err != nil:
		return linkError(l.name, err)
	case dropped > 0:
		// Any of them may have been an answer.
		return fmt.Errorf("the host dropped %d frames on %s that weren't read in time", dropped, l.name)
	}
	if err := errors.Join(statErr, closeErr); err != nil {
		return linkError(l.name, err)
	}
	return e.stillAttached(l)
}

// stillAttached checks that the interface is still there and up. What was sent since it went
// away was never asked.
func (e *Engine) stillAttached(l hostLink) error {
	host, err := e.host()
	if err != nil {
		return err
	}
	now, err := e.attached(host, l.name)
	switch {
	case err != nil:
		return err
	case now.index != l.index:
		return interfaceError("interface %s was replaced during the run", l.name)
	case now.flaps != l.flaps:
		return interfaceError("interface %s lost its carrier for a while during the run", l.name)
	}
	return nil
}

// linkError says which interface failed, if that's what err means.
func linkError(name string, err error) error {
	for _, gone := range []error{unix.ENETDOWN, unix.ENXIO, unix.ENODEV} {
		if errors.Is(err, gone) {
			return interfaceError("interface %s went away or down: %v", name, gone)
		}
	}
	return err
}

// send puts a frame on the wire, for a destination that the gate has cleared.
func (s *station) send(ctx context.Context, frame []byte) error {
	const attempts = 20
	for i := 1; ; i++ {
		err := s.conn.Send(frame)
		// ENOBUFS means that the interface's queue is full, and the frame wasn't sent.
		if !errors.Is(err, unix.ENOBUFS) || i == attempts {
			return err
		}
		if err := sleep(ctx, s.clk, 10*time.Millisecond); err != nil {
			return err
		}
	}
}
