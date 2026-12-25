package collect

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// connectWait is how long a TCP connect may take. The kernel sends a second SYN after one
// second, so a connect is two packets at most, and the second is the retry.
const connectWait = 1800 * time.Millisecond

// A prober sends probes through the host's own network stack.
type prober interface {
	// replies returns a channel that gets the target's echo replies, and a function to call
	// when they don't matter any more.
	replies(from netip.Addr) (<-chan echoReply, func())
	// echo sends one ICMP echo request. The replies carry its seq.
	echo(to netip.Addr, seq uint16) error
	// connect opens a TCP connection, closes it again, and says what the target answered. If
	// it didn't answer, or something else did, that's IP_SWEEP_ANSWER_UNSPECIFIED. Errors are
	// only for probes that couldn't be sent.
	connect(ctx context.Context, to netip.AddrPort) (envelopev1.IpSweepAnswer, error)
	// lost returns how many ICMP messages weren't read in time. It fails if it can't listen.
	lost() (uint32, error)
	close() error
}

type echoReply struct {
	seq uint16
	at  time.Time
}

// noAnswer is what connect returns when the target didn't answer.
const noAnswer = envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_UNSPECIFIED

// A hostProber is a prober with real sockets. It listens to ICMP on a raw socket, which
// needs CAP_NET_RAW, and connects with ordinary ones.
type hostProber struct {
	clk  Clock
	conn *net.IPConn
	id   uint16
	// nonce is in every echo request, so that nobody can answer one they didn't get.
	nonce  [8]byte
	reader sync.WaitGroup

	mu      sync.Mutex
	failed  error // why it can't listen to ICMP any more
	waiting map[netip.Addr]chan echoReply
	// refused has who sent an ICMP port unreachable about each connection that's open.
	refused map[flow]chan netip.Addr
}

// A flow is a TCP connection from this host.
type flow struct {
	localPort uint16
	to        netip.AddrPort
}

func openProber(clk Clock) (prober, error) {
	conn, err := net.ListenIP("ip4:icmp", nil)
	if err != nil {
		return nil, fmt.Errorf("opening a raw socket for ICMP: %w", err)
	}
	p := &hostProber{
		clk: clk, conn: conn,
		waiting: map[netip.Addr]chan echoReply{}, refused: map[flow]chan netip.Addr{},
	}
	var random [10]byte
	_, _ = rand.Read(random[:]) // never fails
	p.id = binary.BigEndian.Uint16(random[8:])
	copy(p.nonce[:], random[:8])
	// Only the kinds that are read, so that nothing else takes up room in the queue.
	const passed = 1<<icmpEchoReply | 1<<icmpUnreachable
	err = p.control(func(fd int) error {
		return errors.Join(
			unix.SetsockoptInt(fd, unix.SOL_RAW, unix.ICMP_FILTER, ^passed),
			unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20),
		)
	})
	if err != nil {
		return nil, errors.Join(fmt.Errorf("setting up a raw socket for ICMP: %w", err), conn.Close())
	}
	p.reader.Go(p.read)
	return p, nil
}

func (p *hostProber) control(f func(fd int) error) error {
	rc, err := p.conn.SyscallConn()
	if err != nil {
		return err
	}
	var inner error
	err = rc.Control(func(fd uintptr) { inner = f(int(fd)) }) //nolint:gosec // descriptors are small
	return errors.Join(err, inner)
}

func (p *hostProber) close() error {
	err := p.conn.Close()
	p.reader.Wait()
	return err
}

const (
	icmpEchoReply       = 0
	icmpUnreachable     = 3
	icmpEchoRequest     = 8
	icmpPortUnreachable = 3
)

func (p *hostProber) read() {
	buf := make([]byte, 2048)
	for {
		n, from, err := p.conn.ReadFromIP(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			p.mu.Lock()
			p.failed = err
			p.mu.Unlock()
			return
		}
		at := p.clk.Now()
		addr, _ := netip.AddrFromSlice(from.IP)
		p.receive(addr.Unmap(), buf[:n], at)
	}
}

func (p *hostProber) receive(from netip.Addr, msg []byte, at time.Time) {
	if len(msg) < 8 {
		return
	}
	switch {
	case msg[0] == icmpEchoReply && binary.BigEndian.Uint16(msg[4:]) == p.id &&
		len(msg) >= 16 && [8]byte(msg[8:]) == p.nonce:
		p.mu.Lock()
		defer p.mu.Unlock()
		select {
		case p.waiting[from] <- echoReply{binary.BigEndian.Uint16(msg[6:]), at}:
		default: // it's a duplicate, or nobody is waiting: a nil channel is never ready
		}
	case msg[0] == icmpUnreachable && msg[1] == icmpPortUnreachable:
		f, ok := quotedFlow(msg[8:])
		if !ok {
			return
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		select {
		case p.refused[f] <- from:
		default:
		}
	}
}

// quotedFlow reads the start of the packet that an ICMP error is about.
func quotedFlow(b []byte) (flow, bool) {
	if len(b) < 20 || b[0]>>4 != 4 {
		return flow{}, false
	}
	header := int(b[0]&0xf) * 4
	if header < 20 || len(b) < header+4 || b[9] != unix.IPPROTO_TCP {
		return flow{}, false
	}
	to := netip.AddrFrom4([4]byte(b[16:]))
	return flow{
		localPort: binary.BigEndian.Uint16(b[header:]),
		to:        netip.AddrPortFrom(to, binary.BigEndian.Uint16(b[header+2:])),
	}, true
}

func (p *hostProber) replies(from netip.Addr) (<-chan echoReply, func()) {
	c := make(chan echoReply, 1)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.waiting[from] = c
	return c, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		delete(p.waiting, from)
	}
}

func (p *hostProber) echo(to netip.Addr, seq uint16) error {
	msg := make([]byte, 8, 16)
	msg[0] = icmpEchoRequest
	binary.BigEndian.PutUint16(msg[4:], p.id)
	binary.BigEndian.PutUint16(msg[6:], seq)
	msg = append(msg, p.nonce[:]...)
	binary.BigEndian.PutUint16(msg[2:], checksum(msg, 0))
	_, err := p.conn.WriteToIP(msg, &net.IPAddr{IP: to.AsSlice()})
	return err
}

// checksum is the Internet checksum of b, on top of an unfinished one.
func checksum(b []byte, sum uint32) uint16 {
	for ; len(b) >= 2; b = b[2:] {
		sum += uint32(binary.BigEndian.Uint16(b))
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum) //nolint:gosec // it's under 0x10000 now
}

// unreachableWait is how long to wait for the ICMP error that refused a connection. The
// kernel queues it on the raw socket before it fails the connection, so it only has to be
// read.
const unreachableWait = 250 * time.Millisecond

func (p *hostProber) connect(ctx context.Context, to netip.AddrPort) (envelopev1.IpSweepAnswer, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return noAnswer, os.NewSyscallError("socket", err)
	}
	// With this, closing the socket resets the connection, and nothing of it stays behind.
	err = unix.SetsockoptLinger(fd, unix.SOL_SOCKET, unix.SO_LINGER, &unix.Linger{Onoff: 1})
	if err != nil {
		return noAnswer, errors.Join(os.NewSyscallError("setsockopt", err), unix.Close(fd))
	}
	// The port is needed to recognize ICMP errors, so it's picked before the SYN is sent.
	if err := unix.Bind(fd, &unix.SockaddrInet4{}); err != nil {
		return noAnswer, errors.Join(os.NewSyscallError("bind", err), unix.Close(fd))
	}
	local, err := unix.Getsockname(fd)
	if err != nil {
		return noAnswer, errors.Join(os.NewSyscallError("getsockname", err), unix.Close(fd))
	}
	f := flow{uint16(local.(*unix.SockaddrInet4).Port), to} //nolint:gosec // ports have 16 bits
	refusedBy := make(chan netip.Addr, 1)
	p.mu.Lock()
	p.refused[f] = refusedBy
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		delete(p.refused, f)
	}()

	err = unix.Connect(fd, &unix.SockaddrInet4{Port: int(to.Port()), Addr: to.Addr().As4()})
	if err != nil && !errors.Is(err, unix.EINPROGRESS) {
		return noAnswer, errors.Join(os.NewSyscallError("connect", err), unix.Close(fd))
	}
	// Now the runtime's poller can wait for it.
	file := os.NewFile(uintptr(fd), "tcp") //nolint:gosec // descriptors aren't negative
	defer func() { _ = file.Close() }()
	giveUp := func() { _ = file.SetWriteDeadline(time.Unix(1, 0)) }
	defer context.AfterFunc(ctx, giveUp)()
	defer p.clk.AfterFunc(connectWait, giveUp)()
	raw, err := file.SyscallConn()
	if err != nil {
		return noAnswer, err
	}
	var result error
	var segments uint32
	err = raw.Write(func(fd uintptr) bool {
		segments, result = connected(int(fd)) //nolint:gosec // descriptors are small
		return !errors.Is(result, unix.EINPROGRESS)
	})
	switch {
	case ctx.Err() != nil:
		return noAnswer, context.Cause(ctx)
	case errors.Is(err, os.ErrDeadlineExceeded):
		return noAnswer, nil
	case err != nil:
		return noAnswer, err
	case result == nil, errors.Is(result, unix.ECONNRESET): // which only an open connection can be
		return envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_TCP_CONNECTED, nil
	case !errors.Is(result, unix.ECONNREFUSED):
		return noAnswer, nil // an ICMP error of another kind, whoever sent it
	case segments > 0:
		return envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_TCP_RESET, nil
	}
	// No TCP segment came back, so it was an ICMP port unreachable. A router or a firewall on
	// the way can have sent it.
	over, stop := after(p.clk, unreachableWait)
	defer stop()
	select {
	case from := <-refusedBy:
		if from == to.Addr() {
			return envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_TCP_PORT_UNREACHABLE, nil
		}
	case <-over:
	case <-ctx.Done():
		return noAnswer, context.Cause(ctx)
	}
	return noAnswer, nil
}

// connected returns nil once a socket is connected, EINPROGRESS while it isn't yet, and
// otherwise why it failed. segments is how many TCP segments the other side has sent.
func connected(fd int) (segments uint32, err error) {
	failed, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
	if err != nil {
		return 0, err
	}
	info, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
	if err != nil {
		return 0, err
	}
	if failed != 0 {
		return info.Segs_in, syscall.Errno(failed)
	}
	if _, err := unix.Getpeername(fd); err != nil {
		return 0, unix.EINPROGRESS // it was woken up for nothing
	}
	return info.Segs_in, nil
}

func (p *hostProber) lost() (uint32, error) {
	p.mu.Lock()
	failed := p.failed
	p.mu.Unlock()
	if failed != nil {
		return 0, fmt.Errorf("listening to ICMP: %w", failed)
	}
	var drops uint32
	err := p.control(func(fd int) error {
		// The x/sys package has no function for this option.
		var info [9]uint32 // SK_MEMINFO_VARS
		const skMeminfoDrops = 8
		size := uint32(unsafe.Sizeof(info))
		_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(fd), unix.SOL_SOCKET, unix.SO_MEMINFO, //nolint:gosec // as above
			uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&size)), 0) //nolint:gosec // the kernel fills it in
		if errno != 0 {
			return os.NewSyscallError("getsockopt", errno)
		}
		drops = info[skMeminfoDrops]
		return nil
	})
	return drops, err
}
