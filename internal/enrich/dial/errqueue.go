package dial

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// errorQueue reads who sent the ICMP messages that a socket got. A port that a firewall on the
// way rejects looks just like one that's closed, but the message comes from the firewall.
type errorQueue struct {
	mu sync.Mutex
	fd int // a second descriptor for the socket, which outlives a failed connect. -1: closed.
}

// watch asks for the messages. Call it before the socket connects.
func watch(c syscall.RawConn) (*errorQueue, error) {
	q := &errorQueue{fd: -1}
	var err error
	if cerr := c.Control(func(fd uintptr) {
		s := int(fd) //nolint:gosec // descriptors are small
		var domain int
		if domain, err = unix.GetsockoptInt(s, unix.SOL_SOCKET, unix.SO_DOMAIN); err != nil {
			return
		}
		if domain == unix.AF_INET6 {
			err = unix.SetsockoptInt(s, unix.SOL_IPV6, unix.IPV6_RECVERR, 1)
		} else {
			err = unix.SetsockoptInt(s, unix.SOL_IP, unix.IP_RECVERR, 1)
		}
		if err == nil {
			q.fd, err = unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0)
		}
	}); cerr != nil {
		return nil, cerr
	}
	if err != nil {
		return nil, err
	}
	return q, nil
}

func (q *errorQueue) close() {
	if q == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.fd >= 0 {
		_ = unix.Close(q.fd)
		q.fd = -1
	}
}

// heard is who has sent ICMP messages about a connection. expired means that one of them says that a packet
// wasn't passed on any further, because of its hop limit.
type heard struct{ host, others, expired bool }

// read reports who an ICMP message came from. It empties the queue.
func (q *errorQueue) read(host netip.Addr) (from heard) {
	if q == nil {
		return heard{}
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	for q.fd >= 0 {
		oob := make([]byte, 512)
		_, n, _, _, err := unix.Recvmsg(q.fd, make([]byte, 1), oob, unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
		if err != nil {
			break
		}
		messages, err := unix.ParseSocketControlMessage(oob[:n])
		if err != nil {
			break
		}
		for _, m := range messages {
			if m.Header.Level != unix.SOL_IP && m.Header.Level != unix.SOL_IPV6 {
				continue
			}
			if ip, ok := offender(m.Data); ok {
				from.host, from.others = from.host || ip == host, from.others || ip != host
				from.expired = from.expired || m.Data[4] == unix.SO_EE_ORIGIN_ICMP6 && m.Data[5] == icmpv6TimeExceeded
			}
		}
	}
	return from
}

// icmpv6TimeExceeded is the type of that ICMPv6 message.
const icmpv6TimeExceeded = 3

// offender reads who sent an ICMP message from a struct sock_extended_err and the address
// after it.
func offender(b []byte) (netip.Addr, bool) {
	const header = 16 // the size of the struct
	if len(b) < header+8 || b[4] != unix.SO_EE_ORIGIN_ICMP && b[4] != unix.SO_EE_ORIGIN_ICMP6 {
		return netip.Addr{}, false
	}
	addr := b[header:]
	switch binary.NativeEndian.Uint16(addr) {
	case unix.AF_INET:
		return netip.AddrFrom4([4]byte(addr[4:8])), true
	case unix.AF_INET6:
		if len(addr) >= 24 {
			return netip.AddrFrom16([16]byte(addr[8:24])).Unmap(), true
		}
	}
	return netip.Addr{}, false
}
