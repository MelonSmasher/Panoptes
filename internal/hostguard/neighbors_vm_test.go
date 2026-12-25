//go:build vm

package hostguard

import (
	"bytes"
	"math/rand/v2"
	"net"
	"net/netip"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/melonsmasher/panoptes/internal/vmtest"
)

// madeUp is an ARP request for an address, from somebody that there isn't.
func madeUp(to netip.Addr) []byte {
	some := func() byte { return byte(rand.IntN(256)) }
	mac := []byte{2, 0, 0, some(), some(), some()}
	sender := []byte{10, some(), some(), byte(1 + rand.IntN(250))}
	return bytes.Join([][]byte{{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, mac, {8, 6, 0, 1, 8, 0, 6, 4, 0, 1}, mac, sender, make([]byte, 6), to.AsSlice()}, nil)
}

// TestVMMadeUpNeighbors: the kernel has one table of neighbors for all interfaces. If a device on a VLAN could
// fill it up, the host wouldn't find anybody on its own network any more.
func TestVMMadeUpNeighbors(t *testing.T) {
	vmtest.RequireGuest(t)
	l := newLab(t)
	g := &Guard{Table: tableFor(t, theLabsHost()), VLANs: theLabsHost().VLANs}
	startGuard(t, g)
	stop, done := make(chan struct{}), make(chan int)
	go func() {
		sent := 0
		defer func() { done <- sent }()
		l.dev10.Do(t, func() {
			iface, err := net.InterfaceByName("eth0")
			if err != nil {
				t.Error(err)
				return
			}
			fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = unix.Close(fd) }()
			for tick := time.Tick(10 * time.Millisecond); ; <-tick {
				select {
				case <-stop:
					return
				default:
				}
				for range 30 { // 3,000 a second
					if unix.Sendto(fd, madeUp(netip.MustParseAddr(hostVLAN10.v4)), 0, &unix.SockaddrLinklayer{Ifindex: iface.Index}) == nil {
						sent++
					}
				}
			}
		})
	}()
	time.Sleep(3 * time.Second) // by then, it's far more than the usual limit
	for range 20 {
		if out, err := exec.CommandContext(t.Context(), "ip", "neigh", "flush", "dev", "eno1").CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		if conn, err := dial(t, l.host, "tcp", netip.MustParseAddrPort(atLAN.v4+":22"), 2*time.Second); err != nil {
			t.Errorf("the host can't reach its own network: %v", err)
		} else {
			_ = conn.Close()
		}
	}
	close(stop)
	if sent := <-done; sent < 3000 {
		t.Errorf("only %d made-up neighbors were sent, which shows nothing", sent)
	}
}
