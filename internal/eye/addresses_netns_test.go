//go:build netns

package eye

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/netnstest"
)

// What the machine has itself, with the length of each network. Docker's networks are told apart, an interface that's
// down says so, and what's only good on the machine or on one link is left out.
func TestNetnsHostAddresses(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	host, lan := netnstest.New(t), netnstest.New(t)
	netnstest.Join(t, host, "lan0", lan, "l0")
	ip := func(args string) { t.Helper(); host.Run(t, "ip", strings.Fields(args)...) }
	is := func(want string) {
		t.Helper()
		var said []string
		host.Do(t, func() {
			all, err := hostAddresses()
			if err != nil {
				t.Error(err)
			}
			for _, a := range all {
				ip, _ := netip.AddrFromSlice(a.GetIp())
				said = append(said, fmt.Sprintf("%s %v/%d up:%v containers:%v", a.GetInterface(), ip, a.GetPrefixLength(), a.GetUp(), a.GetContainers()))
			}
		})
		if got := strings.Join(said, ", "); got != want {
			t.Errorf("the addresses are\n%s\nwant\n%s", got, want)
		}
	}
	is("")
	ip("link add br0 type bridge")
	ip("link add docker0 type bridge")
	ip("addr add 10.0.0.1/8 dev docker0") // it would come first, if they went by their number
	host.AddAddr(t, "br0", "198.51.100.5/24")
	host.AddAddr(t, "br0", "192.0.2.129/25")
	ip("addr add 2001:db8::5/64 dev br0 nodad")
	ip("addr add fe80::5/64 dev br0 nodad")
	ip("addr add 203.0.113.7/32 dev lo") // the host's own, wherever it's reached
	ip("link set br0 down")
	is("br0 192.0.2.129/25 up:false containers:false, br0 198.51.100.5/24 up:false containers:false, lo 203.0.113.7/32 up:true containers:false, br0 2001:db8::5/64 up:false containers:false, docker0 10.0.0.1/8 up:false containers:true")
}
