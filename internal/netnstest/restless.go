//go:build netns

package netnstest

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

// Restless fills the namespace with interfaces, as on a host with many containers, and returns a function that
// calls look several times. For the first 150 ms of each call, other interfaces come and go. It fails the test if
// look returns an error, or if a plain list of the interfaces is never interrupted under the same conditions.
func Restless(t *testing.T) (while func(look func() error)) {
	t.Helper()
	for i := range 200 {
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: fmt.Sprintf("there%d", i)}}); err != nil {
			t.Fatal(err)
		}
	}
	during := func(look func() error) error {
		done := make(chan error, 1)
		go func() {
			for begun := time.Now(); time.Since(begun) < 150*time.Millisecond; {
				l := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "comes"}, PeerName: "goes"}
				if err := errors.Join(netlink.LinkAdd(l), netlink.LinkDel(l)); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
		err := look()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		return err
	}
	return func(look func() error) {
		t.Helper()
		plain := func() error { _, err := netlink.LinkList(); return err }
		interrupted := false
		for i := 0; i < 20 || !interrupted && i < 100; i++ {
			interrupted = interrupted || errors.Is(during(plain), netlink.ErrDumpInterrupted)
			if err := during(look); err != nil {
				t.Fatalf("while interfaces come and go: %v", err)
			}
		}
		if !interrupted {
			t.Error("no list was ever interrupted, so this test shows nothing")
		}
	}
}
