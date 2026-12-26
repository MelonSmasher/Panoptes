package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"testing"

	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

// special are the ports that a server of a test must not get by chance, from those that the system gives out. The prober only
// listens on a machine's, and asks some others something else first. About one in 1,800 is a machine's, so now and then
// a test failed for no reason that anybody could see.
func special() (list []uint16) {
	for port := 32768; port <= 65535; port++ { // Linux gives out none below that
		if p := uint16(port); dial.ReadOnly(p) || len(asksFor(p)) > 0 { //nolint:gosec // it's a port
			list = append(list, p)
		}
	}
	return list
}

// kept has the listeners on them. Without that, the garbage collector would close them. somebodys are the ports that another program
// had at that moment. It can let go of one at any time, so nothing can be said about them.
var (
	kept      []net.Listener
	somebodys = map[uint16]bool{}
)

// TestMain keeps those ports taken while the tests run.
func TestMain(m *testing.M) {
	for _, port := range special() {
		l, err := listenAt(port)
		switch {
		case err == nil:
			kept = append(kept, l)
		case errors.Is(err, syscall.EADDRINUSE):
			somebodys[port] = true
		default:
			fmt.Fprintf(os.Stderr, "keeping port %d from the tests: %v\n", port, err)
			os.Exit(1)
		}
	}
	os.Exit(m.Run())
}

func listenAt(port uint16) (net.Listener, error) {
	return new(net.ListenConfig).Listen(context.Background(), "tcp", fmt.Sprintf("127.0.0.1:%d", port))
}

func TestNoServerOfATestGetsASpecialPort(t *testing.T) {
	t.Parallel()
	for _, port := range special() {
		if somebodys[port] {
			continue
		}
		if l, err := listenAt(port); err == nil {
			_ = l.Close()
			t.Errorf("a test's server could get port %d", port)
		}
	}
}
