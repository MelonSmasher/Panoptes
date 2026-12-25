package probe

import (
	"io"
	"net"
	"net/netip"
	"testing"
)

// muted is a connection of a dialer that doesn't let anybody write to it.
type muted struct{ net.Conn }

func (muted) ReadOnly() bool { return true }

// In a whole block, nothing is sent to a device of a kind that nobody knows, even if a port says that it's a server that
// usually gets asked for more.
func TestListeningOnlyWritesNothing(t *testing.T) {
	t.Parallel()
	for says, want := range map[string]string{
		"SSH-2.0-OpenSSH_9.6\r\n": "ssh", "220 ProFTPD 1.3.8 Server ready.\r\n": "ftp", "421 too many\r\n": "ftp", "530 no\r\n": "ftp",
		"220 mail.example ESMTP Postfix\r\n": "smtp", "+OK ready\r\n": "pop3", "* OK ready\r\n": "imap", "login: ": "", "": "",
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			a, b := net.Pipe()
			got := make(chan string, 1)
			go func() {
				_, _ = io.WriteString(b, says)
				all, _ := io.ReadAll(b)
				got <- string(all)
			}()
			d := &noDialer{}
			s := New(d).Listen(t.Context(), muted{a}, netip.MustParseAddrPort("192.0.2.10:41235"))
			if s.GetProtocol() != want {
				t.Errorf("it's %v, want %q", s, want)
			}
			if all := <-got; all != "" || d.dials.Load() != 0 {
				t.Errorf("it got %q, and %d more connections", all, d.dials.Load())
			}
		})
	}
}
