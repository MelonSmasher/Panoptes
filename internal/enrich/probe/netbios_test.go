package probe

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

// theRequest is put together by hand from RFC 1002, 4.3.2: "*SMBSERVER" and "CLIENT", each with 16 characters in 32 letters.
const theRequest = "\x81\x00\x00\x44\x20CKFDENECFDEFFCFGEFFCCACACACACACA\x00\x20EDEMEJEFEOFECACACACACACACACACAAA\x00"

// places is a dialer to one server that remembers where somebody wanted to go.
type places struct {
	*elsewhere
	mu sync.Mutex
	to []netip.AddrPort
}

func (p *places) TCP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	p.mu.Lock()
	p.to = append(p.to, to)
	p.mu.Unlock()
	return p.elsewhere.TCP(ctx, to)
}

// at looks at a server as if it were on another port.
func at(t *testing.T, port uint16, server func(net.Conn)) (*enrichv1.Service, *places) {
	t.Helper()
	l := &loopback{t: t}
	there := listenOn(t, server)
	d := &places{elsewhere: &elsewhere{l, there}}
	to := netip.AddrPortFrom(there.Addr(), port)
	conn, err := l.TCP(t.Context(), there)
	if err != nil {
		t.Fatal(err)
	}
	s := New(d).TCP(t.Context(), conn, to)
	if n := l.open.Load(); n != 0 {
		t.Errorf("%d connections are still open", n)
	}
	for _, where := range d.to {
		if where != to {
			t.Errorf("it went to %s", where)
		}
	}
	s.ObservedAt = timestamppb.New(time.Unix(1, 0))
	contract.Tidy(s)
	return s, d
}

// withSession answers the first message of each connection, and goes on if that was a grant.
func withSession(answer string, then func(net.Conn)) func(net.Conn) {
	return func(c net.Conn) {
		q := make([]byte, len(theRequest))
		if _, err := io.ReadFull(c, q); err != nil || string(q) != theRequest {
			return // it hangs up on anything else
		}
		_, _ = io.WriteString(c, answer)
		if then != nil {
			then(c)
			return
		}
		_, _ = io.Copy(io.Discard, c)
	}
}

const granted = "\x82\x00\x00\x00"

// With a session, it's all the same as on port 445. Each connection has to take one.
func TestSMBOverNetBIOS(t *testing.T) {
	t.Parallel()
	const optional, off = enrichv1.SmbSigning_SMB_SIGNING_OPTIONAL, enrichv1.SmbSigning_SMB_SIGNING_OFF
	old := recordedAnswer(t, "smb1-negotiate")
	old[4+32+1+2] = 3
	for name, tt := range map[string]struct {
		newer, older bool
		versions     string
		signing      enrichv1.SmbSigning
		data         string
	}{
		"new only": {true, false, "3.0.2", optional, "SMB 3.0.2\nsigning: optional\ncomputer: LABBOX\ndomain: LABBOX\n"},
		"both":     {true, true, "1 3.0.2", off, "SMB 3.0.2\nsigning: optional\ncomputer: LABBOX\ndomain: LABBOX\n"},
		"old only": {false, true, "1", off, "SMB 1\nsigning: off\ncomputer: LABBOX\ndomain: EXAMPLE"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, _ := at(t, sessionPort, withSession(granted, func(c net.Conn) {
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					switch q := buf[:n]; {
					case bytes.Contains(q, []byte("\xffSMB")) && tt.older:
						_, _ = c.Write(old)
					case bytes.Contains(q, []byte("\xffSMB")) || !tt.newer:
						return
					case bytes.Contains(q, []byte("NTLMSSP")):
						_, _ = c.Write(recordedAnswer(t, "smb-challenge"))
					default:
						_, _ = c.Write(recordedAnswer(t, "smb-negotiate"))
					}
				}
			}))
			if got := strings.Join(s.GetSmb().GetVersions(), " "); s.GetProtocol() != "smb" || got != tt.versions || s.GetSmb().GetSigning() != tt.signing || !strings.HasPrefix(s.GetData(), tt.data) {
				t.Errorf("got %v", s)
			}
		})
	}
}

func TestNoSession(t *testing.T) {
	t.Parallel()
	refuses := func(code string) string { return "\x83\x00\x00\x01" + code }
	slowly := func(answer string) func(net.Conn) {
		return withSession("", func(c net.Conn) {
			for i := range len(answer) {
				time.Sleep(50 * time.Millisecond)
				_, _ = io.WriteString(c, answer[i:i+1])
			}
			_, _ = io.Copy(io.Discard, c)
		})
	}
	forever := func(b string) func(net.Conn) {
		return func(c net.Conn) {
			go func() { _, _ = io.Copy(io.Discard, c) }()
			for {
				if _, err := io.WriteString(c, b); err != nil {
					return
				}
			}
		}
	}
	const start = "SMB over NetBIOS\n"
	for name, tt := range map[string]struct {
		server func(net.Conn)
		data   string
	}{
		"nobody listens":              {withSession(refuses("\x80"), nil), "refused: nothing is listening for the name that it was asked for"},
		"not for whoever asks":        {withSession(refuses("\x81"), nil), "refused: it takes no sessions from whoever asked"},
		"another name":                {withSession(refuses("\x82"), nil), "refused: it doesn't go by the name that it was asked for"},
		"no room":                     {withSession(refuses("\x83"), nil), "refused: it has no room for another session"},
		"no reason":                   {withSession(refuses("\x8f"), nil), "refused: it gave no reason"},
		"a reason that nobody knows":  {withSession(refuses("\x07"), nil), "refused: it gave no reason"},
		"hung up before the reason":   {withSession("\x83\x00\x00\x01", func(net.Conn) {}), "refused: it gave no reason"},
		"in pieces":                   {slowly(refuses("\x82")), "refused: it doesn't go by the name that it was asked for"},
		"another address":             {withSession("\x84\x00\x00\x06\xc0\x00\x02\x63\x00\x8b", nil), "refused: it leads to another address"},
		"a refusal without an end":    {withSession(refuses("\x8f"), forever("\x83\x00\x00\x01\x8f")), "refused: it gave no reason"},
		"a session, and then silence": {withSession(granted, func(net.Conn) {}), "it grants a session, but doesn't speak SMB"},
		"a session without an end":    {withSession(granted, forever(granted)), "it grants a session, but doesn't speak SMB"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, _ := at(t, sessionPort, tt.server)
			if s.GetProtocol() != netbiosSSN || s.GetData() != start+tt.data || s.GetSmb() != nil || strings.Contains(s.GetData(), `\x`) || s.GetUnfinished() {
				t.Errorf("got %v", s)
			}
			if err := contract.CheckService(s); err != nil {
				t.Error(err)
			}
		})
	}
	// What only looks like it isn't NetBIOS, and then the port is asked what every port is.
	for name, answer := range map[string]string{
		"a grant with something in it": "\x82\x00\x00\x05hello", "a refusal of 128 kB": "\x83\x01\xff\xff\x82", "an address that's too long": "\x84\x00\x01\x06",
		"half a header": "\x83\x00", "a message in no session": "\x00\x00\x00\x05\xffSMBr", "a web server": "HTTP/1.1 400 Bad Request\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if s := put(t, askSMBOverNetBIOS, withSession(answer, func(net.Conn) {})); s != nil {
				t.Errorf("got %v", s)
			}
		})
	}
	t.Run("silence", func(t *testing.T) {
		t.Parallel()
		began := time.Now()
		if s := put(t, askSMBOverNetBIOS, withSession("", nil)); s != nil || time.Since(began) > answerWait+2*time.Second {
			t.Errorf("got %v after %v", s, time.Since(began))
		}
	})
}

// The one connection that's refused doesn't take away what another one has said.
func TestOnlyOneSession(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	taken := false
	s, _ := at(t, sessionPort, func(c net.Conn) {
		mu.Lock()
		first := !taken
		taken = true
		mu.Unlock()
		if !first {
			withSession("\x83\x00\x00\x01\x83", nil)(c)
			return
		}
		withSession(granted, answering(func(q []byte) []byte {
			if bytes.Contains(q, []byte("NTLMSSP")) {
				return recordedAnswer(t, "smb-challenge")
			}
			return recordedAnswer(t, "smb-negotiate")
		}))(c)
	})
	if s.GetProtocol() != "smb" || !slices.Equal(s.GetSmb().GetVersions(), []string{"3.0.2"}) {
		t.Errorf("got %v", s)
	}
}

// Many devices have only ever been asked for a web page there, and this is what they said.
func TestARefusalToAnotherQuestion(t *testing.T) {
	t.Parallel()
	toTheWeb := func(c net.Conn) {
		buf := make([]byte, 4096)
		if n, _ := c.Read(buf); strings.HasPrefix(string(buf[:n]), "GET ") {
			_, _ = io.WriteString(c, "\x83\x00\x00\x01\x8f")
		}
	}
	if s, _ := at(t, sessionPort, toTheWeb); s.GetProtocol() != netbiosSSN || s.GetData() != "SMB over NetBIOS\nrefused: it gave no reason" {
		t.Errorf("got %v", s)
	}
	if s, _ := at(t, 9999, toTheWeb); s.GetProtocol() != "" || s.GetData() != `\x83\x00\x00\x01\x8f` {
		t.Errorf("on another port: %v", s)
	}
	l := &loopback{t: t}
	to := listenOn(t, func(c net.Conn) {
		if _, err := c.Read(make([]byte, 4096)); err == nil {
			_, _ = io.WriteString(c, "\x83\x00\x00\x01\x82")
		}
	})
	more := New(&elsewhere{l, to}).More(t.Context(), netip.AddrPortFrom(to.Addr(), sessionPort), everyQuestion)
	if more.Service.GetProtocol() != netbiosSSN || !strings.Contains(more.Service.GetData(), "doesn't go by the name") {
		t.Errorf("asked something else, it says %v", more.Service)
	}
}

func TestTheRequestForASession(t *testing.T) {
	t.Parallel()
	if string(sessionRequest) != theRequest {
		t.Errorf("it's %s", hex.Dump(sessionRequest))
	}
}

func FuzzSession(f *testing.F) {
	for _, b := range []string{granted, "\x83\x00\x00\x01\x8f", "\x84\x00\x00\x06\xc0\x00\x02\x01\x00\x8b", granted + "\x00\x00\x00\x44\xfeSMB@\x00", "\x83\x01\xff\xff"} {
		f.Add([]byte(b))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 64<<10 {
			return
		}
		granted, answer := beginSession(&cannedAddr{canned{r: bytes.NewReader(b)}})
		if granted && answer != nil {
			t.Error("it's granted and refused")
		}
		if answer == nil {
			return
		}
		answer.ObservedAt = timestamppb.New(time.Unix(1, 0))
		answer.Port, answer.Transport = sessionPort, enrichv1.Transport_TRANSPORT_TCP
		if err := contract.CheckService(answer); err != nil || strings.Contains(answer.GetData(), `\x`) {
			t.Errorf("%v: %v", answer, err)
		}
	})
}
