package probe

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
	"github.com/melonsmasher/panoptes/internal/enrich/scan"
)

var everyQuestion = []enrichv1.Question{
	enrichv1.Question_QUESTION_RTSP, enrichv1.Question_QUESTION_SMB, enrichv1.Question_QUESTION_POSTGRESQL, enrichv1.Question_QUESTION_REDIS, enrichv1.Question_QUESTION_RDP,
}

// called is what a question is, going by its first bytes.
func called(question string) string {
	for start, name := range map[string]string{
		"\x00\x00\x00\x08\x04\xd2\x16\x2f": "postgresql", "INFO server\r\n": "redis", "OPTIONS rtsp://": "rtsp", "\x03\x00\x00\x13": "rdp", "GET ": "http", "\x16\x03": "tls",
	} {
		if strings.HasPrefix(question, start) {
			return name
		}
	}
	if len(question) > 8 && question[5:8] == "SMB" {
		return "smb"
	}
	return "something else"
}

// The servers do what the real ones did in a lab: Redis answers what it doesn't know with an error and hangs up on a web
// request, and PostgreSQL has an error for whatever looks like a start.
func TestFurtherQuestions(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		answers map[string]string // by what it's asked. It hangs up on everything else
		port    uint16
		found   string
		by      enrichv1.Question
		settled int
		asked   string
	}{
		"Redis":      {map[string]string{"redis": "$20\r\n# Server\r\nredis_version:8.12.2\r\n", "rtsp": "-ERR unknown command 'OPTIONS'\r\n"}, 7100, "redis", enrichv1.Question_QUESTION_REDIS, 5, "postgresql redis"},
		"PostgreSQL": {map[string]string{"postgresql": "N", "smb": "E\x00\x00\x00\x90SFATAL"}, 7100, "postgresql", enrichv1.Question_QUESTION_POSTGRESQL, 5, "postgresql"},
		"RTSP":       {map[string]string{"rtsp": "RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n"}, 7100, "rtsp", enrichv1.Question_QUESTION_RTSP, 5, "postgresql redis rtsp"},
		"RDP":        {map[string]string{"rdp": string(recordedAnswer(t, "rdp-negotiation"))}, 7100, "rdp", enrichv1.Question_QUESTION_RDP, 5, "postgresql redis rtsp smb smb rdp"},
		"nothing":    {nil, 7100, "", 0, 5, "postgresql redis rtsp smb smb rdp"},
		// Without an answer that's SMB of any kind, the older version's question doesn't follow.
		"something at SMB's question": {map[string]string{"smb": "WHAT?\r\n"}, 7100, "", enrichv1.Question_QUESTION_SMB, 5, "postgresql redis rtsp smb"},
		// It has said something that nobody knows. That can be anything, so it's left alone.
		"something that nobody knows": {map[string]string{"redis": "WHAT?\r\n"}, 7100, "", enrichv1.Question_QUESTION_REDIS, 5, "postgresql redis"},
		"a usual port was asked that": {nil, 6379, "", 0, 5, "postgresql rtsp smb smb rdp"},
		"a machine's port":            {nil, 502, "", 0, 0, ""},
		"a printer's":                 {nil, 9100, "", 0, 0, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var mu sync.Mutex
			var asked []string
			l := &loopback{t: t}
			at := listenOn(t, func(c net.Conn) {
				buf := make([]byte, 4096)
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				what := called(string(buf[:n]))
				mu.Lock()
				asked = append(asked, what)
				mu.Unlock()
				if answer := tt.answers[what]; answer != "" {
					_, _ = c.Write([]byte(answer))
					time.Sleep(2 * greetingPause)
				}
			})
			more := New(&elsewhere{l, at}).More(t.Context(), netip.AddrPortFrom(at.Addr(), tt.port), everyQuestion)
			mu.Lock()
			defer mu.Unlock()
			if more.Service.GetProtocol() != tt.found || (more.Service == nil) != (tt.found == "") || more.By != tt.by || len(more.Settled) != tt.settled || more.Service.GetUnfinished() {
				t.Errorf("got %v by %v, with %v settled", more.Service, more.By, more.Settled)
			}
			if got := strings.Join(asked, " "); got != tt.asked {
				t.Errorf("it was asked %s, want %s", got, tt.asked)
			}
			if n := l.open.Load(); n != 0 {
				t.Errorf("%d connections are still open", n)
			}
		})
	}
}

// shut takes connections and resets them at once.
type shut struct{ *loopback }

func (*shut) TCP(context.Context, netip.AddrPort) (net.Conn, error) { return nil, dial.ErrReset }

// Each question has its time, and without a connection none counts as asked.
func TestFurtherQuestionsEnd(t *testing.T) {
	t.Parallel()
	l := &loopback{t: t}
	deaf := listenOn(t, func(c net.Conn) { time.Sleep(2*moreWait + time.Second) })
	start := time.Now()
	more := New(l).More(t.Context(), deaf, everyQuestion[2:4])
	if took := time.Since(start); took < 2*moreWait || took > 2*moreWait+2*time.Second || len(more.Settled) != 2 || more.Service != nil {
		t.Errorf("it took %v, and came to %v", took, more)
	}
	// It had begun to say something, so nobody knows whether that would have been it.
	slowly := listenOn(t, func(c net.Conn) {
		for range 40 {
			if _, err := c.Write([]byte("x")); err != nil {
				return
			}
			time.Sleep(greetingPause / 2)
		}
	})
	if more := New(l).More(t.Context(), slowly, everyQuestion); len(more.Settled) > 0 || more.Service != nil {
		t.Errorf("its time was up in the middle of an answer, and it has settled %v", more.Settled)
	}
	if more := New(&shut{l}).More(t.Context(), deaf, everyQuestion); len(more.Settled) != len(everyQuestion) || more.By != 0 {
		t.Errorf("it resets every connection, and only %v is settled", more.Settled)
	}
	if more := New(&house{l, nil}).More(t.Context(), netip.MustParseAddrPort("192.0.2.10:7100"), everyQuestion); len(more.Settled) > 0 {
		t.Errorf("there's no connection, and it has settled %v", more.Settled)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if more := New(l).More(ctx, deaf, everyQuestion); len(more.Settled) > 0 {
		t.Errorf("the job is over, and it has settled %v", more.Settled)
	}
}

// A port that has a question of its own gets nothing before it. Only what it says by itself counts.
func TestListening(t *testing.T) {
	t.Parallel()
	for greeting, want := range map[string]string{"": "", "SSH-2.0-OpenSSH_9.6\r\n": "ssh"} {
		got := make(chan int, 1)
		l := &loopback{t: t}
		at := listenOn(t, func(c net.Conn) {
			_, _ = fmt.Fprint(c, greeting)
			n, _ := io.Copy(io.Discard, c)
			got <- int(n)
		})
		conn, err := l.TCP(t.Context(), at)
		if err != nil {
			t.Fatal(err)
		}
		s := New(&elsewhere{l, at}).Listen(t.Context(), conn, netip.AddrPortFrom(at.Addr(), 7100))
		if n := <-got; s == nil || s.GetProtocol() != want || greeting == "" && n > 0 {
			t.Errorf("after %q, it's %v, and got %d bytes", greeting, s, n)
		}
	}
	p := New(nil)
	if !p.Usual(6379, enrichv1.Question_QUESTION_REDIS) || p.Usual(7100, enrichv1.Question_QUESTION_REDIS) || p.Usual(6379, enrichv1.Question_QUESTION_RDP) {
		t.Error("it doesn't know what's asked on the usual ports")
	}
}

// Others say things that look a little like what's meant. On a port where anything can be, that isn't enough.
func TestWhatIsTakenForWhat(t *testing.T) {
	t.Parallel()
	rdp := recordedAnswer(t, "rdp-negotiation")
	old := bytes.Clone(rdp)
	copy(old[15:], []byte{0, 0, 0, 0})
	refused := bytes.Clone(rdp)
	refused[11] = 3
	smb := recordedAnswer(t, "smb-negotiate")
	bad := bytes.Clone(smb)
	copy(bad[4+8:], []byte{0xbb, 0, 0, 0xc0}) // it knows none of the versions
	// A Siemens controller confirms a connection too, and says which rack and slot it is.
	s7 := []byte{3, 0, 0, 22, 17, 0xd0, 0, 0, 0, 1, 0, 0xc0, 1, 10, 0xc1, 2, 1, 0, 0xc2, 2, 1, 2}
	for name, tt := range map[string]struct {
		ask    func(context.Context, *session) *enrichv1.Service
		port   uint16
		answer []byte
		close  bool // right after that
		want   string
	}{
		"a controller":                          {askRDP, 7400, s7, false, ""},
		"a controller that says little":         {askRDP, 7400, []byte{3, 0, 0, 11, 6, 0xd0, 0, 0, 0x12, 0x34, 0}, false, ""},
		"RDP":                                   {askRDP, 7400, rdp, false, "rdp TLS"},
		"RDP without TLS":                       {askRDP, 7400, old, false, "rdp RDP"},
		"RDP that refuses":                      {askRDP, 7400, refused, false, "rdp RDP"},
		"an old one, on its own port":           {askRDP, 3389, []byte{3, 0, 0, 11, 6, 0xd0, 0, 0, 0x12, 0x34, 0}, false, "rdp RDP"},
		"Redis with a login":                    {askRedis, 7100, []byte("-NOAUTH Authentication required.\r\n"), false, "redis"},
		"an old Redis with a login":             {askRedis, 7100, []byte("-ERR operation not permitted\r\n"), false, "redis"},
		"another one that has errors":           {askRedis, 7100, []byte("-ERR unknown command\r\n"), false, ""},
		"the same on Redis's port":              {askRedis, 6379, []byte("-ERR unknown command\r\n"), false, "redis"},
		"PostgreSQL":                            {askPostgres, 7200, []byte("N"), false, "postgresql"},
		"somebody who says N and goes":          {askPostgres, 7200, []byte("N"), true, ""},
		"SMB that takes none of these versions": {askSMB, 7300, bad, false, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := &loopback{t: t}
			at := listenOn(t, func(c net.Conn) {
				if n, err := c.Read(make([]byte, 4096)); err != nil || n == 0 {
					return
				}
				_, _ = c.Write(tt.answer)
				if !tt.close {
					_, _ = io.Copy(io.Discard, c)
				}
			})
			s := tt.ask(t.Context(), &session{Prober: New(&elsewhere{l, at}), to: netip.AddrPortFrom(at.Addr(), tt.port)})
			_, security, _ := strings.Cut(s.GetData(), "security: ")
			if got := strings.TrimSpace(s.GetProtocol() + " " + security); got != tt.want {
				t.Errorf("it's taken for %q, want %q: %v", got, tt.want, s)
			}
			if tt.ask != nil && s.GetProtocol() == "postgresql" && s.GetProduct() != "" {
				t.Errorf("a pooler answers the same, and it's called %s", s.GetProduct())
			}
		})
	}
}

var _ scan.Prober = (*Prober)(nil)
