package snmp

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// A tap keeps what a session sends.
type tap struct {
	net.Conn
	mu   sync.Mutex
	sent [][]byte
}

func (c *tap) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.sent = append(c.sent, bytes.Clone(b))
	c.mu.Unlock()
	return c.Conn.Write(b)
}

// signedFor returns the engine IDs that signed messages were for, and fails if one of them could be read on the way.
func (c *tap) signedFor(t *testing.T) (engines []string) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, msg := range c.sent {
		flags, sec, err := openV3(msg)
		if err != nil {
			t.Errorf("a message that can't be read has left: %v", err)
			continue
		}
		if flags&flagAuth == 0 {
			if len(sec.User) > 0 {
				t.Errorf("the user %q was named without a signature", sec.User)
			}
			continue
		}
		if flags&flagPriv == 0 {
			t.Error("a message was signed, and not encrypted")
		}
		engines = append(engines, string(sec.EngineID))
	}
	return engines
}

var realEngine, otherEngineID = []byte("\x80\x00\x7e\xd9\x04the real one"), []byte("\x80\x00\x7e\xd9\x04somebody else")

func engineAgent(t *testing.T) *snmptest.Agent {
	t.Helper()
	_, u := testUser()
	return snmptest.New(t, snmptest.Options{Users: []snmptest.User{u}, Contexts: recorded(t, "router"), EngineID: realEngine})
}

// A session is with one engine. Whatever else answers, and whatever it says, isn't sent anything that's signed. An
// answer that isn't signed isn't believed. The library sees to that one, and this is how we'd notice if it stopped.
func TestTiedToAnEngine(t *testing.T) {
	t.Parallel()
	const other = "something else answers at this address now"
	// The first question of a run is honest, so that the session is under way.
	later := func(f snmptest.Fault) snmptest.Fault {
		n := 0
		return func(r snmptest.Request, reply *snmptest.Reply) {
			if n++; n > 1 {
				f(r, reply)
			}
		}
	}
	for name, test := range map[string]struct {
		expected []byte
		fault    snmptest.Fault
		signed   bool   // whether anything may have been signed at all
		honest   bool   // whether it has answered anything truly
		says     string // in the errors, or "" if it's read
	}{
		"the one that's expected":             {expected: realEngine, honest: true, signed: true},
		"nobody knows which one to expect":    {honest: true, signed: true},
		"another one from the start":          {expected: otherEngineID, says: other},
		"a report that names another one":     {honest: true, fault: later(func(_ snmptest.Request, r *snmptest.Reply) { r.OtherEngine = otherEngineID }), signed: true, says: "can't be read"},
		"such a report, with an expected one": {expected: realEngine, fault: func(_ snmptest.Request, r *snmptest.Reply) { r.OtherEngine = otherEngineID }, signed: true, says: "can't be read"},
		"an answer without a signature":       {honest: true, fault: later(func(_ snmptest.Request, r *snmptest.Reply) { r.Unsigned = true }), signed: true, says: "can't be read"},
		"an answer with a wrong key":          {honest: true, fault: later(func(_ snmptest.Request, r *snmptest.Reply) { r.WrongKey = true }), signed: true, says: "can't be read"},
		"an answer of another engine":         {honest: true, fault: later(func(_ snmptest.Request, r *snmptest.Reply) { r.AsEngine = otherEngineID }), signed: true, says: other},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := engineAgent(t)
				if test.fault != nil {
					a.SetFaults(test.fault)
				}
				d := overV3(testDevice())
				d.EngineID = test.expected
				c := &tap{}
				s, err := openSession(t.Context(), &d, newLimits(0), noGuard, nil, 0, func(Device) (net.Conn, error) { c.Conn = a.Dial(); return c, nil })
				if err != nil {
					t.Fatal(err)
				}
				defer s.close()
				chunk, _ := s.read(context.Background(), interfaces, standard{}, place{})
				var said strings.Builder
				for _, e := range chunk.GetHeader().GetErrors() {
					said.WriteString(e.GetMessage() + "\n")
				}
				if !strings.Contains(said.String(), test.says) || test.says == "" && strings.Contains(said.String(), "answer") {
					t.Errorf("it says %q, want %q", said.String(), test.says)
				}
				answers := otherEngineID
				if bytes.Equal(test.expected, otherEngineID) {
					answers = realEngine
				}
				if first := chunk.GetHeader().GetErrors(); test.says == other && (first[0].GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE || first[0].GetSubject() != hex.EncodeToString(answers)) {
					t.Errorf("the error is %v", first[0])
				}
				e := chunk.GetHeader().GetSnmpEngine()
				isReal := bytes.Equal(e.GetId(), realEngine) && e.GetBoots() == 3 && e.GetSeconds() >= 3600
				if test.signed && test.honest && !isReal || !test.signed && e != nil {
					t.Errorf("the run was answered by %v", e)
				}
				if read := chunk.GetHeader().GetComplete(); read != (test.says == "") {
					t.Errorf("the interfaces were read: %v", read)
				}
				engines := c.signedFor(t)
				if len(engines) > 0 != test.signed {
					t.Errorf("%d messages were signed", len(engines))
				}
				for _, e := range engines {
					if e != string(realEngine) {
						t.Errorf("a message was signed for the engine %q", e)
					}
				}
			})
		})
	}
}

// After a restart, the device's clock is another one, and it says so. The session goes on, and stays private.
func TestTiedThroughARestart(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := engineAgent(t)
		d := overV3(testDevice())
		c := &tap{}
		s, err := openSession(t.Context(), &d, newLimits(0), noGuard, nil, 0, func(Device) (net.Conn, error) { c.Conn = a.Dial(); return c, nil })
		if err != nil {
			t.Fatal(err)
		}
		defer s.close()
		for range 2 {
			if _, err := s.get(t.Context(), sysUpTime); err != nil {
				t.Fatal(err)
			}
			a.Reboot()
		}
		if n := len(c.signedFor(t)); n < 3 {
			t.Errorf("%d messages were signed, want one more for the new clock", n)
		}
	})
}

// Asking for an engine takes one message, and shows nothing.
func TestDiscover(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := engineAgent(t)
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		c := &tap{}
		at := netip.MustParseAddrPort("192.0.2.1:161")
		e, err := discover(ctx, at, func(Device) (net.Conn, error) { c.Conn = a.Dial(); return c, nil })
		if err != nil || !bytes.Equal(e.ID, realEngine) || e.Boots != 3 || e.Up < time.Hour || e.Up > time.Hour+time.Minute {
			t.Errorf("the engine is %q, started %d times and up for %v: %v", e.ID, e.Boots, e.Up, err)
		}
		if n := len(c.signedFor(t)); n != 0 || len(c.sent) != 1 {
			t.Errorf("%d messages were sent, and %d of them signed", len(c.sent), n)
		}
		if r := a.Requests(); len(r) != 0 {
			t.Errorf("it was asked for %v", r)
		}

		// One that only knows SNMPv2c says nothing.
		old := snmptest.New(t, snmptest.Options{Community: testCommunity, Contexts: recorded(t, "router")})
		if _, err := discover(ctx, at, dialAgent(old)); !errors.Is(err, ErrNoEngine) {
			t.Errorf("without SNMPv3: %v, want %v", err, ErrNoEngine)
		}
	})
}

func TestDiscoverOverUDP(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if e, err := Discover(ctx, engineAgent(t).Serve(t)); err != nil || !bytes.Equal(e.ID, realEngine) {
		t.Errorf("the engine is %q: %v", e.ID, err)
	}
	// Nobody listens there. The system says so, and nobody waits.
	closed, err := new(net.ListenConfig).ListenPacket(ctx, "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	at := closed.LocalAddr().(*net.UDPAddr).AddrPort()
	_ = closed.Close()
	if _, err := Discover(ctx, at); !errors.Is(err, ErrNoEngine) || ctx.Err() != nil {
		t.Errorf("at a closed port: %v, want %v", err, ErrNoEngine)
	}
}

// Whatever arrives, reading its outside doesn't fail badly, and what can't be read is never sent.
func FuzzOpenV3(f *testing.F) {
	msg, err := discovery(7)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(msg)
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x03})
	f.Fuzz(func(t *testing.T, msg []byte) {
		flags1, sec1, err1 := openV3(msg)
		flags2, sec2, err2 := openV3(msg)
		if (err1 == nil) != (err2 == nil) || flags1 != flags2 || string(sec1.EngineID) != string(sec2.EngineID) {
			t.Fatalf("nondeterministic openV3: %v vs %v", err1, err2)
		}
		if (&tie{v3: true}).check(msg) == nil && err1 != nil {
			t.Error("it can't be read, and would be sent")
		}
		e1, id1, rerr1 := readEngine(msg)
		e2, id2, rerr2 := readEngine(msg)
		if (rerr1 == nil) != (rerr2 == nil) || id1 != id2 || string(e1.ID) != string(e2.ID) {
			t.Fatalf("nondeterministic readEngine: %v vs %v", rerr1, rerr2)
		}
		if rerr1 == nil && (len(e1.ID) < minEngineID || len(e1.ID) > maxEngineID) {
			t.Fatalf("engine ID length out of bounds: %d", len(e1.ID))
		}
	})
}
