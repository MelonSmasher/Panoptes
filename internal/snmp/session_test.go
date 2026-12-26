package snmp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

const (
	interfaces = envelopev1.Method_METHOD_SNMP_INTERFACES
	fdb        = envelopev1.Method_METHOD_SNMP_FDB
	neighbors  = envelopev1.Method_METHOD_SNMP_NEIGHBORS
	lldp       = envelopev1.Method_METHOD_SNMP_LLDP
	cdp        = envelopev1.Method_METHOD_SNMP_CDP
	addrs      = envelopev1.Method_METHOD_SNMP_ADDRESSES
	systemInfo = envelopev1.Method_METHOD_SNMP_SYSTEM
)

// Everything that can go wrong with a device ends in a snapshot that says so, and has the
// rows that were read before.
func TestFailures(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		faults  []snmptest.Fault
		change  func(*snmptest.View)
		device  func(*Device)
		guard   func(started time.Time) error
		cancel  time.Duration
		limit   time.Duration
		method  envelopev1.Method
		errors  string // as errorsOf has them
		message string // a part of the first one
		rows    int    // interfaces or entries
		stopped bool
		took    time.Duration // 0 if it doesn't matter
	}{
		"off": {
			faults: []snmptest.Fault{snmptest.Silence()}, method: interfaces,
			errors: "TIMEOUT:", message: "it's off, something blocks the way, or the credentials are wrong", stopped: true, took: 18 * time.Second,
		},
		"wrong community": {
			device: func(d *Device) { d.Credentials.Community = NewSecret("another") }, method: interfaces,
			errors: "TIMEOUT:", message: "the credentials are wrong", stopped: true, took: 18 * time.Second,
		},
		"goes away": {
			faults: []snmptest.Fault{snmptest.SilentAfter(2)}, method: interfaces,
			errors: "TIMEOUT:", message: "the device stopped answering", rows: 10, stopped: true, took: 24 * time.Second,
		},
		"one table hangs": {
			faults: []snmptest.Fault{snmptest.SilentUnder(dot1qTpFdbTable.entry.String())}, method: fdb,
			// The other table is empty, and what comes after it is the one that hangs.
			errors: "TIMEOUT:dot1qTpFdbTable TIMEOUT:dot1dTpFdbTable", message: "the device answers, but not for this table",
		},
		"one column fails": {
			faults: []snmptest.Fault{snmptest.ErrorUnder(ifTable.entry.String()+".6", snmptest.GenErr)}, method: interfaces,
			errors: "BAD_ANSWER:ifTable", message: "the device answered with the error GenErr", rows: 10,
		},
		"one table isn't for us": {
			faults: []snmptest.Fault{snmptest.ErrorUnder(ifXTable.entry.String(), snmptest.AuthorizationError)}, method: interfaces,
			// The table before it is all there, although nobody can see where it ends.
			errors: "AUTH:ifXTable", message: "doesn't let these credentials read it", rows: 10,
		},
		"circles": {
			change: func(v *snmptest.View) {
				v.Jump(dot1qTpFdbTable.entry.String()+".2.30.2.0.94.0.0.10", dot1qTpFdbTable.entry.String()+".2.1.2.0.94.0.1.0")
			},
			method: fdb, errors: "BAD_ANSWER:dot1qTpFdbTable", message: "goes around in circles", rows: 3,
		},
		"garbled": {
			faults: []snmptest.Fault{snmptest.Garbled()}, method: systemInfo,
			errors: "BAD_ANSWER:system", message: "the device's answer can't be read",
		},
		"no guard": {
			guard: func(time.Time) error {
				return &failure{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_GUARD, msg: "no guard", wholeDevice: true}
			},
			method: interfaces, errors: "GUARD:", message: "no guard", stopped: true,
		},
		"the guard fails": {
			faults: []snmptest.Fault{snmptest.Slow(time.Second)},
			guard: func(started time.Time) error {
				if time.Since(started) < 1500*time.Millisecond {
					return nil
				}
				return &failure{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_GUARD, msg: "it's gone", wholeDevice: true}
			},
			method: interfaces, errors: "GUARD:", message: "it's gone", rows: 10, stopped: true, took: 2 * time.Second,
		},
		"stopped": {
			faults: []snmptest.Fault{snmptest.Slow(time.Second)}, cancel: 2500 * time.Millisecond, method: interfaces,
			errors: "CANCELED:", message: "the eye stopped the run", rows: 10, stopped: true, took: 2500 * time.Millisecond,
		},
		"stopped while it waits": {
			faults: []snmptest.Fault{snmptest.Silence()}, cancel: 700 * time.Millisecond, method: interfaces,
			errors: "CANCELED:", message: "the eye stopped the run", stopped: true, took: 700 * time.Millisecond,
		},
		"too slow": {
			faults: []snmptest.Fault{snmptest.Slow(time.Second)}, limit: 1500 * time.Millisecond, method: interfaces,
			errors: "TIMEOUT:", message: "the run reached its time limit", rows: 10, stopped: true, took: 1500 * time.Millisecond,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				views := recorded(t, "access-switch")
				if test.change != nil {
					test.change(views[""])
				}
				a := testAgent(t, views)
				a.SetFaults(test.faults...)
				d := testDevice()
				if test.device != nil {
					test.device(&d)
				}
				started := time.Now()
				guard := noGuard
				if test.guard != nil {
					guard = func() error { return test.guard(started) }
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if test.cancel != 0 {
					time.AfterFunc(test.cancel, cancel)
				}
				if test.limit != 0 {
					var stop context.CancelFunc
					ctx, stop = context.WithTimeout(ctx, test.limit)
					defer stop()
				}
				s, err := openSession(ctx, &d, newLimits(0), guard, nil, 0, dialAgent(a))
				if err != nil {
					t.Fatal(err)
				}
				defer s.close()
				chunk, r := s.read(ctx, test.method, standard{}, place{})
				took := time.Since(started)

				if got := errorsOf(chunk); got != test.errors || chunk.Header.Complete {
					t.Errorf("complete is %v, with %v", chunk.Header.Complete, chunk.Header.Errors)
				} else if msg := chunk.Header.Errors[0].Message; !strings.Contains(msg, test.message) {
					t.Errorf("it says %q", msg)
				}
				if got := len(chunk.GetSnmpInterfaces().GetInterfaces()) + len(chunk.GetSnmpFdb().GetEntries()); got != test.rows {
					t.Errorf("%d rows, want %d", got, test.rows)
				}
				if (r.stopped != nil) != test.stopped {
					t.Errorf("stopped by %v", r.stopped)
				}
				if test.took != 0 && took != test.took {
					t.Errorf("it took %v, want %v", took, test.took)
				}
				if got := chunk.Header.CompletedAt.AsTime().Sub(chunk.Header.StartedAt.AsTime()); got != took {
					t.Errorf("the header says it took %v, and it was %v", got, took)
				}
			})
		})
	}
}

// What a device says about SNMPv3 credentials is worth more than "it doesn't answer".
func TestRefusedUsers(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		change  func(*User)
		message string
	}{
		"user":       {func(u *User) { u.Name = "writer" }, "doesn't know the user"},
		"passphrase": {func(u *User) { u.AuthPassphrase = NewSecret("wrong passphrase") }, "authentication protocol or passphrase. If the passphrase is right, try SHA-1 next"},
		"protocol":   {func(u *User) { u.Auth = AuthSHA512 }, "authentication protocol or passphrase. If the passphrase is right, try SHA-1 next"},
		"SHA-1":      {func(u *User) { u.Auth = AuthSHA1 }, "authentication protocol or passphrase\n"}, // there's nothing to try after that
		"level":      {func(u *User) { u.Priv = PrivNone }, "another security level"},
		"privacy":    {func(u *User) { u.PrivPassphrase = NewSecret("wrong passphrase") }, "can't decrypt"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := testAgent(t, recorded(t, "router"))
				d := overV3(testDevice())
				test.change(d.Credentials.User)
				started := time.Now()
				chunk := readOne(t, d, a, interfaces)
				if errorsOf(chunk) != "AUTH:" || !strings.Contains(chunk.Header.Errors[0].Message+"\n", test.message) {
					t.Errorf("got %v", chunk.Header.Errors)
				}
				if took := time.Since(started); took != 0 {
					t.Errorf("it took %v to find out", took)
				}
			})
		})
	}
}

func TestContexts(t *testing.T) {
	t.Parallel()
	view := func(ip string) *snmptest.View {
		return snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1)).
			Row(ipNetToMediaTable.entry.String(), "7."+ip, snmptest.Columns{2: snmptest.MAC("02:00:5e:00:00:01")})
	}
	const want = `snmp_neighbors: complete
  entries:
    ip=192.0.2.1 mac=02:00:5e:00:00:01 if_index=7 table=IP_NET_TO_MEDIA
snmp_neighbors in vrf="guest": complete
  entries:
    ip=192.0.2.2 mac=02:00:5e:00:00:01 if_index=7 vrf="guest" table=IP_NET_TO_MEDIA
snmp_neighbors in vrf="lab": complete
  entries:
    ip=192.0.2.3 mac=02:00:5e:00:00:01 if_index=7 vrf="lab" table=IP_NET_TO_MEDIA
`
	for name, device := range map[string]Device{"v2c": testDevice(), "v3": overV3(testDevice())} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := testAgent(t, map[string]*snmptest.View{"": view("192.0.2.1"), "guest": view("192.0.2.2"), "ctx-lab": view("192.0.2.3")})
				device.VRFs = []VRF{{Name: "guest"}, {Name: "lab", Context: "ctx-lab"}, {Name: "missing"}}
				got := ""
				err := open(t, device, a).collect(t.Context(), neighbors, standard{}, func(c *envelopev1.SnapshotChunk) {
					if c.Header.Target.GetDevice().Context.GetVrf() == "missing" {
						if c.Header.Complete || len(c.Header.Errors) == 0 {
							t.Errorf("the missing one: %v", c.Header)
						}
						return
					}
					got += text(c)
				})
				if err != nil || got != want {
					t.Errorf("%v\n%s", err, got)
				}
			})
		})
	}
}

// Contexts that a device doesn't answer for cost as much time as a device that's gone, so
// after a few of them the rest isn't tried.
func TestGivesUpOnContexts(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := testAgent(t, recorded(t, "router"))
		d := testDevice()
		for i := range 10 {
			d.VRFs = append(d.VRFs, VRF{Name: fmt.Sprintf("vrf-%d", i)})
		}
		var got []string
		err := open(t, d, a).collect(t.Context(), addrs, standard{}, func(c *envelopev1.SnapshotChunk) { got = append(got, errorsOf(c)) })
		if want := []string{"", "TIMEOUT:", "TIMEOUT:", "TIMEOUT:"}; err != nil || !equal(got, want) {
			t.Errorf("%q, %v", got, err)
		}
	})
}

func equal(a, b []string) bool { return strings.Join(a, "\n") == strings.Join(b, "\n") }

// The rest of the tests talk to an agent in memory. This one uses the network.
func TestOverUDP(t *testing.T) {
	t.Parallel()
	a := testAgent(t, recorded(t, "access-switch"))
	at := a.Serve(t)
	for _, d := range []Device{testDevice(), overV3(testDevice())} {
		d.Address = at
		ctx, cancel := context.WithTimeout(t.Context(), soon)
		defer cancel()
		s, err := openSession(ctx, &d, newLimits(0), noGuard, nil, 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer s.close()
		chunk, _ := s.read(ctx, fdb, standard{}, place{})
		if !chunk.Header.Complete || len(chunk.GetSnmpFdb().Entries) != 8 {
			t.Errorf("read %v", chunk)
		}
	}

	// A port where nobody listens any more.
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	d := testDevice()
	d.Address = conn.LocalAddr().(*net.UDPAddr).AddrPort()
	_ = conn.Close()
	s, err := openSession(t.Context(), &d, newLimits(0), noGuard, nil, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	chunk, _ := s.read(t.Context(), fdb, standard{}, place{})
	if errorsOf(chunk) != "TIMEOUT:" || chunk.Header.Errors[0].Message != "nothing listens for SNMP on the device" {
		t.Errorf("got %v", chunk.Header.Errors)
	}
}

func TestLimits(t *testing.T) {
	t.Parallel()
	l := newLimits(0)
	if l.repetitions != DefaultMaxRepetitions {
		t.Fatalf("it starts at %d", l.repetitions)
	}
	l.worked(6) // after 25 didn't
	if l.repetitions != 6 || l.most != 12 {
		t.Errorf("after 6 worked: %+v", l)
	}
	for range 16 {
		l.worked(l.repetitions)
	}
	if l.repetitions != 12 {
		t.Errorf("after a good while: %+v", l)
	}
	for range 100 {
		l.worked(l.repetitions)
	}
	if l.repetitions != 12 {
		t.Errorf("it went past what failed: %+v", l)
	}
	l.tooBig("", l.repetitions)
	for range 100 {
		l.worked(l.repetitions)
	}
	if l.repetitions != 6 || l.most != 6 {
		t.Errorf("after 12 was too big: %+v", l)
	}
	for range 10 {
		l.tooBig("", l.repetitions)
	}
	if l.repetitions != 1 {
		t.Errorf("it's never less than 1: %+v", l)
	}
}

// A device that can't send many rows at once is asked for fewer from then on.
func TestLearnsLimits(t *testing.T) {
	t.Parallel()
	for name, fault := range map[string]snmptest.Fault{"says nothing": snmptest.SilentOver(7), "says so": snmptest.TooBigOver(7)} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := testAgent(t, recorded(t, "access-switch"))
				a.SetFaults(fault)
				s := open(t, testDevice(), a)
				if chunk, _ := s.read(t.Context(), interfaces, standard{}, place{}); !chunk.Header.Complete {
					t.Errorf("got %v", chunk.Header.Errors)
				}
				started := time.Now()
				if chunk, _ := s.read(t.Context(), fdb, standard{}, place{}); !chunk.Header.Complete {
					t.Errorf("then %v", chunk.Header.Errors)
				}
				if took := time.Since(started); took > 6*time.Second {
					t.Errorf("the second run still took %v", took)
				}
			})
		})
	}
}

// A switch is silent about one column. So it is about any answer that would reach into it, such as the last one about the column before. That says
// nothing about how much it can send: the fifth reading takes as many questions as the first one.
func TestSilentAboutTheNextColumn(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		v := snmptest.NewView().Set(sysUpTime.String(), snmptest.Ticks(100_000))
		for p := range 210 {
			i := fmt.Sprint(1 + p)
			v.Row(ifTable.entry.String(), i, columns{2: snmptest.Str("Gi0/" + i), 3: snmptest.Int(6), 7: snmptest.Int(1), 8: snmptest.Int(1)})
			v.Row(ifXTable.entry.String(), i, columns{1: snmptest.Str("Gi0/" + i), 15: snmptest.Gauge(1000), 18: snmptest.Str("")})
		}
		a := testAgent(t, map[string]*view{"": v})
		a.SetFaults(snmptest.SilentUnder(ifXTable.entry.Append(15).String()))
		s := open(t, testDevice(), a)
		var asked []int
		for range 5 {
			before := len(a.Requests())
			chunk, _ := s.read(t.Context(), interfaces, standard{}, place{})
			asked = append(asked, len(a.Requests())-before)
			if rows := chunk.GetSnmpInterfaces().Interfaces; !chunk.Header.Complete || len(rows) != 210 || rows[209].GetIfName() != "Gi0/210" {
				t.Fatalf("it reads %d ports: %v", len(rows), chunk.Header)
			}
			time.Sleep(15 * time.Minute)
		}
		if asked[4] > asked[0] || s.limits.repetitions != DefaultMaxRepetitions {
			t.Errorf("the readings took %v questions, and now it's asked for %d rows at once", asked, s.limits.repetitions)
		}
	})
}

const marker = "hunter2-do-not-print"

// However a device is printed, and whatever goes wrong with it, its credentials stay hidden.
func TestSecretsStayHidden(t *testing.T) {
	t.Parallel()
	devices := []Device{testDevice(), overV3(testDevice())}
	devices[0].Credentials.Community = NewSecret(marker)
	devices[0].VRFs = []VRF{{Name: "guest", Community: NewSecret(marker)}}
	devices[1].Credentials.User.AuthPassphrase = NewSecret(marker)
	devices[1].Credentials.User.PrivPassphrase = NewSecret(marker)
	check := func(what, s string) {
		t.Helper()
		if strings.Contains(s, marker) || strings.Contains(s, fmt.Sprintf("%x", marker)) {
			t.Errorf("%s shows the secret: %s", what, s)
		}
	}
	for _, d := range devices {
		type wrapped struct{ hidden Device }
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			for _, v := range []any{d, &d, d.Credentials, d.Credentials.User, d.Credentials.Community, wrapped{d}, &wrapped{d}, []Device{d}} {
				check(verb, fmt.Sprintf(verb, v))
			}
		}
		j, err := json.Marshal(d.Credentials)
		if err != nil {
			t.Fatal(err)
		}
		check("JSON", string(j))
		var log strings.Builder
		slog.New(slog.NewTextHandler(&log, nil)).Info("a device", "device", d, "community", d.Credentials.Community)
		slog.New(slog.NewJSONHandler(&log, nil)).Info("a device", "device", d, "user", d.Credentials.User)
		check("a log", log.String())

		d.Credentials.User = nil
		d.Credentials.Community = NewSecret("")
		if err := d.validate(); err == nil {
			t.Error("a device without credentials is fine")
		}
	}
	for i, fault := range []snmptest.Fault{
		snmptest.Silence(), snmptest.Garbled(), snmptest.ErrorUnder("1.3", snmptest.GenErr), snmptest.TooBigOver(0), snmptest.SilentAfter(3),
	} {
		for _, d := range devices {
			synctest.Test(t, func(t *testing.T) {
				_, u := testUser()
				u.AuthPassphrase, u.PrivPassphrase = marker, marker
				a := snmptest.New(t, snmptest.Options{Community: marker, Users: []snmptest.User{u}, Contexts: recorded(t, "router")})
				a.SetFaults(fault)
				for m := range collectors {
					err := open(t, d, a).collect(t.Context(), m, standard{}, func(c *envelopev1.SnapshotChunk) { check(fmt.Sprint("fault ", i), c.String()) })
					check("an error", fmt.Sprintf("%v %+v", err, err))
				}
			})
		}
	}
}

func TestCredentials(t *testing.T) {
	t.Parallel()
	u, _ := testUser()
	change := func(f func(*User)) Credentials {
		c := u
		f(&c)
		return Credentials{User: &c}
	}
	for name, test := range map[string]struct {
		is Credentials
		ok bool
	}{
		"community":       {Credentials{Community: NewSecret("x")}, true},
		"user":            {Credentials{User: &u}, true},
		"not encrypted":   {change(func(u *User) { u.Priv, u.PrivPassphrase = PrivNone, Secret{} }), true},
		"neither":         {Credentials{}, false},
		"both":            {Credentials{Community: NewSecret("x"), User: &u}, false},
		"no name":         {change(func(u *User) { u.Name = "" }), false},
		"no protocol":     {change(func(u *User) { u.Auth = 0 }), false},
		"short":           {change(func(u *User) { u.AuthPassphrase = NewSecret("1234567") }), false},
		"short privacy":   {change(func(u *User) { u.PrivPassphrase = NewSecret("1234567") }), false},
		"unknown privacy": {change(func(u *User) { u.Priv = 99 }), false},
	} {
		if err := test.is.validate(); (err == nil) != test.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Nothing in Panoptes changes a device. The simulated agent fails a test that tries, and here
// the source is checked for it: the library can SET, and nothing may call it.
func TestReadOnly(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	forbidden := regexp.MustCompile(`SetRequest|InformRequest|SendTrap|client\.Set\(`)
	users := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if found := forbidden.FindString(string(raw)); found != "" {
			t.Errorf("%s has %s", f, found)
		}
		if strings.Contains(string(raw), "gosnmp.GoSNMP{") {
			users++
		}
	}
	if users != 1 {
		t.Errorf("%d files make clients, and only the session should", users)
	}
}

func TestSnapshotHeader(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := testAgent(t, recorded(t, "router"))
		s := open(t, testDevice(), a)
		first, _ := s.read(t.Context(), systemInfo, standard{}, place{})
		second, _ := s.read(t.Context(), systemInfo, standard{}, place{})
		h := first.Header
		if h.SnapshotId == "" || h.SnapshotId == second.Header.SnapshotId || first.ChunkCount != 1 || h.Method != systemInfo {
			t.Errorf("got %v", first)
		}
		want := &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: "device-1"}}}
		if !proto.Equal(h.Target, want) {
			t.Errorf("the target is %v", h.Target)
		}
	})
}

func TestSnapshotErrorHidesTheUnknown(t *testing.T) {
	t.Parallel()
	if got := snapshotError(errors.New(marker)); strings.Contains(got.Message, marker) {
		t.Errorf("got %v", got)
	}
}
