package snmp

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// agentsEngine is the engine of all simulated agents that aren't told another one.
var agentsEngine = []byte("\x80\x00\x7e\xd9\x04snmptest")

// counted returns how often each method has run, and the codes of what went wrong.
func counted(results []Result) (runs map[string]int, codes []envelopev1.SnapshotErrorCode) {
	runs = map[string]int{}
	for _, r := range results {
		h := r.Snapshot.GetHeader()
		runs[short(h.GetMethod())]++
		if !h.GetComplete() {
			codes = append(codes, h.GetErrors()[0].GetCode())
		}
	}
	return runs, codes
}

// A first look reads what says which device it is, once, and nothing else, however long it stays in the config and
// whoever asks for more.
func TestAFirstLookIsOne(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 1)
		d := overV3(b.add("try-1", "cisco-switch"))
		d.FirstLook, d.EngineID = true, agentsEngine
		b.apply(1, d)
		time.Sleep(3 * 24 * time.Hour)
		if n, _, err := b.PollNow("try-1"); n != 0 || err != nil {
			t.Errorf("somebody who asks gets %d more readings: %v", n, err)
		}
		time.Sleep(time.Hour)
		runs, codes := counted(b.taken())
		// The second one of the system has what it's made of, which takes the interfaces first.
		if runs["system"] != 2 || runs["interfaces"] != 1 || runs["addresses"] == 0 || runs["fdb"]+runs["lldp"]+runs["cdp"]+runs["neighbors"] != 0 || len(codes) > 0 {
			t.Errorf("the runs were %v, with the errors %v", runs, codes)
		}
	})
}

// What turns down the login, or is another engine, is asked once. What doesn't answer is asked a few times.
func TestAFirstLookGivesUp(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		change func(*Device)
		silent bool
		code   envelopev1.SnapshotErrorCode
		tries  int
	}{
		"another passphrase": {func(d *Device) {
			u := *d.Credentials.User
			u.AuthPassphrase = NewSecret("another auth passphrase")
			d.Credentials.User = &u
		}, false, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, 1},
		"another engine": {func(d *Device) { d.EngineID = []byte("\x80\x00\x7e\xd9\x04other") }, false, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE, 1},
		"nobody":         {func(*Device) {}, true, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, firstLookTries},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := newBench(t, 1)
				d := overV3(b.add("try-1", "cisco-switch"))
				d.FirstLook, d.EngineID = true, agentsEngine
				test.change(&d)
				if test.silent {
					b.agents["try-1"].SetFaults(func(_ snmptest.Request, r *snmptest.Reply) { r.Silent = true })
				}
				b.apply(1, d)
				time.Sleep(3 * 24 * time.Hour)
				runs, codes := counted(b.taken())
				if len(codes) != test.tries || runs["system"] != test.tries { // the server counts these, and ends a silent one after the third: see eyeAsks in internal/api
					t.Fatalf("it was tried %d times, want %d: %v", len(codes), test.tries, codes)
				}
				for _, c := range codes {
					if c != test.code {
						t.Errorf("it went wrong with %v, want %v", c, test.code)
					}
				}
			})
		})
	}
}

// Nobody knows whether something that's looked at for the first time takes the login, and each message can count as a wrong one there.
// So it gets one in each round. If only the answer got lost, the next round is a minute later, and then it's read as any other.
func TestAFirstLookSendsLittle(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		look := func(prepare func(a *snmptest.Agent)) (*bench, *snmptest.Agent) {
			b := newBench(t, 1)
			d := overV3(b.add("try-1", "cisco-switch"))
			d.FirstLook, d.EngineID = true, agentsEngine
			prepare(b.agents["try-1"])
			b.apply(1, d)
			return b, b.agents["try-1"]
		}
		_, other := testUser()
		other.AuthPassphrase = "another auth passphrase"
		b, a := look(func(a *snmptest.Agent) { a.SetLogin("", true, other) })
		time.Sleep(3 * 24 * time.Hour)
		if n := len(a.Wrong()); n != firstLookTries {
			t.Errorf("something that's silent about a wrong login got %d messages with it, want %d", n, firstLookTries)
		}
		b.Stop()

		lost := false
		b, _ = look(func(a *snmptest.Agent) {
			a.SetFaults(func(req snmptest.Request, r *snmptest.Reply) {
				r.Silent, lost = !lost && req.User != "", lost || req.User != ""
			})
		})
		time.Sleep(3 * time.Minute)
		if runs, _ := counted(b.taken()); !lost || runs["interfaces"] != 1 {
			t.Errorf("one answer got lost, and three minutes later, the runs are %v", runs)
		}
	})
}

// While the host's guard is down, nothing is sent, so that isn't a try.
func TestAFirstLookWaitsForTheGuard(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 1)
		d := overV3(b.add("try-1", "cisco-switch"))
		d.FirstLook, d.EngineID = true, agentsEngine
		b.setGuard(errors.New("no rules"))
		b.apply(1, d)
		time.Sleep(time.Hour)
		b.taken()
		b.setGuard(nil)
		time.Sleep(time.Hour)
		if runs, _ := counted(b.taken()); runs["interfaces"] != 1 {
			t.Errorf("once the guard is back, the runs were %v", runs)
		}
	})
}

// What a device is made of is asked right after its interfaces. Of that, only its chassis say which one it is: a stack can
// have hundreds of modules, and reading them all takes longer than a first look has. The address of its bridge is read too,
// because some switches have no others.
func TestAFirstLookAsksForTheChassis(t *testing.T) {
	t.Parallel()
	const class, serial, descr = ".5", ".11", ".2"
	for _, first := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			b := newBench(t, 1)
			d := overV3(b.add("try-1", "cisco-switch"))
			views := recorded(t, "cisco-switch")
			view := views[""]
			tree := "1.3.6.1.2.1.47.1.1.1.1"
			view.Set("1.3.6.1.2.1.17.1.1.0", snmptest.Bytes(0, 0, 0x5e, 0, 0x10, 0x20))
			for i, c := range map[int]int{7001: 3, 7002: 9} {
				at := "." + strconv.Itoa(i)
				view.Set(tree+class+at, snmptest.Int(int64(c))).Set(tree+serial+at, snmptest.Str("SN"+strconv.Itoa(i))).Set(tree+descr+at, snmptest.Str("made up")).Set(tree+".4"+at, snmptest.Int(0))
			}
			b.agents["try-1"].SetViews(views)
			d.FirstLook, d.EngineID = first, agentsEngine
			b.apply(1, d)
			time.Sleep(map[bool]time.Duration{true: 30 * time.Second, false: time.Hour}[first])
			found := map[string]bool{}
			base, others := "", 0
			for _, r := range b.taken() {
				for _, u := range r.Snapshot.GetSnmpSystem().GetUnits() {
					found[u.GetSerialNumber()] = true
				}
				x := r.Snapshot.GetSnmpInterfaces()
				others += len(x.GetVlans()) + len(x.GetBridgePorts()) + len(x.GetStack()) + len(x.GetLagMembers())
				base += fmt.Sprintf("%x", r.Snapshot.GetSnmpInterfaces().GetBaseMac())
			}
			if !found["SN7001"] || found["SN7002"] == first {
				t.Errorf("a first look is %v, and it has read %v", first, found)
			}
			if (others == 0) != first {
				t.Errorf("a first look is %v, and it has read %d rows that don't say which device it is", first, others)
			}
			if !strings.HasPrefix(base, "00005e001020") {
				t.Errorf("the address of its bridge is %q", base)
			}
		})
	}
}
