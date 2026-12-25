package snmp

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

var stateNames = map[CheckState]string{CheckOK: "ok", CheckEmpty: "empty", CheckMissing: "missing", CheckFailed: "failed", CheckSkipped: "skipped"}

func checks(r TestReport) []string {
	var out []string
	for _, c := range r.Checks {
		out = append(out, strings.TrimSuffix(fmt.Sprintf("%s %s %s", short(c.Method), stateNames[c.State], c.VRF), " "))
	}
	return out
}

func TestDeviceTest(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		recorded string
		device   func(*Device)
		serve    func(*bench)
		profile  Profile
		want     []string
		failure  envelopev1.SnapshotErrorCode
		message  string        // a part of the failure's, or of some check's
		atMost   time.Duration // that it takes
	}{
		"switch": {
			recorded: "access-switch", profile: ProfileStandard,
			want: []string{"interfaces ok", "addresses missing", "lldp ok", "fdb ok", "neighbors missing"}, message: "That's normal for a switch that doesn't route.",
		},
		"router": {
			recorded: "router", profile: ProfileStandard,
			want: []string{"interfaces ok", "addresses ok", "lldp missing", "fdb missing", "neighbors ok"}, message: "That's normal for a router.",
		},
		"cisco": {
			recorded: "cisco-switch", profile: ProfileCiscoIOS, device: func(d *Device) { d.VRFs = []VRF{{Name: "guest"}, {Name: "lab"}} },
			want:    []string{"interfaces ok", "addresses ok", "lldp missing", "cdp ok", "fdb ok", "neighbors ok", "neighbors ok guest", "neighbors failed lab"},
			message: "Check its name", atMost: 6 * time.Second,
		},
		"cisco, and a user without the contexts": {
			recorded: "cisco-switch", profile: ProfileCiscoIOS, device: func(d *Device) { *d = overV3(*d) },
			serve: func(b *bench) {
				views := recorded(b.t, "cisco-switch")
				b.agents["device"] = testAgent(b.t, map[string]*snmptest.View{"": views[""]})
			},
			want:    []string{"interfaces ok", "addresses ok", "lldp missing", "cdp ok", "fdb failed", "neighbors ok"},
			message: "context vlan- match prefix",
		},
		"stack": {
			recorded: "exos-old", profile: ProfileExtremeEXOS, device: func(d *Device) { d.Off = []envelopev1.Method{neighbors, addrs} },
			want: []string{"interfaces ok", "lldp missing", "edp skipped", "fdb ok"}, message: "update the switch to 32.7.3 or newer",
		},
		"a part of it": {
			recorded: "access-switch", profile: ProfileStandard,
			serve: func(b *bench) {
				v := recorded(b.t, "access-switch")[""]
				b.agents["device"] = testAgent(b.t, map[string]*snmptest.View{"": v.Delete("1.3.6.1.2.1.2").Delete("1.3.6.1.2.1.31").Delete(dot1qTpFdbTable.entry.String()).Delete(lldpRemTable.entry.String())})
			},
			want: []string{"interfaces missing", "addresses missing", "lldp empty", "fdb empty", "neighbors missing"}, message: "check its SNMP view",
		},
		"off": {
			recorded: "access-switch", serve: func(b *bench) { b.agents["device"].SetFaults(snmptest.Silence()) },
			failure: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, message: "it's off, something blocks the way, or the credentials are wrong", atMost: 6 * time.Second,
		},
		"wrong passphrase": {
			recorded: "access-switch", device: func(d *Device) {
				*d = overV3(*d)
				d.Credentials.User.AuthPassphrase = NewSecret(marker)
			},
			failure: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, message: "authentication protocol or passphrase",
		},
		"no guard": {
			recorded: "access-switch", serve: func(b *bench) { b.setGuard(errors.New("it's stale")) },
			failure: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_GUARD, message: "it's stale",
		},
		"slow": {
			recorded: "access-switch", serve: func(b *bench) { b.agents["device"].SetFaults(snmptest.Slow(1900 * time.Millisecond)) }, profile: ProfileStandard,
			want: []string{"interfaces ok", "addresses ok", "lldp ok", "fdb ok", "neighbors skipped"}, message: "because the device is slow", atMost: 20 * time.Second,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := newBench(t, 0)
				d := b.add("device", test.recorded)
				if test.device != nil {
					test.device(&d)
				}
				if test.serve != nil {
					test.serve(b)
				}
				// Only the test is of interest here, and not what the poller does by itself.
				p := &polled{poller: b.Poller, device: d, turn: make(chan struct{}, 1)}
				ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
				defer cancel()
				started := time.Now()
				report := p.test(ctx)
				if took := time.Since(started); took > test.atMost {
					t.Errorf("it took %v", took)
				}
				if code := report.Failure.GetCode(); code != test.failure || report.Profile != test.profile {
					t.Fatalf("failure %v, profile %q", report.Failure, report.Profile)
				}
				all := report.Failure.GetMessage()
				for _, c := range report.Checks {
					all += "\n" + c.Message
				}
				if !strings.Contains(all, test.message) || strings.Contains(all, marker) {
					t.Errorf("it says %s", all)
				}
				if name != "slow" {
					same(t, checks(report), test.want...)
				} else if last := report.Checks[len(report.Checks)-1]; last.State != CheckSkipped {
					t.Errorf("the last check is %+v", last)
				}
			})
		})
	}
}

// A test and a run share the device, which gets one question at a time all the same.
func TestDeviceTestTakesTurns(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		b.sharing = true
		d := b.add("device", "access-switch")
		const slow = 100 * time.Millisecond
		var mu sync.Mutex
		var last time.Time
		b.agents["device"].SetFaults(snmptest.Slow(slow), func(snmptest.Request, *snmptest.Reply) {
			mu.Lock()
			defer mu.Unlock()
			if now := time.Now(); now.Sub(last) < slow {
				t.Errorf("a question came %v after the one before", now.Sub(last))
			}
			last = time.Now()
		})
		b.apply(1, d)
		time.Sleep(time.Second)
		report, err := b.Test(t.Context(), "device")
		if err != nil || report.Failure != nil || len(report.Checks) != 5 {
			t.Errorf("got %+v, %v", report, err)
		}
		time.Sleep(time.Minute)
		if h := b.health("device"); len(h.Methods) != 6 || h.Failure != nil {
			t.Errorf("health %+v", h)
		}
	})
}

func TestDeviceTestOnThePoller(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		b.sharing = true
		d, left := b.add("device", "access-switch"), b.add("left alone", "access-switch")
		left.Address = netip.MustParseAddrPort("198.51.100.7:161")
		b.agents["device"].SetFaults(snmptest.Silence())
		err := b.Apply(Config{Devices: []Device{d, left}, Exclude: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.Test(t.Context(), "other"); !errors.Is(err, ErrNoDevice) {
			t.Errorf("an unknown device: %v", err)
		}
		if _, err := b.Test(t.Context(), "left alone"); !errors.Is(err, ErrExcluded) || len(b.agents["left alone"].Requests()) != 0 {
			t.Errorf("an excluded device: %v", err)
		}

		// Once a test finds the device again, the poller needn't wait any longer.
		time.Sleep(20 * time.Minute)
		b.taken()
		b.agents["device"].SetFaults()
		if report, err := b.Test(t.Context(), "device"); err != nil || report.Failure != nil {
			t.Fatalf("got %+v, %v", report, err)
		}
		settle()
		if got := b.runs(b.taken(), "device"); len(got) != 6 || got[0] != "20m0s system" {
			t.Errorf("then it ran %v", got)
		}
	})
}
