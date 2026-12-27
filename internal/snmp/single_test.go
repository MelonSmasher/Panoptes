package snmp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/singlemib"
	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// TestSingleObjectSpecsMatchSharedSingleMIB guarantees the eye derives every OID, width, column
// name, and value kind directly from internal/singlemib.Objects().
func TestSingleObjectSpecsMatchSharedSingleMIB(t *testing.T) {
	t.Parallel()
	for _, kind := range []enrollv1.SingleDevice_Kind{
		enrollv1.SingleDevice_KIND_PRINTER,
		enrollv1.SingleDevice_KIND_UPS,
		enrollv1.SingleDevice_KIND_STORAGE,
	} {
		specs := singleSpecsFor(kind)
		byName := map[string]singleObjectSpec{}
		for _, s := range specs {
			byName[s.name] = s
		}
		wantCount := 0
		for _, obj := range singlemib.Objects() {
			if obj.Kind != kind {
				continue
			}
			wantCount++
			spec, ok := byName[obj.Name]
			if !ok {
				t.Fatalf("kind %v: missing spec for %q", kind, obj.Name)
			}
			if spec.width != obj.Width {
				t.Errorf("%s: width=%d, want %d", obj.Name, spec.width, obj.Width)
			}
			if len(spec.columns) != len(obj.Columns) {
				t.Errorf("%s: %d columns, want %d", obj.Name, len(spec.columns), len(obj.Columns))
			}
			for _, c := range spec.columns {
				wantCol, ok := obj.Columns[c.name]
				if !ok {
					t.Errorf("%s: unexpected column %q", obj.Name, c.name)
					continue
				}
				if c.kind != wantCol.Kind {
					t.Errorf("%s.%s: kind=%d, want %d", obj.Name, c.name, c.kind, wantCol.Kind)
				}
				if c.oid.String() != wantCol.OID {
					t.Errorf("%s.%s: oid=%q, want %q", obj.Name, c.name, c.oid.String(), wantCol.OID)
				}
			}
		}
		if len(specs) != wantCount {
			t.Errorf("kind %v: %d specs, want %d", kind, len(specs), wantCount)
		}
	}
}

func testSingleTarget(deviceID, gen string, ip string) *envelopev1.SingleTarget {
	return &envelopev1.SingleTarget{
		DeviceId:           deviceID,
		AddressSpaceId:     "lan",
		Ip:                 netip.MustParseAddr(ip).AsSlice(),
		Port:               DefaultPort,
		ApprovalGeneration: gen,
	}
}

func testSingleDeviceV3(deviceID, gen string, kind enrollv1.SingleDevice_Kind, engine []byte) SingleDevice {
	return SingleDevice{
		Target:  testSingleTarget(deviceID, gen, "192.0.2.50"),
		Kind:    kind,
		Address: netip.MustParseAddrPort("192.0.2.50:161"),
		Credentials: Credentials{User: &User{
			Name:           "single-ro",
			Auth:           AuthSHA256,
			AuthPassphrase: NewSecret("auth-secret-never-logged"),
			Priv:           PrivAES128,
			PrivPassphrase: NewSecret("priv-secret-never-logged"),
		}},
		EngineID: engine,
		Interval: singleIntervalUPS,
		Timeout:  200 * time.Millisecond,
	}
}

func testSingleAgentV3(t *testing.T, v *snmptest.View, engine []byte) *snmptest.Agent {
	t.Helper()
	return snmptest.New(t, snmptest.Options{
		EngineID: engine,
		Users: []snmptest.User{{
			Name: "single-ro", Auth: snmptest.SHA256, AuthPassphrase: "auth-secret-never-logged",
			Priv: snmptest.AES128, PrivPassphrase: "priv-secret-never-logged",
		}},
		Contexts: map[string]*snmptest.View{"": v},
	})
}

func TestSingleReadsPrinterUPSStorage(t *testing.T) {
	t.Parallel()
	engine := []byte{0x80, 0x00, 0x13, 0x70, 0x01, 0x02, 0x03, 0x04}

	t.Run("printer with negative level and colorant", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().
				Set("1.3.6.1.2.1.25.1.1.0", snmptest.Ticks(8640000)).
				Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(8640000))
			v.Row("1.3.6.1.2.1.43.11.1.1", "1.1", snmptest.Columns{
				2: snmptest.Int(1), 3: snmptest.Int(1), 4: snmptest.Int(3), 5: snmptest.Int(3),
				6: snmptest.Str("Toner"), 7: snmptest.Int(19), 8: snmptest.Int(100), 9: snmptest.Int(-3), // -3 = "Some left"
			})
			v.Row("1.3.6.1.2.1.43.12.1.1", "1.1", snmptest.Columns{2: snmptest.Int(1), 4: snmptest.Str("black")})
			v.Row("1.3.6.1.2.1.43.10.2.1", "1.1", snmptest.Columns{3: snmptest.Int(7), 4: snmptest.Counter(48210)})
			v.Row("1.3.6.1.2.1.43.5.1.1", "1", snmptest.Columns{17: snmptest.Str("SN-PRINTER-1")})

			ag := testSingleAgentV3(t, v, engine)
			d := testSingleDeviceV3("dev-printer", "gen-p1", enrollv1.SingleDevice_KIND_PRINTER, nil)
			rep, err := TestSingle(t.Context(), SingleTestOptions{Device: d, Guard: noGuard, dial: dialAgent(ag)})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Failure != nil {
				t.Fatalf("unexpected failure: %v", rep.Failure)
			}
			if !bytes.Equal(rep.Engine.GetId(), engine) {
				t.Fatalf("engine = %x, want %x", rep.Engine.GetId(), engine)
			}
			foundNeg := false
			for _, g := range rep.Groups {
				if g.GetMibObject() == "prtMarkerSuppliesTable" {
					if !g.GetComplete() {
						t.Fatalf("supplies group incomplete")
					}
					for _, c := range g.GetCells() {
						if c.GetColumn() == "prtMarkerSuppliesLevel" && c.GetNumber() == -3 {
							foundNeg = true
						}
					}
				}
			}
			if !foundNeg {
				t.Errorf("negative prtMarkerSuppliesLevel (-3) was not preserved")
			}
		})
	})

	t.Run("ups scalars", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().
				Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(360000)).
				Set("1.3.6.1.2.1.33.1.4.1.0", snmptest.Int(5)).
				Set("1.3.6.1.2.1.33.1.2.1.0", snmptest.Int(2)).
				Set("1.3.6.1.2.1.33.1.2.2.0", snmptest.Int(720)).
				Set("1.3.6.1.2.1.33.1.2.3.0", snmptest.Int(34)).
				Set("1.3.6.1.2.1.33.1.2.4.0", snmptest.Int(85))
			ag := testSingleAgentV3(t, v, engine)
			d := testSingleDeviceV3("dev-ups", "gen-u1", enrollv1.SingleDevice_KIND_UPS, nil)
			rep, err := TestSingle(t.Context(), SingleTestOptions{Device: d, Guard: noGuard, dial: dialAgent(ag)})
			if err != nil || rep.Failure != nil {
				t.Fatalf("ups test: err=%v failure=%v", err, rep.Failure)
			}
			byObj := map[string]*envelopev1.Group{}
			for _, g := range rep.Groups {
				byObj[g.GetMibObject()] = g
			}
			if got := byObj["upsOutputSource"].GetCells()[0].GetNumber(); got != 5 {
				t.Errorf("upsOutputSource = %d, want 5", got)
			}
			if got := byObj["upsEstimatedMinutesRemaining"].GetCells()[0].GetNumber(); got != 34 {
				t.Errorf("upsEstimatedMinutesRemaining = %d, want 34", got)
			}
		})
	})

	t.Run("storage with OID type, and 256 rows of more", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000))
			for i := 1; i <= 260; i++ {
				v.Row("1.3.6.1.2.1.25.2.3.1", fmt.Sprint(i), snmptest.Columns{
					1: snmptest.Int(int64(i)),
					2: snmptest.OID("1.3.6.1.2.1.25.2.1.4"),
					3: snmptest.Str(fmt.Sprintf("/vol/%d", i)),
					4: snmptest.Int(4096),
					5: snmptest.Int(1000000),
					6: snmptest.Int(500000),
				})
			}
			ag := testSingleAgentV3(t, v, engine)
			d := testSingleDeviceV3("dev-nas", "gen-s1", enrollv1.SingleDevice_KIND_STORAGE, nil)
			rep, err := TestSingle(t.Context(), SingleTestOptions{Device: d, Guard: noGuard, dial: dialAgent(ag)})
			if err != nil {
				t.Fatal(err)
			}
			for _, g := range rep.Groups {
				if g.GetMibObject() == "hrStorageTable" && (!g.GetComplete() || len(g.GetCells()) != 256*6) {
					t.Errorf("260 disks: complete %t, with %d cells, want 256 disks", g.GetComplete(), len(g.GetCells()))
				}
			}
		})
	})
}

func TestSingleSequencePersistedBeforeReadAndStopsOnRollback(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "single-seq.json")
	engine := []byte{0x80, 0x00, 0x13, 0x70, 0x09, 0x08, 0x07, 0x06}

	synctest.Test(t, func(t *testing.T) {
		v := snmptest.NewView().
			Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000)).
			Set("1.3.6.1.2.1.33.1.4.1.0", snmptest.Int(3))
		ag := testSingleAgentV3(t, v, engine)

		// Verify that the disk says that this number can have been used, BEFORE the first SNMP packet arrives!
		var sawSeqOnWire uint64
		var once sync.Once
		ag.SetFaults(func(_ snmptest.Request, _ *snmptest.Reply) {
			once.Do(func() {
				raw, err := os.ReadFile(stateFile)
				if err == nil {
					var m map[string]uint64
					if json.Unmarshal(raw, &m) == nil {
						sawSeqOnWire = m["gen-1"]
					}
				}
			})
		})

		var mu sync.Mutex
		var seqs []uint64
		got := make(chan uint64, 10)
		poller, err := NewSinglePoller(SingleOptions{
			Guard:     noGuard,
			StateFile: stateFile,
			noStagger: true,
			Report: func(r Result) {
				s := r.Snapshot.GetSingle().GetSequence()
				mu.Lock()
				seqs = append(seqs, s)
				mu.Unlock()
				got <- s
			},
			dial: dialAgent(ag),
		})
		if err != nil {
			t.Fatal(err)
		}
		d := testSingleDeviceV3("dev-1", "gen-1", enrollv1.SingleDevice_KIND_UPS, nil)
		if err := poller.Apply(SingleConfig{Version: 1, Devices: []SingleDevice{d}}); err != nil {
			t.Fatal(err)
		}
		if s1 := <-got; s1 < 1 {
			t.Fatalf("first seq = %d, want >= 1", s1)
		} else {
			if sawSeqOnWire < s1 {
				t.Errorf("sequence on disk before first SNMP packet = %d, want %d or more", sawSeqOnWire, s1)
			}
			if s2 := <-got; s2 <= s1 {
				t.Fatalf("second seq = %d <= first %d", s2, s1)
			} else {
				poller.Stop()

				// Restart poller with same stateFile -> continues strictly above s2.
				poller2, err := NewSinglePoller(SingleOptions{
					Guard:     noGuard,
					StateFile: stateFile,
					noStagger: true,
					Report:    func(r Result) { got <- r.Snapshot.GetSingle().GetSequence() },
					dial:      dialAgent(ag),
				})
				if err != nil {
					t.Fatal(err)
				}
				if err := poller2.Apply(SingleConfig{Version: 1, Devices: []SingleDevice{d}}); err != nil {
					t.Fatal(err)
				}
				if s3 := <-got; s3 <= s2 {
					t.Fatalf("after restart seq = %d <= %d", s3, s2)
				}
				poller2.Stop()
			}
		}
	})
}

func TestSingleEngineConflictAndV2COnlyMacAndNoSecretLeak(t *testing.T) {
	t.Parallel()
	pinnedEngine := []byte{0x80, 0x00, 0x13, 0x70, 0x01, 0x01, 0x01, 0x01}
	otherEngine := []byte{0x80, 0x00, 0x13, 0x70, 0x02, 0x02, 0x02, 0x02}

	t.Run("v3 conflicting engine backs off, never leaks credentials or sets SnmpEngine, and recovers", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000))
			agReal := testSingleAgentV3(t, v, pinnedEngine)
			agSpoof := testSingleAgentV3(t, v, otherEngine)
			var mu sync.Mutex
			spoof := true
			dialSwitch := func(Device) (net.Conn, error) {
				mu.Lock()
				on := spoof
				mu.Unlock()
				if on {
					return agSpoof.Dial(), nil
				}
				return agReal.Dial(), nil
			}
			d := testSingleDeviceV3("dev-v3", "gen-eng", enrollv1.SingleDevice_KIND_UPS, pinnedEngine)

			got := make(chan Result, 4)
			poller, err := NewSinglePoller(SingleOptions{
				Guard:     noGuard,
				noStagger: true,
				Report:    func(r Result) { got <- r },
				dial:      dialSwitch,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer poller.Stop()
			if err := poller.Apply(SingleConfig{Version: 1, Devices: []SingleDevice{d}}); err != nil {
				t.Fatal(err)
			}
			res := <-got
			h := res.Snapshot.GetHeader()
			if h.GetSnmpEngine() != nil {
				t.Errorf("unverified conflicting engine must not populate Header.SnmpEngine: %v", h.GetSnmpEngine())
			}
			if len(h.GetErrors()) == 0 || h.GetErrors()[0].GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE {
				t.Fatalf("expected OTHER_DEVICE error, got %v", h.GetErrors())
			}
			if strings.Contains(h.String(), "auth-secret-never-logged") || strings.Contains(h.String(), "priv-secret-never-logged") {
				t.Errorf("secret leaked into snapshot header: %s", h.String())
			}
			// Must back off for ~5m rather than hammering.
			reqs := len(agSpoof.Requests())
			time.Sleep(4 * time.Minute)
			synctest.Wait()
			if len(agSpoof.Requests()) != reqs {
				t.Errorf("poller retried too early after engine conflict (%d extra requests)", len(agSpoof.Requests())-reqs)
			}
			// Once spoofing ends, the pinned v3 device recovers on the next backed-off retry!
			mu.Lock()
			spoof = false
			mu.Unlock()
			select {
			case rec := <-got:
				if !rec.Snapshot.GetHeader().GetComplete() {
					t.Errorf("pinned v3 failed to recover after spoofing stopped: %v", rec.Snapshot.GetHeader().GetErrors())
				}
			case <-time.After(3 * time.Minute):
				t.Fatalf("pinned v3 remained permanently halted after one forged engine reply")
			}
		})
	})

	t.Run("v3 auth failure reports AUTH and no SnmpEngine", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000))
			ag := snmptest.New(t, snmptest.Options{
				EngineID: pinnedEngine,
				Users: []snmptest.User{{
					Name: "single-ro", Auth: snmptest.SHA256, AuthPassphrase: "different-passphrase",
					Priv: snmptest.AES128, PrivPassphrase: "different-privpass",
				}},
				Contexts: map[string]*snmptest.View{"": v},
			})
			d := testSingleDeviceV3("dev-auth", "gen-auth", enrollv1.SingleDevice_KIND_UPS, nil)
			rep, err := TestSingle(t.Context(), SingleTestOptions{Device: d, Guard: noGuard, dial: dialAgent(ag)})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Engine != nil {
				t.Errorf("auth failure must never populate Engine: %v", rep.Engine)
			}
			if rep.Failure == nil || rep.Failure.GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH {
				t.Fatalf("expected AUTH failure, got %v", rep.Failure)
			}
			if strings.Contains(rep.Failure.GetMessage(), "auth-secret-never-logged") {
				t.Errorf("secret leaked into failure message: %q", rep.Failure.GetMessage())
			}
		})
	})

	t.Run("v2c OnlyMac mismatch sends zero SNMP packets", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000))
			ag := snmptest.New(t, snmptest.Options{Community: "v2c-secret-community", Contexts: map[string]*snmptest.View{"": v}})
			wantMAC := net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x10}
			wrongMAC := net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x99}
			d := SingleDevice{
				Target:      testSingleTarget("dev-v2c", "gen-v2c", "192.0.2.51"),
				Kind:        enrollv1.SingleDevice_KIND_UPS,
				Address:     netip.MustParseAddrPort("192.0.2.51:161"),
				Credentials: Credentials{Community: NewSecret("v2c-secret-community")},
				MAC:         wantMAC,
				Timeout:     200 * time.Millisecond,
			}
			rep, err := TestSingle(t.Context(), SingleTestOptions{
				Device: d,
				Guard:  noGuard,
				WhoHas: func(context.Context, netip.Addr) ([]net.HardwareAddr, error) {
					return []net.HardwareAddr{wrongMAC}, nil
				},
				dial: dialAgent(ag),
			})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Failure == nil || rep.Failure.GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE {
				t.Fatalf("expected OTHER_DEVICE on MAC mismatch, got %v", rep.Failure)
			}
			if len(ag.Requests()) != 0 {
				t.Errorf("sent %d SNMP packets despite OnlyMac mismatch", len(ag.Requests()))
			}
			if strings.Contains(rep.Failure.GetMessage(), "v2c-secret-community") {
				t.Errorf("community leaked in failure message")
			}
		})
	})

	t.Run("excluded address refuses TestSingle without sending packets", func(t *testing.T) {
		d := testSingleDeviceV3("dev-ex", "gen-ex", enrollv1.SingleDevice_KIND_UPS, nil)
		_, err := TestSingle(t.Context(), SingleTestOptions{
			Device:  d,
			Exclude: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
			Guard:   noGuard,
		})
		if !errors.Is(err, ErrExcluded) {
			t.Fatalf("expected ErrExcluded, got %v", err)
		}
	})
}

func TestSingleBackoffAndLoopStop(t *testing.T) {
	t.Parallel()
	engine := []byte{0x80, 0x00, 0x13, 0x70, 0x0a, 0x0b, 0x0c, 0x0d}

	t.Run("transport errors back off exponentially up to 1h", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000))
			ag := testSingleAgentV3(t, v, engine)
			ag.SetFaults(snmptest.Silence())

			var times []time.Time
			poller, err := NewSinglePoller(SingleOptions{
				Guard:     noGuard,
				noStagger: true,
				Report:    func(Result) { times = append(times, time.Now()) },
				dial:      dialAgent(ag),
			})
			if err != nil {
				t.Fatal(err)
			}
			d := testSingleDeviceV3("dev-down", "gen-down", enrollv1.SingleDevice_KIND_UPS, nil)
			if err := poller.Apply(SingleConfig{Version: 1, Devices: []SingleDevice{d}}); err != nil {
				t.Fatal(err)
			}
			time.Sleep(3 * time.Hour)
			synctest.Wait()
			poller.Stop()
			// Without backoff, a 1m UPS would attempt ~180 polls in 3h. With 1m,2m,4m,8m,16m,32m,60m,60m... it's <= 10!
			if len(times) < 5 || len(times) > 12 {
				t.Fatalf("expected 5..12 backed-off polls in 3h, got %d", len(times))
			}
			lastGap := times[len(times)-1].Sub(times[len(times)-2])
			if lastGap < 55*time.Minute || lastGap > 65*time.Minute {
				t.Errorf("expected steady backoff ~1h, got %v", lastGap)
			}
		})
	})

	t.Run("repeating OID loop stops cleanly and marks group incomplete", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000))
			v.Row("1.3.6.1.2.1.25.2.3.1", "1", snmptest.Columns{1: snmptest.Int(1), 2: snmptest.OID("1.3.6.1.2.1.25.2.1.4"), 3: snmptest.Str("/"), 4: snmptest.Int(4096), 5: snmptest.Int(100), 6: snmptest.Int(50)})
			ag := testSingleAgentV3(t, v, engine)
			// Return the exact same hrStorageIndex.1 OID on every GETBULK under hrStorageTable col 1.
			col1 := oid.MustParse("1.3.6.1.2.1.25.2.3.1.1")
			ag.SetFaults(func(req snmptest.Request, rep *snmptest.Reply) {
				if len(req.OIDs) == 1 && req.OIDs[0].HasPrefix(col1) {
					rep.Vars = []snmptest.Var{{OID: col1.Append(1), Value: snmptest.Int(1)}}
				}
			})
			d := testSingleDeviceV3("dev-loop", "gen-loop", enrollv1.SingleDevice_KIND_STORAGE, nil)
			rep, err := TestSingle(t.Context(), SingleTestOptions{Device: d, Guard: noGuard, dial: dialAgent(ag)})
			if err != nil {
				t.Fatal(err)
			}
			for _, g := range rep.Groups {
				if g.GetMibObject() == "hrStorageTable" && g.GetComplete() {
					t.Errorf("looping hrStorageTable must be marked incomplete")
				}
			}
		})
	})

	t.Run("first poll runs immediately while restarts stagger and PollNow wakes", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			stateFile := filepath.Join(t.TempDir(), "single.json")
			v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000))
			ag := testSingleAgentV3(t, v, engine)
			d := testSingleDeviceV3("dev-prt", "gen-stagger-1", enrollv1.SingleDevice_KIND_PRINTER, nil)

			var got []uint64
			p1, err := NewSinglePoller(SingleOptions{
				Guard:     noGuard,
				StateFile: stateFile,
				Report:    func(r Result) { got = append(got, r.Snapshot.GetSingle().GetSequence()) },
				dial:      dialAgent(ag),
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := p1.Apply(SingleConfig{Version: 1, Devices: []SingleDevice{d}}); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Second)
			synctest.Wait()
			p1.Stop()
			if len(got) != 1 {
				t.Fatalf("brand-new printer should poll immediately, got %v", got)
			}

			// Restart: generation is already seen, so stagger delays the poll until PollNow wakes it.
			var got2 []uint64
			p2, err := NewSinglePoller(SingleOptions{
				Guard:     noGuard,
				StateFile: stateFile,
				Report:    func(r Result) { got2 = append(got2, r.Snapshot.GetSingle().GetSequence()) },
				dial:      dialAgent(ag),
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := p2.Apply(SingleConfig{Version: 1, Devices: []SingleDevice{d}}); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Second)
			synctest.Wait()
			if len(got2) != 0 {
				t.Fatalf("restarted printer should stagger, got immediate %v", got2)
			}
			if started, _ := p2.PollNow(); started != 1 {
				t.Fatalf("PollNow() started = %d, want 1", started)
			}
			time.Sleep(time.Second)
			synctest.Wait()
			p2.Stop()
			if len(got2) != 1 || got2[0] <= got[0] {
				t.Fatalf("PollNow() after restart should go on counting after %v, got %v", got, got2)
			}
		})
	})
}

func TestSingleSequenceRecovery(t *testing.T) {
	t.Parallel()
	engine := []byte{0x80, 0x00, 0x13, 0x70, 0x55, 0x66, 0x77, 0x88}

	t.Run("short exclusion keeps sequence moving forward", func(t *testing.T) {
		dir := t.TempDir()
		stateFile := filepath.Join(dir, "single.json")
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().
				Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000)).
				Set("1.3.6.1.2.1.33.1.4.1.0", snmptest.Int(3))
			ag := testSingleAgentV3(t, v, engine)
			got := make(chan uint64, 10)
			poller, err := NewSinglePoller(SingleOptions{
				Guard:     noGuard,
				StateFile: stateFile,
				noStagger: true,
				Report:    func(r Result) { got <- r.Snapshot.GetSingle().GetSequence() },
				dial:      dialAgent(ag),
			})
			if err != nil {
				t.Fatal(err)
			}
			d := testSingleDeviceV3("dev-1", "gen-excl", enrollv1.SingleDevice_KIND_UPS, nil)
			if err := poller.Apply(SingleConfig{Version: 1, Devices: []SingleDevice{d}}); err != nil {
				t.Fatal(err)
			}
			s1 := <-got
			s2 := <-got
			if s2 <= s1 {
				t.Fatalf("s2=%d <= s1=%d", s2, s1)
			}
			// Briefly remove device (short exclusion omits it from config -> prune runs).
			if err := poller.Apply(SingleConfig{Version: 2}); err != nil {
				t.Fatal(err)
			}
			time.Sleep(5 * time.Second)
			// Re-add same approval generation after exclusion is removed.
			if err := poller.Apply(SingleConfig{Version: 3, Devices: []SingleDevice{d}}); err != nil {
				t.Fatal(err)
			}
			s3 := <-got
			poller.Stop()
			if s3 <= s2 {
				t.Errorf("after short exclusion seq restarted: s3=%d <= s2=%d", s3, s2)
			}
		})
	})

	t.Run("state file gone keeps sequence above previous", func(t *testing.T) {
		dir := t.TempDir()
		stateFile := filepath.Join(dir, "single.json")
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().
				Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000)).
				Set("1.3.6.1.2.1.33.1.4.1.0", snmptest.Int(3))
			ag := testSingleAgentV3(t, v, engine)
			got := make(chan uint64, 10)
			d := testSingleDeviceV3("dev-1", "gen-gone", enrollv1.SingleDevice_KIND_UPS, nil)

			p1, err := NewSinglePoller(SingleOptions{
				Guard: noGuard, StateFile: stateFile, noStagger: true,
				Report: func(r Result) { got <- r.Snapshot.GetSingle().GetSequence() },
				dial:   dialAgent(ag),
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := p1.Apply(SingleConfig{Version: 1, Devices: []SingleDevice{d}}); err != nil {
				t.Fatal(err)
			}
			s1 := <-got
			s2 := <-got
			p1.Stop()

			// Delete state file and restart after 2 seconds.
			if err := os.Remove(stateFile); err != nil {
				t.Fatal(err)
			}
			time.Sleep(2 * time.Second)
			p2, err := NewSinglePoller(SingleOptions{
				Guard: noGuard, StateFile: stateFile, noStagger: true,
				Report: func(r Result) { got <- r.Snapshot.GetSingle().GetSequence() },
				dial:   dialAgent(ag),
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := p2.Apply(SingleConfig{Version: 1, Devices: []SingleDevice{d}}); err != nil {
				t.Fatal(err)
			}
			s3 := <-got
			p2.Stop()
			if s3 <= s2 || s2 <= s1 {
				t.Errorf("after deleted state file seq did not advance: s1=%d s2=%d s3=%d", s1, s2, s3)
			}
		})
	})

	t.Run("state file restored from an old copy advances past live sequence", func(t *testing.T) {
		dir := t.TempDir()
		stateFile := filepath.Join(dir, "single.json")
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().
				Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000)).
				Set("1.3.6.1.2.1.33.1.4.1.0", snmptest.Int(3))
			ag := testSingleAgentV3(t, v, engine)
			got := make(chan uint64, 10)
			d := testSingleDeviceV3("dev-1", "gen-backup", enrollv1.SingleDevice_KIND_UPS, nil)

			p1, err := NewSinglePoller(SingleOptions{
				Guard: noGuard, StateFile: stateFile, noStagger: true,
				Report: func(r Result) { got <- r.Snapshot.GetSingle().GetSequence() },
				dial:   dialAgent(ag),
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := p1.Apply(SingleConfig{Version: 1, Devices: []SingleDevice{d}}); err != nil {
				t.Fatal(err)
			}
			<-got
			backup, err := os.ReadFile(stateFile)
			if err != nil {
				t.Fatal(err)
			}
			// Advance two more polls so live sequence is well ahead of backup.
			<-got
			sLive := <-got
			p1.Stop()

			// Restore old backup file and restart after 2 seconds.
			if err := os.WriteFile(stateFile, backup, 0o600); err != nil {
				t.Fatal(err)
			}
			time.Sleep(2 * time.Second)
			p2, err := NewSinglePoller(SingleOptions{
				Guard: noGuard, StateFile: stateFile, noStagger: true,
				Report: func(r Result) { got <- r.Snapshot.GetSingle().GetSequence() },
				dial:   dialAgent(ag),
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := p2.Apply(SingleConfig{Version: 1, Devices: []SingleDevice{d}}); err != nil {
				t.Fatal(err)
			}
			sAfter := <-got
			p2.Stop()
			if sAfter <= sLive {
				t.Errorf("after restoring old backup seq regressed: sAfter=%d <= sLive=%d", sAfter, sLive)
			}
		})
	})

	t.Run("full disk only stops reading once nothing is reserved, and it recovers without halting", func(t *testing.T) {
		dir := t.TempDir()
		stateFile := filepath.Join(dir, "single.json")
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().
				Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000)).
				Set("1.3.6.1.2.1.33.1.4.1.0", snmptest.Int(3))
			ag := testSingleAgentV3(t, v, engine)
			got := make(chan uint64, 100)
			d := testSingleDeviceV3("dev-1", "gen-disk", enrollv1.SingleDevice_KIND_UPS, nil)

			p, err := NewSinglePoller(SingleOptions{
				Guard: noGuard, StateFile: stateFile, noStagger: true,
				Report: func(r Result) { got <- r.Snapshot.GetSingle().GetSequence() },
				dial:   dialAgent(ag),
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := p.Apply(SingleConfig{Version: 1, Devices: []SingleDevice{d}}); err != nil {
				t.Fatal(err)
			}
			s1 := <-got

			// Make stateFile unwritable even as root by replacing it with a non-empty directory.
			if err := os.Remove(stateFile); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(stateFile, "block"), 0o700); err != nil {
				t.Fatal(err)
			}
			time.Sleep(30 * time.Minute)
			if n := len(got); n < 28 {
				t.Errorf("it was read %d times in half an hour, although an hour's numbers are reserved", n)
			}
			time.Sleep(31 * time.Minute)
			synctest.Wait()
			reqsBefore := len(ag.Requests())
			time.Sleep(5 * time.Minute)
			synctest.Wait()
			if len(ag.Requests()) != reqsBefore {
				t.Errorf("sent %d SNMP requests while sequence could not be persisted", len(ag.Requests())-reqsBefore)
			}
			if why := p.Stopped()["dev-1"]; !strings.Contains(why, "disk is full") {
				t.Errorf("people hear %q", why)
			}
			for len(got) > 0 {
				s := <-got
				if s <= s1 {
					t.Fatalf("seq=%d after %d", s, s1)
				}
				s1 = s
			}

			// Restore writability -> must resume on the next interval without halting or restarting!
			if err := os.RemoveAll(stateFile); err != nil {
				t.Fatal(err)
			}
			select {
			case s2 := <-got:
				if s2 <= s1 {
					t.Errorf("after disk space returned seq=%d <= s1=%d", s2, s1)
				}
			case <-time.After(2 * time.Minute):
				t.Fatalf("poller halted permanently after failed sequence write")
			}
			p.Stop()
		})
	})

	t.Run("corrupt file counts as empty, logs a warning, and resumes polling", func(t *testing.T) {
		dir := t.TempDir()
		stateFile := filepath.Join(dir, "single.json")
		if err := os.WriteFile(stateFile, []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().
				Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000)).
				Set("1.3.6.1.2.1.33.1.4.1.0", snmptest.Int(3))
			ag := testSingleAgentV3(t, v, engine)
			got := make(chan uint64, 4)
			var logBuf bytes.Buffer
			d := testSingleDeviceV3("dev-1", "gen-corrupt", enrollv1.SingleDevice_KIND_UPS, nil)

			p, err := NewSinglePoller(SingleOptions{
				Guard: noGuard, StateFile: stateFile, noStagger: true,
				Log:    slog.New(slog.NewTextHandler(&logBuf, nil)),
				Report: func(r Result) { got <- r.Snapshot.GetSingle().GetSequence() },
				dial:   dialAgent(ag),
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := p.Apply(SingleConfig{Version: 1, Devices: []SingleDevice{d}}); err != nil {
				t.Fatal(err)
			}
			select {
			case s := <-got:
				if s < uint64(time.Now().Unix())-5 {
					t.Errorf("sequence after corrupt file = %d, want >= unix seconds", s)
				}
			case <-time.After(30 * time.Second):
				t.Fatalf("corrupt file halted polling instead of counting as empty")
			}
			p.Stop()
			if !strings.Contains(logBuf.String(), "sequence state") {
				t.Errorf("expected warning log on corrupt file, got %q", logBuf.String())
			}
		})
	})
}

func slicesEqualOID(a, b oid.OID) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestSingleTableHardening(t *testing.T) {
	t.Parallel()
	engine := []byte{0x80, 0x00, 0x13, 0x70, 0x11, 0x22, 0x33, 0x44}

	t.Run("unbounded invalid-index ascending OIDs are capped and marked incomplete", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000))
			ag := testSingleAgentV3(t, v, engine)
			col1 := oid.MustParse("1.3.6.1.2.1.25.2.3.1.1")
			var seq uint32
			ag.SetFaults(func(req snmptest.Request, rep *snmptest.Reply) {
				if len(req.OIDs) == 1 && req.OIDs[0].HasPrefix(col1) {
					if seq >= 5000 {
						rep.Vars = []snmptest.Var{{OID: oid.MustParse("1.3.6.1.2.1.25.2.3.1.2.1"), Value: snmptest.OID("1.3.6.1.2.1.25.2.1.4")}}
						return
					}
					n := max(req.MaxRepetitions, 1)
					vars := make([]snmptest.Var, 0, n)
					for range n {
						seq++
						vars = append(vars, snmptest.Var{OID: col1.Append(seq, 0), Value: snmptest.Int(int64(seq))})
					}
					rep.Vars = vars
				}
			})
			d := testSingleDeviceV3("dev-badidx", "gen-badidx", enrollv1.SingleDevice_KIND_STORAGE, nil)
			rep, err := TestSingle(t.Context(), SingleTestOptions{Device: d, Guard: noGuard, dial: dialAgent(ag)})
			if err != nil {
				t.Fatal(err)
			}
			if seq > singleMaxCells+100 {
				t.Errorf("invalid-index walk consumed %d varbinds, want bounded", seq)
			}
			for _, g := range rep.Groups {
				if g.GetMibObject() == "hrStorageTable" && g.GetComplete() {
					t.Errorf("hrStorageTable with unbounded invalid indexes must be incomplete")
				}
			}
		})
	})

	t.Run("backwards OIDs inside a single GETBULK reply are rejected", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000))
			ag := testSingleAgentV3(t, v, engine)
			col1 := oid.MustParse("1.3.6.1.2.1.25.2.3.1.1")
			col2 := oid.MustParse("1.3.6.1.2.1.25.2.3.1.2")
			ag.SetFaults(func(req snmptest.Request, rep *snmptest.Reply) {
				if len(req.OIDs) == 1 && req.OIDs[0].HasPrefix(col1) {
					if slicesEqualOID(req.OIDs[0], col1) {
						rep.Vars = []snmptest.Var{{OID: col1.Append(1), Value: snmptest.Int(1)}}
					} else {
						rep.Vars = []snmptest.Var{
							{OID: col1.Append(5), Value: snmptest.Int(5)},
							{OID: col1.Append(3), Value: snmptest.Int(3)},
							{OID: col1.Append(2), Value: snmptest.Int(2)},
							{OID: col2.Append(1), Value: snmptest.OID("1.3.6.1.2.1.25.2.1.4")},
						}
					}
				}
			})
			d := testSingleDeviceV3("dev-back", "gen-back", enrollv1.SingleDevice_KIND_STORAGE, nil)
			rep, err := TestSingle(t.Context(), SingleTestOptions{Device: d, Guard: noGuard, dial: dialAgent(ag)})
			if err != nil {
				t.Fatal(err)
			}
			for _, g := range rep.Groups {
				if g.GetMibObject() == "hrStorageTable" && g.GetComplete() {
					t.Errorf("backwards GETBULK reply must mark hrStorageTable incomplete")
				}
			}
		})
	})

	t.Run("remaining columns are skipped once table becomes incomplete", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000))
			ag := testSingleAgentV3(t, v, engine)
			colType := oid.MustParse("1.3.6.1.2.1.25.2.3.1.2")
			table := oid.MustParse("1.3.6.1.2.1.25.2.3.1")
			var laterCols int
			ag.SetFaults(func(req snmptest.Request, rep *snmptest.Reply) {
				if len(req.OIDs) == 1 && req.OIDs[0].HasPrefix(colType) {
					rep.Vars = []snmptest.Var{{OID: colType.Append(1), Value: snmptest.OID("1.3.6.1.2.1.25.2.1.4")}}
					return
				}
				if len(req.OIDs) == 1 && req.OIDs[0].HasPrefix(table) {
					laterCols++
				}
			})
			d := testSingleDeviceV3("dev-skipcol", "gen-skipcol", enrollv1.SingleDevice_KIND_STORAGE, nil)
			if _, err := TestSingle(t.Context(), SingleTestOptions{Device: d, Guard: noGuard, dial: dialAgent(ag)}); err != nil {
				t.Fatal(err)
			}
			if laterCols != 0 {
				t.Errorf("walked %d requests on remaining columns after first column failed", laterCols)
			}
		})
	})

	t.Run("cell type mismatch marks group incomplete with BAD_ANSWER", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000))
			v.Row("1.3.6.1.2.1.25.2.3.1", "1", snmptest.Columns{
				1: snmptest.Int(1),
				2: snmptest.OID("1.3.6.1.2.1.25.2.1.4"),
				3: snmptest.Str("/"),
				4: snmptest.Str("not-a-number"),
				5: snmptest.Int(100),
				6: snmptest.Int(50),
			})
			ag := testSingleAgentV3(t, v, engine)
			d := testSingleDeviceV3("dev-badtype", "gen-badtype", enrollv1.SingleDevice_KIND_STORAGE, nil)
			chunk, _ := readSingle(t.Context(), d, 1, newLimits(singleMaxRepetitions), newSentry(noGuard), nil, nil, nil, dialAgent(ag))
			var sawIncomplete, sawBadAnswer bool
			for _, g := range chunk.GetSingle().GetGroups() {
				if g.GetMibObject() == "hrStorageTable" && !g.GetComplete() && len(g.GetCells()) == 0 {
					sawIncomplete = true
				}
			}
			for _, e := range chunk.GetHeader().GetErrors() {
				if e.GetCode() == envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER && e.GetSubject() == "hrStorageTable" {
					sawBadAnswer = true
				}
			}
			if !sawIncomplete || !sawBadAnswer {
				t.Errorf("type mismatch: sawIncomplete=%t sawBadAnswer=%t errs=%v", sawIncomplete, sawBadAnswer, chunk.GetHeader().GetErrors())
			}
		})
	})
}

func TestSingleStepDownAndTimeoutTransportFailure(t *testing.T) {
	t.Parallel()
	engine := []byte{0x80, 0x00, 0x13, 0x70, 0x22, 0x33, 0x44, 0x55}

	t.Run("three tries step down GETBULK repetitions inside 15s and learn smaller limit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000))
			v.Row("1.3.6.1.2.1.25.2.3.1", "1", snmptest.Columns{
				1: snmptest.Int(1),
				2: snmptest.OID("1.3.6.1.2.1.25.2.1.4"),
				3: snmptest.Str("/"),
				4: snmptest.Int(4096),
				5: snmptest.Int(100),
				6: snmptest.Int(50),
			})
			ag := testSingleAgentV3(t, v, engine)
			var seenReps []int
			ag.SetFaults(func(req snmptest.Request, rep *snmptest.Reply) {
				if req.PDU == snmptest.GetBulk {
					seenReps = append(seenReps, req.MaxRepetitions)
					if req.MaxRepetitions > 1 {
						rep.Silent = true
					}
				}
			})
			d := testSingleDeviceV3("dev-smallbulk", "gen-smallbulk", enrollv1.SingleDevice_KIND_STORAGE, nil)
			d.Timeout = DefaultTimeout
			rep, err := TestSingle(t.Context(), SingleTestOptions{Device: d, Guard: noGuard, dial: dialAgent(ag)})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Failure != nil {
				t.Fatalf("expected step-down to succeed inside 15s, got failure: %v (reps=%v)", rep.Failure, seenReps)
			}
			var complete bool
			for _, g := range rep.Groups {
				if g.GetMibObject() == "hrStorageTable" && g.GetComplete() && len(g.GetCells()) == 6 {
					complete = true
				}
			}
			if !complete {
				t.Errorf("expected complete hrStorageTable after step-down, groups=%v reps=%v", rep.Groups, seenReps)
			}
			if len(seenReps) < 3 || seenReps[0] != 8 || seenReps[1] >= seenReps[0] || seenReps[2] != 1 {
				t.Errorf("expected GETBULK repetitions to step down 8 -> <8 -> 1, got %v", seenReps[:min(len(seenReps), 5)])
			}
		})
	})

	t.Run("deadline exceeded after partial completion is a transport failure", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().
				Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000)).
				Set("1.3.6.1.2.1.33.1.4.1.0", snmptest.Int(3)).
				Set("1.3.6.1.2.1.33.1.2.1.0", snmptest.Int(2)).
				Set("1.3.6.1.2.1.33.1.2.2.0", snmptest.Int(0)).
				Set("1.3.6.1.2.1.33.1.2.3.0", snmptest.Int(45)).
				Set("1.3.6.1.2.1.33.1.2.4.0", snmptest.Int(100))
			ag := testSingleAgentV3(t, v, engine)
			ag.SetFaults(func(req snmptest.Request, rep *snmptest.Reply) {
				if req.PDU == snmptest.Get {
					rep.Delay = 5 * time.Second
				}
			})
			d := testSingleDeviceV3("dev-slowups", "gen-slowups", enrollv1.SingleDevice_KIND_UPS, nil)
			d.Timeout = 6 * time.Second
			readCtx, cancel := context.WithTimeout(t.Context(), singleReadTimeout)
			defer cancel()
			chunk, out := readSingle(readCtx, d, 1, newLimits(singleMaxRepetitions), newSentry(noGuard), nil, nil, nil, dialAgent(ag))
			if !out.transportFailed {
				t.Errorf("timed-out read after partial completion must set transportFailed=true")
			}
			var sawTimeout bool
			for _, e := range chunk.GetHeader().GetErrors() {
				if e.GetCode() == envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT {
					sawTimeout = true
				}
			}
			if !sawTimeout {
				t.Errorf("timed-out read must include TIMEOUT error, got %v", chunk.GetHeader().GetErrors())
			}
		})
	})
}

func TestSinglePerObjectAuthFailure(t *testing.T) {
	t.Parallel()
	engine := []byte{0x80, 0x00, 0x13, 0x70, 0x33, 0x44, 0x55, 0x66}

	t.Run("one denied object with other readings is unread without AUTH", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().
				Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000)).
				Set("1.3.6.1.2.1.33.1.4.1.0", snmptest.Int(3))
			ag := testSingleAgentV3(t, v, engine)
			hrUpOID := oid.MustParse("1.3.6.1.2.1.25.1.1.0")
			ag.SetFaults(func(req snmptest.Request, rep *snmptest.Reply) {
				if len(req.OIDs) == 1 && slicesEqualOID(req.OIDs[0], hrUpOID) {
					rep.ErrorStatus = snmptest.NoAccess
					rep.ErrorIndex = 1
					rep.Vars = nil
				}
			})
			d := testSingleDeviceV3("dev-subauth", "gen-subauth", enrollv1.SingleDevice_KIND_UPS, nil)
			chunk, outcome := readSingle(t.Context(), d, 1, newLimits(singleMaxRepetitions), newSentry(noGuard), nil, nil, nil, dialAgent(ag))
			if outcome.authFailed {
				t.Fatalf("partial read with one NoAccess object must not set authFailed")
			}
			for _, e := range chunk.GetHeader().GetErrors() {
				if e.GetCode() == envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH {
					t.Fatalf("partial read must not emit AUTH error, got %v", chunk.GetHeader().GetErrors())
				}
			}
			var hrIncomplete, upsComplete bool
			for _, g := range chunk.GetSingle().GetGroups() {
				if g.GetMibObject() == "hrSystemUptime" && !g.GetComplete() && len(g.GetCells()) == 0 {
					hrIncomplete = true
				}
				if g.GetMibObject() == "upsOutputSource" && g.GetComplete() && len(g.GetCells()) == 1 {
					upsComplete = true
				}
			}
			if !hrIncomplete || !upsComplete {
				t.Fatalf("expected hrSystemUptime unread and upsOutputSource complete, got %v", chunk.GetSingle().GetGroups())
			}
			rep, err := TestSingle(t.Context(), SingleTestOptions{Device: d, Guard: noGuard, dial: dialAgent(ag)})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Failure != nil {
				t.Fatalf("TestSingle with one NoAccess object and readable groups must not refuse, got %v", rep.Failure)
			}
		})
	})

	t.Run("nothing read with AuthorizationError fails with AUTH", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000))
			ag := testSingleAgentV3(t, v, engine)
			ag.SetFaults(func(_ snmptest.Request, rep *snmptest.Reply) {
				rep.ErrorStatus = snmptest.AuthorizationError
				rep.ErrorIndex = 1
				rep.Vars = nil
			})
			d := testSingleDeviceV3("dev-allauth", "gen-allauth", enrollv1.SingleDevice_KIND_UPS, nil)
			rep, err := TestSingle(t.Context(), SingleTestOptions{Device: d, Guard: noGuard, dial: dialAgent(ag)})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Failure == nil || rep.Failure.GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH {
				t.Fatalf("all-denied read must fail TestSingle with AUTH, got %v", rep.Failure)
			}
		})
	})
}

func TestRealDeviceQuirksEye(t *testing.T) {
	t.Parallel()
	engine := []byte{0x80, 0x00, 0x13, 0x70, 0x77, 0x88, 0x99, 0xaa}

	t.Run("hrStorageTable filters non-disk rows up to 1024 and rejects over 1024", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000))
			for i := 1; i <= 350; i++ {
				typ := "1.3.6.1.2.1.25.2.1.1"
				if i%2 == 0 {
					typ = "1.3.6.1.2.1.25.2.1.3"
				}
				v.Row("1.3.6.1.2.1.25.2.3.1", fmt.Sprint(i), snmptest.Columns{
					1: snmptest.Int(int64(i)), 2: snmptest.OID(typ),
					3: snmptest.Str(fmt.Sprintf("/proc/mount/%d", i)), 4: snmptest.Int(4096), 5: snmptest.Int(100), 6: snmptest.Int(50),
				})
			}
			for i := 351; i <= 360; i++ {
				v.Row("1.3.6.1.2.1.25.2.3.1", fmt.Sprint(i), snmptest.Columns{
					1: snmptest.Int(int64(i)), 2: snmptest.OID("1.3.6.1.2.1.25.2.1.4"),
					3: snmptest.Str(fmt.Sprintf("/volume%d/data", i-350)), 4: snmptest.Int(4096), 5: snmptest.Int(1000000), 6: snmptest.Int(400000),
				})
			}
			v.Row("1.3.6.1.2.1.25.2.3.1", "361", snmptest.Columns{
				1: snmptest.Int(361), 2: snmptest.OID("1.3.6.1.2.1.25.2.1.2"),
				3: snmptest.Str("Physical memory"), 4: snmptest.Int(1024), 5: snmptest.Int(16777216), 6: snmptest.Int(8388608),
			})
			ag := testSingleAgentV3(t, v, engine)
			d := testSingleDeviceV3("dev-birch-nas", "gen-birch", enrollv1.SingleDevice_KIND_STORAGE, nil)
			rep, err := TestSingle(t.Context(), SingleTestOptions{Device: d, Guard: noGuard, dial: dialAgent(ag)})
			if err != nil || rep.Failure != nil {
				t.Fatalf("birch nas: err=%v failure=%v", err, rep.Failure)
			}
			var got *envelopev1.Group
			for _, g := range rep.Groups {
				if g.GetMibObject() == "hrStorageTable" {
					got = g
				}
			}
			if got == nil || !got.GetComplete() {
				t.Fatalf("361-row NAS with 11 disk/RAM rows must complete, got %v", got)
			}
			if len(got.GetCells()) != 11*6 {
				t.Fatalf("expected 66 cells for 10 disks + 1 RAM, got %d", len(got.GetCells()))
			}
		})

		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000))
			for i := 1; i <= 1030; i++ {
				v.Row("1.3.6.1.2.1.25.2.3.1", fmt.Sprint(i), snmptest.Columns{
					1: snmptest.Int(int64(i)), 2: snmptest.OID("1.3.6.1.2.1.25.2.1.1"),
					3: snmptest.Str(fmt.Sprintf("/other/%d", i)), 4: snmptest.Int(4096), 5: snmptest.Int(100), 6: snmptest.Int(50),
				})
			}
			ag := testSingleAgentV3(t, v, engine)
			d := testSingleDeviceV3("dev-huge-nas", "gen-huge", enrollv1.SingleDevice_KIND_STORAGE, nil)
			rep, err := TestSingle(t.Context(), SingleTestOptions{Device: d, Guard: noGuard, dial: dialAgent(ag)})
			if err != nil {
				t.Fatal(err)
			}
			for _, g := range rep.Groups {
				if g.GetMibObject() == "hrStorageTable" && g.GetComplete() {
					t.Fatalf("1030-row hrStorageTable must not be complete")
				}
			}
		})
	})

	t.Run("upsEstimatedMinutesRemaining 0 kept on battery and dropped on mains", func(t *testing.T) {
		for _, tt := range []struct {
			name      string
			source    int64
			wantCells int
		}{
			{"on battery", 5, 1},
			{"on mains", 3, 0},
		} {
			t.Run(tt.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					v := snmptest.NewView().
						Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000)).
						Set("1.3.6.1.2.1.33.1.4.1.0", snmptest.Int(tt.source)).
						Set("1.3.6.1.2.1.33.1.2.3.0", snmptest.Int(0))
					ag := testSingleAgentV3(t, v, engine)
					d := testSingleDeviceV3("dev-oak-ups", "gen-oak", enrollv1.SingleDevice_KIND_UPS, nil)
					rep, err := TestSingle(t.Context(), SingleTestOptions{Device: d, Guard: noGuard, dial: dialAgent(ag)})
					if err != nil || rep.Failure != nil {
						t.Fatalf("oak ups: err=%v failure=%v", err, rep.Failure)
					}
					for _, g := range rep.Groups {
						if g.GetMibObject() == "upsEstimatedMinutesRemaining" {
							if !g.GetComplete() || len(g.GetCells()) != tt.wantCells {
								t.Fatalf("%s: complete=%t cells=%v, want %d cells", tt.name, g.GetComplete(), g.GetCells(), tt.wantCells)
							}
							if tt.wantCells == 1 && g.GetCells()[0].GetNumber() != 0 {
								t.Fatalf("got %d, want 0", g.GetCells()[0].GetNumber())
							}
						}
					}
				})
			})
		}
	})

	t.Run("ColorantIndex and MarkerIndex errors do not break prtMarkerSuppliesTable", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000))
			v.Row("1.3.6.1.2.1.43.11.1.1", "1.1", snmptest.Columns{
				2: snmptest.Str("wrong-type"),
				3: snmptest.Int(0),
				4: snmptest.Int(3), 5: snmptest.Int(3),
				6: snmptest.Str("Black Toner"), 7: snmptest.Int(19), 8: snmptest.Int(100), 9: snmptest.Int(22),
			})
			ag := testSingleAgentV3(t, v, engine)
			colorantCol := oid.MustParse("1.3.6.1.2.1.43.11.1.1.3")
			ag.SetFaults(func(req snmptest.Request, rep *snmptest.Reply) {
				if len(req.OIDs) == 1 && req.OIDs[0].HasPrefix(colorantCol) {
					rep.ErrorStatus = snmptest.GenErr
					rep.ErrorIndex = 1
					rep.Vars = nil
				}
			})
			d := testSingleDeviceV3("dev-pine-mono", "gen-pine", enrollv1.SingleDevice_KIND_PRINTER, nil)
			rep, err := TestSingle(t.Context(), SingleTestOptions{Device: d, Guard: noGuard, dial: dialAgent(ag)})
			if err != nil || rep.Failure != nil {
				t.Fatalf("pine mono: err=%v failure=%v", err, rep.Failure)
			}
			var sup *envelopev1.Group
			for _, g := range rep.Groups {
				if g.GetMibObject() == "prtMarkerSuppliesTable" {
					sup = g
				}
			}
			if sup == nil || !sup.GetComplete() {
				t.Fatalf("prtMarkerSuppliesTable must stay complete when optional columns fail, got %v", sup)
			}
			cols := map[string]bool{}
			for _, c := range sup.GetCells() {
				cols[c.GetColumn()] = true
			}
			for _, want := range []string{"prtMarkerSuppliesClass", "prtMarkerSuppliesType", "prtMarkerSuppliesDescription", "prtMarkerSuppliesSupplyUnit", "prtMarkerSuppliesMaxCapacity", "prtMarkerSuppliesLevel"} {
				if !cols[want] {
					t.Errorf("missing mandatory column %s", want)
				}
			}
			if cols["prtMarkerSuppliesMarkerIndex"] || cols["prtMarkerSuppliesColorantIndex"] {
				t.Errorf("broken optional columns must be omitted, got %v", cols)
			}
		})
	})

	t.Run("forged 15-byte USM counter packet to v2c never reports AUTH", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			forged := []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x06, 0x03, 0x0f, 0x01, 0x01, wrongDigest, 0x00, 0x02, 0x01, 0x01}
			if len(forged) != 15 {
				t.Fatalf("forged length = %d, want 15", len(forged))
			}
			dial := func(Device) (net.Conn, error) {
				client, server := net.Pipe()
				go func() {
					defer func() { _ = server.Close() }()
					buf := make([]byte, 2048)
					for {
						if _, err := server.Read(buf); err != nil {
							return
						}
						if _, err := server.Write(forged); err != nil {
							return
						}
					}
				}()
				return client, nil
			}
			d := SingleDevice{
				Target:      testSingleTarget("dev-elm-ups", "gen-elm", "192.0.2.55"),
				Kind:        enrollv1.SingleDevice_KIND_UPS,
				Address:     netip.MustParseAddrPort("192.0.2.55:161"),
				Credentials: Credentials{Community: NewSecret("public")},
				Timeout:     100 * time.Millisecond,
			}
			chunk, outcome := readSingle(t.Context(), d, 1, newLimits(singleMaxRepetitions), newSentry(noGuard), nil, nil, nil, dial)
			if outcome.authFailed {
				t.Fatalf("forged USM packet to v2c must not set authFailed")
			}
			for _, e := range chunk.GetHeader().GetErrors() {
				if e.GetCode() == envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH {
					t.Fatalf("forged USM packet to v2c must not report AUTH, got %v", chunk.GetHeader().GetErrors())
				}
			}
			if len(chunk.GetHeader().GetErrors()) == 0 {
				t.Fatalf("expected non-AUTH error for forged v2c packet")
			}
		})
	})

	t.Run("7 budget-exceeded r.closed is included in readSingle errors", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000))
			ag := testSingleAgentV3(t, v, engine)
			typeCol := oid.MustParse("1.3.6.1.2.1.25.2.3.1.2")
			descrCol := oid.MustParse("1.3.6.1.2.1.25.2.3.1.3")
			huge := strings.Repeat("A", 40000)
			ag.SetFaults(func(req snmptest.Request, rep *snmptest.Reply) {
				if len(req.OIDs) != 1 {
					return
				}
				o := req.OIDs[0]
				switch {
				case o.HasPrefix(typeCol):
					var idx uint32
					if len(o) > len(typeCol) {
						idx = o[len(typeCol)]
					}
					idx++
					if idx > 200 {
						rep.Vars = []snmptest.Var{{OID: descrCol.Append(1), Value: snmptest.Str("done")}}
						return
					}
					rep.Vars = []snmptest.Var{{OID: typeCol.Append(idx), Value: snmptest.OID("1.3.6.1.2.1.25.2.1.1")}}
				case o.HasPrefix(descrCol):
					var idx uint32
					if len(o) > len(descrCol) {
						idx = o[len(descrCol)]
					}
					idx++
					if idx > 200 {
						rep.Vars = []snmptest.Var{{OID: oid.MustParse("1.3.6.1.2.1.25.2.3.1.4.1"), Value: snmptest.Int(4096)}}
						return
					}
					rep.Vars = []snmptest.Var{{OID: descrCol.Append(idx), Value: snmptest.Str(huge)}}
				}
			})
			d := testSingleDeviceV3("dev-hostile-box", "gen-hostile", enrollv1.SingleDevice_KIND_STORAGE, nil)
			chunk, _ := readSingle(t.Context(), d, 1, newLimits(singleMaxRepetitions), newSentry(noGuard), nil, nil, nil, dialAgent(ag))
			var sawSpent bool
			for _, e := range chunk.GetHeader().GetErrors() {
				if strings.Contains(e.GetMessage(), "more to say") {
					sawSpent = true
				}
			}
			if !sawSpent {
				t.Fatalf("expected budget-exceeded r.closed error in Header.Errors, got %v", chunk.GetHeader().GetErrors())
			}
		})
	})
}

func TestSingleGuardBackoffAndV2CMACRecovery(t *testing.T) {
	t.Parallel()
	engine := []byte{0x80, 0x00, 0x13, 0x70, 0x44, 0x55, 0x66, 0x77}

	t.Run("guard down skips sequence reserve and caps backoff at 1m", func(t *testing.T) {
		dir := t.TempDir()
		stateFile := filepath.Join(dir, "single-guard.json")
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().
				Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000)).
				Set("1.3.6.1.2.1.33.1.4.1.0", snmptest.Int(3))
			ag := testSingleAgentV3(t, v, engine)
			var mu sync.Mutex
			guardErr := errors.New("hostguard down")
			got := make(chan Result, 4)
			poller, err := NewSinglePoller(SingleOptions{
				Guard: func() error {
					mu.Lock()
					defer mu.Unlock()
					return guardErr
				},
				StateFile: stateFile,
				noStagger: true,
				Report:    func(r Result) { got <- r },
				dial:      dialAgent(ag),
			})
			if err != nil {
				t.Fatal(err)
			}
			d := testSingleDeviceV3("dev-g", "gen-g", enrollv1.SingleDevice_KIND_UPS, nil)
			if err := poller.Apply(SingleConfig{Version: 1, Devices: []SingleDevice{d}}); err != nil {
				t.Fatal(err)
			}
			time.Sleep(20 * time.Minute)
			synctest.Wait()
			if _, err := os.Stat(stateFile); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("guard down wrote sequence state file: err=%v", err)
			}
			mu.Lock()
			guardErr = nil
			mu.Unlock()
			start := time.Now()
			select {
			case <-got:
				if waited := time.Since(start); waited > 70*time.Second {
					t.Errorf("waited %v after guard returned, want <= 1m10s", waited)
				}
			case <-time.After(2 * time.Minute):
				t.Fatalf("did not resume polling within 2m after guard returned")
			}
			poller.Stop()
		})
	})

	t.Run("transient v2c MAC mismatch sends zero packets and recovers without wedging", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v := snmptest.NewView().
				Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000)).
				Set("1.3.6.1.2.1.33.1.4.1.0", snmptest.Int(3))
			ag := snmptest.New(t, snmptest.Options{Community: "v2c-secret", Contexts: map[string]*snmptest.View{"": v}})
			wantMAC := net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x20}
			wrongMAC := net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x99}

			var mu sync.Mutex
			currentMAC := wrongMAC
			got := make(chan Result, 4)
			poller, err := NewSinglePoller(SingleOptions{
				Guard:     noGuard,
				noStagger: true,
				WhoHas: func(context.Context, netip.Addr) ([]net.HardwareAddr, error) {
					mu.Lock()
					defer mu.Unlock()
					return []net.HardwareAddr{currentMAC}, nil
				},
				Report: func(r Result) { got <- r },
				dial:   dialAgent(ag),
			})
			if err != nil {
				t.Fatal(err)
			}
			d := SingleDevice{
				Target:      testSingleTarget("dev-v2c-rec", "gen-v2c-rec", "192.0.2.52"),
				Kind:        enrollv1.SingleDevice_KIND_UPS,
				Address:     netip.MustParseAddrPort("192.0.2.52:161"),
				Credentials: Credentials{Community: NewSecret("v2c-secret")},
				MAC:         wantMAC,
				Interval:    singleIntervalUPS,
				Timeout:     200 * time.Millisecond,
			}
			if err := poller.Apply(SingleConfig{Version: 1, Devices: []SingleDevice{d}}); err != nil {
				t.Fatal(err)
			}
			first := <-got
			if len(first.Snapshot.GetHeader().GetErrors()) == 0 ||
				first.Snapshot.GetHeader().GetErrors()[0].GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE {
				t.Fatalf("expected OTHER_DEVICE on first poll, got %v", first.Snapshot.GetHeader().GetErrors())
			}
			if len(ag.Requests()) != 0 {
				t.Fatalf("sent %d SNMP packets despite wrong MAC", len(ag.Requests()))
			}
			mu.Lock()
			currentMAC = wantMAC
			mu.Unlock()
			select {
			case second := <-got:
				if !second.Snapshot.GetHeader().GetComplete() {
					t.Errorf("expected complete snapshot after MAC recovered, got errs=%v", second.Snapshot.GetHeader().GetErrors())
				}
			case <-time.After(10 * time.Minute):
				t.Fatalf("v2c poller wedged after transient OTHER_DEVICE MAC mismatch")
			}
			poller.Stop()
		})
	})
}

type countingConn struct {
	net.Conn
	once    sync.Once
	onClose func()
}

func (c *countingConn) Close() error {
	c.once.Do(c.onClose)
	return c.Conn.Close()
}

func TestSinglePerAddressLock(t *testing.T) {
	t.Parallel()
	engine := []byte{0x80, 0x00, 0x13, 0x70, 0x66, 0x77, 0x88, 0x99}

	synctest.Test(t, func(t *testing.T) {
		v := snmptest.NewView().
			Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000)).
			Set("1.3.6.1.2.1.33.1.4.1.0", snmptest.Int(3))
		ag := testSingleAgentV3(t, v, engine)
		ag.SetFaults(func(_ snmptest.Request, rep *snmptest.Reply) {
			rep.Delay = 200 * time.Millisecond
		})

		var mu sync.Mutex
		var inFlight, maxInFlight, totalOpened int
		countingDial := func(Device) (net.Conn, error) {
			c := ag.Dial()
			mu.Lock()
			inFlight++
			totalOpened++
			if inFlight > maxInFlight {
				maxInFlight = inFlight
			}
			mu.Unlock()
			return &countingConn{Conn: c, onClose: func() {
				mu.Lock()
				inFlight--
				mu.Unlock()
			}}, nil
		}

		locks := NewSingleLocks()
		d := testSingleDeviceV3("dev-lock", "gen-lock", enrollv1.SingleDevice_KIND_UPS, nil)
		d.Timeout = time.Second

		var wg sync.WaitGroup
		for range 3 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				rep, err := TestSingle(t.Context(), SingleTestOptions{
					Device: d,
					Guard:  noGuard,
					Locks:  locks,
					dial:   countingDial,
				})
				if err != nil || rep.Failure != nil {
					t.Errorf("TestSingle failed: err=%v failure=%v", err, rep.Failure)
				}
			}()
		}
		wg.Wait()
		if totalOpened != 3 {
			t.Errorf("expected 3 sequential sessions, got %d", totalOpened)
		}
		if maxInFlight > 1 {
			t.Errorf("concurrent reads hit same device address: maxInFlight=%d, want 1", maxInFlight)
		}
	})
}

func TestSingleChunkWallClockBackwardStep(t *testing.T) {
	t.Parallel()
	started := time.Now()
	s, e := clampSingleTimes(started, started.Round(0).Add(-5*time.Second))
	if strings.Contains(s.String(), " m=") || strings.Contains(e.String(), " m=") {
		t.Errorf("clampSingleTimes must strip monotonic readings: start=%q end=%q", s, e)
	}
	if e.Before(s) {
		t.Errorf("clamped end %v < start %v", e, s)
	}
	s2, e2 := clampSingleTimes(started, time.Now())
	if strings.Contains(s2.String(), " m=") || strings.Contains(e2.String(), " m=") {
		t.Errorf("clampSingleTimes kept monotonic clock: start=%q end=%q", s2, e2)
	}
}

func TestSingleDefaultParallel(t *testing.T) {
	t.Parallel()
	if DefaultSingleParallel != 16 {
		t.Errorf("DefaultSingleParallel = %d, want 16", DefaultSingleParallel)
	}
}

// With ZFS every dataset is a disk, and with Docker every container. The pools have to be there all the same, each time the same ones.
func TestStorageWithHundredsOfMounts(t *testing.T) {
	t.Parallel()
	engine := []byte{0x80, 0x00, 0x13, 0x70, 0x77, 0x88, 0x99, 0xab}
	for what, c := range map[string]struct {
		mount string
		kept  int
	}{
		"containers": {"/var/lib/docker/overlay2/%d/merged", 4}, "datasets": {"/mnt/tank/people/%d", 256},
	} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000))
				row := func(i int, typ, name string) {
					v.Row("1.3.6.1.2.1.25.2.3.1", fmt.Sprint(i), snmptest.Columns{
						1: snmptest.Int(int64(i)), 2: snmptest.OID("1.3.6.1.2.1.25.2.1." + typ), 3: snmptest.Str(name), 4: snmptest.Int(4096), 5: snmptest.Int(1000000), 6: snmptest.Int(400000),
					})
				}
				for i := 1; i <= 400; i++ {
					row(i, "4", fmt.Sprintf(c.mount, i))
				}
				// The ones that matter come last.
				always := []string{"/mnt/tank", "/mnt/tank/people", "/mnt/fast", "Physical memory"}
				for i, name := range always {
					row(500+i, map[bool]string{true: "2", false: "4"}[name == "Physical memory"], name)
				}
				d := testSingleDeviceV3("dev-nas", "gen-nas", enrollv1.SingleDevice_KIND_STORAGE, nil)
				var before []string
				for range 2 {
					rep, err := TestSingle(t.Context(), SingleTestOptions{Device: d, Guard: noGuard, dial: dialAgent(testSingleAgentV3(t, v, engine))})
					if err != nil || rep.Failure != nil {
						t.Fatal(err, rep.Failure)
					}
					var names []string
					for _, g := range rep.Groups {
						if g.GetMibObject() != "hrStorageTable" {
							continue
						}
						if !g.GetComplete() {
							t.Fatal("the disks couldn't be read")
						}
						for _, cell := range g.GetCells() {
							if cell.GetColumn() == "hrStorageDescr" {
								names = append(names, cell.GetText())
							}
						}
						if want := 404 - c.kept; int(g.GetLeftOut()) != want {
							t.Errorf("%d are left out, want %d", g.GetLeftOut(), want)
						}
						if len(g.GetCells()) != 6*len(names) {
							t.Errorf("%d cells for %d disks", len(g.GetCells()), len(names))
						}
					}
					if len(names) != c.kept {
						t.Errorf("%d disks, want %d", len(names), c.kept)
					}
					for _, name := range always {
						if !slices.Contains(names, name) {
							t.Errorf("%s isn't there", name)
						}
					}
					if before != nil && !slices.Equal(before, names) {
						t.Error("another time, it's others")
					}
					before = names
				}
			})
		})
	}
}

// A row that only the last column has counts once.
func TestSuppliesInOnlyOneColumn(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000))
		for i := 1; i <= 200; i++ {
			v.Row("1.3.6.1.2.1.43.11.1.1", fmt.Sprintf("1.%d", i), snmptest.Columns{
				2: snmptest.Int(1), 3: snmptest.Int(1), 4: snmptest.Int(3), 5: snmptest.Int(3), 6: snmptest.Str("Black"), 7: snmptest.Int(19), 8: snmptest.Int(100), 9: snmptest.Int(22),
			})
		}
		v.Row("1.3.6.1.2.1.43.11.1.1", "1.201", snmptest.Columns{3: snmptest.Int(1)})
		d := testSingleDeviceV3("dev-prn", "gen-prn", enrollv1.SingleDevice_KIND_PRINTER, nil)
		rep, err := TestSingle(t.Context(), SingleTestOptions{Device: d, Guard: noGuard, dial: dialAgent(testSingleAgentV3(t, v, []byte{0x80, 0x00, 0x13, 0x70, 0x77, 0x88, 0x99, 0xac}))})
		if err != nil || rep.Failure != nil {
			t.Fatal(err, rep.Failure)
		}
		for _, g := range rep.Groups {
			if g.GetMibObject() == "prtMarkerSuppliesTable" && !g.GetComplete() {
				t.Error("201 rows count as more than 256")
			}
		}
	})
}
