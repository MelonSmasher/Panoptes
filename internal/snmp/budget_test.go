package snmp

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

const (
	fdbMethod        = envelopev1.Method_METHOD_SNMP_FDB
	interfacesMethod = envelopev1.Method_METHOD_SNMP_INTERFACES
)

func smallBudget() *budget { return &budget{maxCells: 400, maxPayload: 8000, maxMembers: 1000} }

// endlessFDB is a forwarding table that goes on for ever. All of its rows make sense.
func endlessFDB() snmptest.Fault {
	return snmptest.Endless(dot1qTpFdbTable.entry.String()+".2", func(n uint32) oid.OID {
		return oid.OID{1, 2, 0, n >> 24, n >> 16 & 255, n >> 8 & 255, n & 255}
	}, func(uint32) snmptest.Value { return snmptest.Int(1) })
}

func TestBudget(t *testing.T) {
	t.Parallel()
	one := func(uint32) snmptest.Value { return snmptest.Int(1) }
	number := func(n uint32) oid.OID { return oid.OID{n} }
	for name, tt := range map[string]struct {
		fault    snmptest.Fault
		method   envelopev1.Method
		requests int // at most
	}{
		"a table without an end": {endlessFDB(), fdbMethod, 40},
		// An index of this table starts with a time, and here there's nothing after it.
		"rows that make no sense":         {snmptest.Endless(dot1qVlanCurrentTable.entry.String()+".3", number, one), fdbMethod, 60},
		"rows whose values make no sense": {snmptest.Endless(ifTable.entry.String()+".2", number, one), interfacesMethod, 40},
		"few long values": {snmptest.Endless(ifXTable.entry.String()+".18", number, func(uint32) snmptest.Value {
			return snmptest.Str(strings.Repeat("x", 1000))
		}), interfacesMethod, 60},
		"few values that are far too long": {snmptest.Endless(ifXTable.entry.String()+".18", number, func(uint32) snmptest.Value {
			return snmptest.Str(strings.Repeat("x", maxValue+1))
		}), interfacesMethod, 60},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := testAgent(t, recorded(t, "access-switch"))
				a.SetFaults(tt.fault)
				s := open(t, testDevice(), a)
				s.budget = smallBudget()
				var chunks []*envelopev1.SnapshotChunk
				ctx, cancel := context.WithTimeout(t.Context(), maxRun)
				defer cancel()
				if err := s.collect(ctx, tt.method, standard{}, func(c *envelopev1.SnapshotChunk) { chunks = append(chunks, c) }); err != nil {
					t.Errorf("the device counts as gone: %v", err)
				}
				if len(chunks) != 1 || chunks[0].Header.Complete || errorsOf(chunks[0]) == "" || !strings.Contains(chunks[0].Header.Errors[0].Message, "more to say") {
					t.Fatalf("there are %d snapshots, and the first is\n%s", len(chunks), text(chunks[0]))
				}
				empty := &envelopev1.SnapshotChunk{Header: chunks[0].Header, ChunkCount: 1}
				if emptyRows(empty, tt.method); !proto.Equal(empty, chunks[0]) {
					t.Errorf("there's a part of too much in it:\n%.500s", text(chunks[0]))
				}
				if n := len(a.Requests()); n > tt.requests {
					t.Errorf("it took %d requests, want at most %d", n, tt.requests)
				}
				if b := s.budget; b.cells > b.maxCells+1 || b.payload > b.maxPayload+maxValue+100 {
					t.Errorf("it took %d values and %d bytes", b.cells, b.payload)
				}
			})
		})
	}
}

// One value that's too long is left out, and the rest is still good.
func TestLongValue(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		views := recorded(t, "access-switch")
		long := snmptest.Str(strings.Repeat("x", maxValue+1))
		views[""].Set(ifXTable.entry.String()+".18.1", long).Set("1.3.6.1.2.1.1.1.0", long)
		a := snmptest.New(t, snmptest.Options{Community: testCommunity, Contexts: views, MaxMessage: 60_000})
		if got := text(readOne(t, testDevice(), a, interfacesMethod)); strings.Contains(got, "xxxx") || !strings.Contains(got, "if_index=1 ") || !strings.Contains(got, "values that make no sense") {
			t.Errorf("the interfaces are\n%.2000s", got)
		}
		if got := text(readOne(t, testDevice(), a, envelopev1.Method_METHOD_SNMP_SYSTEM)); strings.Contains(got, "xxxx") || !strings.Contains(got, "sys_name=") {
			t.Errorf("the system is\n%.2000s", got)
		}
	})
}

// What fits into the budget fits into what ingest takes.
func TestBudgetFitsIngest(t *testing.T) {
	t.Parallel()
	const ingestTakes = 16 << 20
	hosts := &envelopev1.SnmpFdbRows{}
	for n := range uint32(maxCells / 2) { // each has a port and a status
		hosts.Entries = append(hosts.Entries, &envelopev1.FdbRow{
			Mac: []byte{2, 0, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}, FdbId: proto.Uint32(4095), VlanId: proto.Uint32(4094),
			BridgePort: proto.Uint32(1 << 31), Status: envelopev1.FdbStatus_FDB_STATUS_LEARNED.Enum(),
		})
	}
	// Every other byte isn't UTF-8, so it becomes three.
	odd, _ := value{is: []byte(strings.Repeat("a\xff", maxValue/2))}.text()
	texts := maxPayload / maxValue * len(odd)
	for what, size := range map[string]int{"a forwarding table": proto.Size(hosts), "text": texts} {
		if size > ingestTakes*9/10 {
			t.Errorf("%s takes up to %d bytes", what, size)
		}
	}
}

// budgetBench is a bench whose devices have little room, and that can be restarted.
func budgetBench(t *testing.T, file string) *bench {
	t.Helper()
	b := newBench(t, 0)
	b.opts.budget, b.holds = smallBudget, openHolds(file)
	return b
}

func TestTooLargeRunWaits(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "switches.json")
		b := budgetBench(t, file)
		d := b.add("huge", "access-switch")
		b.agents["huge"].SetFaults(endlessFDB())
		b.apply(1, d)
		fdbRuns := func(b *bench) (at []string, others int) {
			for _, run := range b.runs(b.taken(), "huge") {
				if strings.HasSuffix(run, " fdb") {
					at = append(at, run)
				} else {
					others++
				}
			}
			return at, others
		}
		time.Sleep(4 * time.Hour)
		// After an hour, after two more, and then after four.
		at, others := fdbRuns(b)
		same(t, at, "0s fdb", "1h0m0s fdb", "3h0m0s fdb")
		if others < 40 {
			t.Errorf("there were %d runs of other methods", others)
		}
		if h := b.health("huge"); h.Failure != nil {
			t.Errorf("the whole device counts as broken: %v", h.Failure)
		}

		// A restart doesn't have it asked sooner, and neither does a sweep.
		b.Stop()
		again := budgetBench(t, file)
		again.agents = b.agents
		again.apply(1, d)
		time.Sleep(time.Minute)
		again.AfterSweep(Sweep{VLAN: 30})
		time.Sleep(2 * time.Hour)
		if at, others := fdbRuns(again); len(at) != 0 || others == 0 {
			t.Errorf("after a restart, it's read at %q, with %d runs of other methods", at, others)
		}
		i := slices.IndexFunc(again.health("huge").Methods, func(m MethodHealth) bool { return m.Method == fdbMethod })
		if i < 0 {
			t.Fatal("nobody says why its forwarding table isn't read")
		}
		if h := again.health("huge").Methods[i]; h.Complete || len(h.Errors) != 1 || !strings.Contains(h.Errors[0].Message, "too much") || h.Next.Before(time.Now()) {
			t.Errorf("about its forwarding table, it says %+v", h)
		}

		// Somebody who has fixed it doesn't have to wait.
		b.agents["huge"].SetFaults()
		if _, _, err := again.PollNow("huge", fdbMethod); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Minute)
		if at, _ := fdbRuns(again); len(at) < 2 {
			t.Errorf("once it's fixed, it's read at %q", at)
		}
		if raw, err := os.ReadFile(file); err != nil || strings.TrimSpace(string(raw)) != "{}" {
			t.Errorf("it still remembers %s, %v", raw, err)
		}
	})
}

// An eye that ran out of memory, or was killed, begins with something else.
func TestRunThatTheEyeDidntSurvive(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "switches.json")
		first := openHolds(file)
		first.begin("huge", fdbMethod)
		for i, hours := range []int{1, 2, 4, 8, 16, 24, 24} {
			h := openHolds(file)
			if got := time.Until(h.of("huge", fdbMethod).Until); got != time.Duration(hours)*time.Hour {
				t.Errorf("after %d times, it waits for %v, want %d hours", i+1, got, hours)
			}
			if !h.of("huge", interfacesMethod).Until.IsZero() || !h.of("other", fdbMethod).Until.IsZero() {
				t.Error("something else waits too")
			}
			h.begin("huge", fdbMethod)
		}
		h := openHolds(file)
		h.begin("huge", fdbMethod)
		h.end("huge", fdbMethod, brokeOff)
		if h.of("huge", fdbMethod).Until.IsZero() {
			t.Error("a run that the eye stopped makes it forget the ones before")
		}
		h.end("huge", fdbMethod, wentWell)
		if raw, err := os.ReadFile(file); err != nil || strings.TrimSpace(string(raw)) != "{}" {
			t.Errorf("after a good run, it still remembers %s, %v", raw, err)
		}

		// Whatever is in the file, the eye starts.
		for _, broken := range []string{"", "{", "null", `{"huge METHOD_SNMP_FDB": null}`, `{"huge METHOD_SNMP_FDB": {"until": "2999-01-01T00:00:00Z", "failures": 99}}`, "[1]"} {
			if err := os.WriteFile(file, []byte(broken), 0o600); err != nil {
				t.Fatal(err)
			}
			if wait := time.Until(openHolds(file).of("huge", fdbMethod).Until); wait > maxHold {
				t.Errorf("with %q, it waits for %v", broken, wait)
			}
		}
	})
}

// Only one device at a time takes up much room.
func TestLargeRunsTakeTurns(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := budgetBench(t, "")
		b.opts.budget = func() *budget { return &budget{maxCells: 4000, maxPayload: 1 << 20, maxMembers: maxMembers} }
		var devices []Device
		for i := range 4 {
			id := fmt.Sprintf("big-%d", i)
			d := b.add(id, "access-switch")
			d.Profile = ProfileStandard
			d.Off = []envelopev1.Method{interfacesMethod}
			b.agents[id].SetFaults(endlessFDB(), snmptest.Slow(100*time.Millisecond))
			devices = append(devices, d)
		}
		small := b.add("small", "access-switch")
		small.Profile = ProfileStandard
		b.agents["small"].SetFaults(snmptest.Slow(100 * time.Millisecond))
		b.apply(1, append(devices, small)...)
		time.Sleep(4 * time.Minute)
		type run struct{ from, to time.Time }
		var large []run
		smallDone := time.Time{}
		for _, r := range b.taken() {
			h := r.Snapshot.Header
			if h.Method != fdbMethod {
				continue
			}
			if h.Target.GetDevice().InfrastructureDeviceId == "small" {
				smallDone = h.CompletedAt.AsTime()
				continue
			}
			large = append(large, run{h.StartedAt.AsTime(), h.CompletedAt.AsTime()})
		}
		if len(large) != 4 || smallDone.IsZero() {
			t.Fatalf("%d large runs are over, and the small one at %v", len(large), smallDone)
		}
		slices.SortFunc(large, func(a, b run) int { return a.to.Compare(b.to) })
		// 4,000 values take 16 seconds, and a run waits once it has an eighth of them.
		for i := range large[1:] {
			if gap := large[i+1].to.Sub(large[i].to); gap < 13*time.Second {
				t.Errorf("a large run ends %v after another one, so they weren't one at a time", gap)
			}
		}
		if !smallDone.Before(large[1].to) {
			t.Error("a small run has to wait for the large ones")
		}
	})
}

// dense is a switch with 4,096 ports, all of which carry every VLAN. It takes 512 bytes to say so, for
// each VLAN.
func dense(profile Profile, vlans int) map[string]*snmptest.View {
	v := snmptest.NewView().Set(sysUpTime.String(), snmptest.Ticks(100_000))
	for port := 1; port <= 4096; port++ {
		v.Row(ifTable.entry.String(), fmt.Sprint(1000+port), snmptest.Columns{2: snmptest.Str(fmt.Sprint("Port ", port)), 3: snmptest.Int(typeEthernet)})
	}
	all := snmptest.Bytes([]byte(strings.Repeat("\xff", 512))...)
	for vlan := 1; vlan <= vlans; vlan++ {
		if profile == ProfileExtremeEXOS {
			v.Row(extremeVlanIfTable.entry.String(), fmt.Sprint(vlan), snmptest.Columns{2: snmptest.Str("lab"), 10: snmptest.Int(int64(vlan))})
			v.Row(extremeVlanOpaqueTable.entry.String(), fmt.Sprint(vlan, ".1"), snmptest.Columns{1: all, 2: snmptest.Bytes(0)})
			continue
		}
		v.Row(dot1qVlanCurrentTable.entry.String(), fmt.Sprint("0.", vlan), snmptest.Columns{4: all, 5: all})
	}
	return map[string]*snmptest.View{"": v}
}

// A list of ports is much larger once it's numbers. What's left of the eye's 512 MB has to do for it.
//
// This one doesn't run along with the others, because it looks at the memory of them all.
func TestDenseListsOfPorts(t *testing.T) { //nolint:paralleltest // see above
	const eyeMay = 128 << 20
	for name, tt := range map[string]struct {
		profile Profile
		vlans   int // that just fit
	}{"standard": {ProfileStandard, maxMembers / 4096 / 2}, "exos": {ProfileExtremeEXOS, maxMembers / 4096}} {
		for _, vlans := range []int{tt.vlans, tt.vlans + 1} {
			views := dense(tt.profile, vlans)
			a := snmptest.New(t, snmptest.Options{Community: testCommunity, Contexts: views, MaxMessage: 60_000})
			heap := func() uint64 {
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				return m.HeapAlloc
			}
			runtime.GC()
			before, most := heap(), uint64(0)
			requests := 0
			a.SetFaults(func(snmptest.Request, *snmptest.Reply) {
				if requests++; requests%20 == 0 { // looking takes a moment
					most = max(most, heap())
				}
			})
			d := testDevice()
			d.Profile = tt.profile
			chunk := readOne(t, d, a, interfacesMethod)
			most = max(most, heap())
			used, size := most-min(most, before), proto.Size(chunk)
			t.Logf("%s, %d VLANs: %d MiB of memory, and a snapshot of %d KiB", name, vlans, used>>20, size>>10)
			if used > eyeMay || size > 16<<20*9/10 {
				t.Errorf("%s, %d VLANs: it took %d MiB, for a snapshot of %d KiB", name, vlans, used>>20, size>>10)
			}
			if fits := vlans == tt.vlans; chunk.Header.Complete != fits || (len(chunk.GetSnmpInterfaces().Vlans) == vlans) != fits || !fits && !strings.Contains(chunk.Header.Errors[0].Message, "more to say") {
				t.Errorf("%s, %d VLANs: complete is %v, with %d of them, and %v", name, vlans, chunk.Header.Complete, len(chunk.GetSnmpInterfaces().Vlans), chunk.Header.Errors)
			}
		}
	}
}

// A large run waits for others. That's not the device's fault, and not a part of the time that the run
// may take.
func TestWaitingIsNoReading(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := budgetBench(t, "")
		b.opts.budget = func() *budget { return &budget{maxCells: 4000, maxPayload: 1 << 20, maxMembers: maxMembers} }
		var devices []Device
		for i := range 3 {
			id := fmt.Sprintf("big-%d", i)
			d := b.add(id, "access-switch")
			d.Profile, d.Off = ProfileStandard, []envelopev1.Method{interfacesMethod}
			// 1,800 hosts: a value at a time, that takes nine minutes, and a tenth of it before it's large.
			view := b.agents[id]
			hosts := recorded(t, "access-switch")
			for n := range 1800 {
				hosts[""].Row(dot1qTpFdbTable.entry.String(), fmt.Sprintf("30.2.0.0.%d.%d.1", n>>8, n&255), snmptest.Columns{2: snmptest.Int(1), 3: snmptest.Int(3)})
			}
			view.SetViews(hosts)
			view.SetFaults(snmptest.AtMost(1), snmptest.Slow(150*time.Millisecond))
			devices = append(devices, d)
		}
		b.apply(1, devices...)
		time.Sleep(45 * time.Minute)
		runs := map[string]time.Duration{}
		for _, r := range b.taken() {
			h := r.Snapshot.Header
			if id := h.Target.GetDevice().InfrastructureDeviceId; h.Method == fdbMethod && runs[id] == 0 {
				runs[id] = h.CompletedAt.AsTime().Sub(h.StartedAt.AsTime())
				if !h.Complete || len(r.Snapshot.GetSnmpFdb().Entries) < 1800 {
					t.Errorf("%s has %d hosts after %v, with %v", id, len(r.Snapshot.GetSnmpFdb().Entries), runs[id], h.Errors)
				}
			}
		}
		longest := time.Duration(0)
		for _, took := range runs {
			longest = max(longest, took)
		}
		if len(runs) != 3 || longest < maxRun {
			t.Errorf("the runs took %v, and none of them waited for long", runs)
		}
		for id := range runs {
			d := b.devices[id]
			d.mu.Lock()
			if took := d.jobs[fdbMethod].took; took < 8*time.Minute || took > 10*time.Minute {
				t.Errorf("%s counts as taking %v", id, took)
			}
			d.mu.Unlock()
		}
	})
}
