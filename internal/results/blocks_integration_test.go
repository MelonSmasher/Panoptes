//go:build integration

package results

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/profile"
	"github.com/melonsmasher/panoptes/internal/identity"
)

type querySpy struct {
	q       db.Querier
	queries []string
}

func (s *querySpy) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	s.queries = append(s.queries, sql)
	return s.q.Exec(ctx, sql, args...)
}

func (s *querySpy) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	s.queries = append(s.queries, sql)
	return s.q.Query(ctx, sql, args...)
}

func (s *querySpy) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	s.queries = append(s.queries, sql)
	return s.q.QueryRow(ctx, sql, args...)
}

func (w *world) enableWholeBlocks() {
	w.t.Helper()
	w.exec(`UPDATE organizations SET whole_blocks = true WHERE org_id = 'acme'`)
	w.exec(`UPDATE workers SET supports_blocks = true WHERE org_id = 'acme' AND worker_id = 'w1'`)
}

// askAlone is ask, and nobody else is due. Otherwise the others would have jobs that never end.
func (w *world) askAlone(device, space string) *enrichv1.Job {
	w.t.Helper()
	w.exec(`UPDATE enrichment_schedule SET due_at = $1::timestamptz + interval '1 hour' WHERE device_id <> $2 AND due_at <= $1`, w.now, device)
	return w.ask(device, space)
}

func (w *world) blockResult(j *enrichv1.Job, outcome enrichv1.JobOutcome, coveredTo uint32, open ports, closed []uint16, stopped, takesAll, unchecked, blockStopped bool) *contract.Result {
	w.t.Helper()
	t := j.GetTargets()[0]
	var tcpAttempted, tcpClosed contract.PortSet
	var services []*enrichv1.Service
	for port, s := range open {
		tcpAttempted.Add(port)
		cp := proto.CloneOf(s)
		cp.Port = uint32(port)
		cp.Transport = enrichv1.Transport_TRANSPORT_TCP
		cp.ObservedAt = timestamppb.New(w.now)
		services = append(services, cp)
	}
	for _, port := range closed {
		tcpAttempted.Add(port)
		tcpClosed.Add(port)
	}
	if coveredTo > 0 && !takesAll {
		tcpAttempted.Add(uint16(coveredTo))
	}
	tr := &enrichv1.TargetResult{
		Ip:               t.GetIp(),
		Generation:       t.GetGeneration(),
		StartedAt:        timestamppb.New(w.now),
		FinishedAt:       timestamppb.New(w.now),
		Responded:        len(open) > 0 || len(closed) > 0 || takesAll,
		StoppedAnswering: stopped,
		Tcp:              &enrichv1.Attempts{Attempted: tcpAttempted.Ranges(), Closed: tcpClosed.Ranges()},
		Udp:              &enrichv1.Attempts{},
		Services:         services,
	}
	return &contract.Result{
		OrgID:          j.GetOrgId(),
		AddressSpaceID: j.GetAddressSpaceId(),
		WorkerID:       "w1",
		SentAt:         w.now,
		Result: &enrichv1.Result{
			JobId:                j.GetJobId(),
			DeviceId:             j.GetDeviceId(),
			RunId:                "01BLOCKRUN" + fmt.Sprintf("%016d", w.now.UnixNano()%10000000000000000),
			Part:                 0,
			Outcome:              outcome,
			Targets:              []*enrichv1.TargetResult{tr},
			Block:                true,
			BlockNumber:          j.GetBlock().GetNumber(),
			BlockCoveredTo:       coveredTo,
			BlockTakesEverything: takesAll,
			BlockUnchecked:       unchecked,
			BlockStopped:         blockStopped,
			BlockIp:              t.GetIp(),
		},
	}
}

func TestIntegrationWholeBlocksOffByDefaultAndByHand(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{noDaily: true})
	w.newcomer("d1", home)
	w.apply(w.found(w.askAlone("d1", "lan"), 0, complete, ports{22: ssh("9.6")}, nil, nil))
	w.step(day)

	// Installation switch whole_blocks defaults to false.
	on, err := WholeBlocksEnabled(t.Context(), w.pool, "acme")
	if err != nil || on {
		t.Fatalf("WholeBlocksEnabled default = %v (%v), want false", on, err)
	}

	// Device page (Scans) must run NO whole-block queries while whole_blocks is off.
	spy := &querySpy{q: w.pool}
	scans, err := Scans(t.Context(), spy, "acme", "d1", w.now)
	if err != nil || len(scans) != 1 {
		t.Fatalf("Scans while off = %+v, %v", scans, err)
	}
	if scans[0].Block.Enabled {
		t.Errorf("Scans returned Block.Enabled = true while whole_blocks=false")
	}
	for _, sql := range spy.queries {
		for _, forbidden := range []string{"block_coverage", "device_block_state", "block_stops", "SELECT whole_blocks FROM organizations"} {
			if strings.Contains(sql, forbidden) {
				t.Errorf("Scans ran %q query while whole_blocks=false: %s", forbidden, sql)
			}
		}
	}

	// Direct BlockProgress while whole_blocks=false must return immediately after checking the switch.
	spy2 := &querySpy{q: w.pool}
	bp, err := BlockProgress(t.Context(), spy2, "acme", "d1", "lan", w.now)
	if err != nil || bp.Enabled {
		t.Fatalf("BlockProgress while off = %+v, %v", bp, err)
	}
	if len(spy2.queries) != 1 {
		t.Errorf("BlockProgress while off ran %d queries (want 1): %v", len(spy2.queries), spy2.queries)
	}

	// SetWholeBlocks(true) must refuse while nobody may get blocks here.
	err = pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
		return SetWholeBlocks(context.WithValue(t.Context(), notInThisVersion{}, true), tx, "acme", true, w.now)
	})
	if !errors.Is(err, ErrWholeBlocksNotReady) {
		t.Errorf("SetWholeBlocks(true) = %v, want ErrWholeBlocksNotReady", err)
	}
	if on, err := WholeBlocksEnabled(t.Context(), w.pool, "acme"); err != nil || on {
		t.Errorf("after refused SetWholeBlocks(true), WholeBlocksEnabled = %v (%v), want false", on, err)
	}
	if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
		return SetWholeBlocks(t.Context(), tx, "acme", false, w.now)
	}); err != nil {
		t.Errorf("SetWholeBlocks(false) failed: %v", err)
	}
	err = pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
		return RequestAllPorts(t.Context(), tx, "acme", "d1", w.now)
	})
	if !errors.Is(err, ErrBlocksOff) {
		t.Fatalf("RequestAllPorts when whole_blocks=false: got %v, want ErrBlocksOff", err)
	}

	// Turn installation switch on (without daily ones): the scheduled scan gets NO block.
	w.enableWholeBlocks()
	j := w.askAlone("d1", "lan")
	if j.GetBlock() != nil {
		t.Fatalf("daily scan got block %+v without daily ones", j.GetBlock())
	}
	w.apply(w.found(j, 0, complete, ports{22: ssh("9.6")}, nil, nil))

	// Manual "Scan every port now" works and sequences through blocks 0..6, skipping blocks covered within 7 days.
	// Pre-cover block 0 and block 1 within 7 days so manual scan starts at block 2!
	for _, n := range []int{0, 1} {
		_, last := profile.BlockBounds(n)
		w.exec(`INSERT INTO block_coverage (org_id, device_id, address_space_id, block_number, covered_to, covered_at) VALUES ('acme', 'd1', 'lan', $1, $2, $3)`, n, last, w.now.Add(-2*day))
	}
	if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
		return RequestAllPorts(t.Context(), tx, "acme", "d1", w.now)
	}); err != nil {
		t.Fatal(err)
	}
	for wantBlock := 2; wantBlock < profile.BlockCount; wantBlock++ {
		jobs := w.issue()
		if len(jobs) != 1 || jobs[0].GetBlock() == nil || !jobs[0].GetBlock().GetOnly() || int(jobs[0].GetBlock().GetNumber()) != wantBlock {
			t.Fatalf("manual step block %d: got jobs %+v", wantBlock, jobs)
		}
		_, last := profile.BlockBounds(wantBlock)
		w.step(time.Minute)
		w.apply(w.blockResult(jobs[0], complete, uint32(last), nil, nil, false, false, false, false))
	}
	st, err := BlockProgress(t.Context(), w.pool, "acme", "d1", "lan", w.now)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Complete || st.TriedPorts != 65535 || st.LastRoundEnded.IsZero() || st.ManualRunning || st.UDPAsked != len(contract.UDPProbes()) {
		t.Errorf("after manual round: %+v", st)
	}
}

func TestIntegrationOldWorkerNeverGetsBlocks(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.enableWholeBlocks()
	// Add a second live worker w2 with supports_blocks = false in lan.
	w.exec(`UPDATE workers SET places = 4, checked_at = 'infinity', supports_blocks = false WHERE org_id = 'acme' AND worker_id = 'w2'`)
	w.exec(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', 'w2', 'lan')`)
	w.exec(`INSERT INTO worker_keys (org_id, worker_id, nkey) VALUES ('acme', 'w2', 'U' || repeat('B', 55))`)

	w.newcomer("d1", home)
	w.apply(w.found(w.askAlone("d1", "lan"), 0, complete, ports{22: ssh("9.6")}, nil, nil))
	w.step(day)

	// Scheduled scan must NOT attach a block because w2 is an old worker.
	j := w.askAlone("d1", "lan")
	if j.GetBlock() != nil {
		t.Fatalf("old worker present in lan, yet job got block: %+v", j.GetBlock())
	}
	// RequestAllPorts must refuse with BlockWhyOldWorker.
	err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
		return RequestAllPorts(t.Context(), tx, "acme", "d1", w.now)
	})
	var ne *ErrBlocksNotEligible
	if !errors.As(err, &ne) || ne.Why != BlockWhyOldWorker {
		t.Fatalf("RequestAllPorts with old worker: got %v, want BlockWhyOldWorker", err)
	}

	// Once w2 upgrades (supports_blocks = true), blocks are allowed.
	w.exec(`UPDATE workers SET supports_blocks = true WHERE org_id = 'acme' AND worker_id = 'w2'`)
	w.apply(w.found(j, 0, complete, ports{22: ssh("9.6")}, nil, nil))
	w.step(day)
	j2 := w.askAlone("d1", "lan")
	if j2.GetBlock() == nil {
		t.Fatal("after all live workers support blocks, expected a block to be attached")
	}
}

func TestIntegrationMachinesMedicalPrintersAndControllerRangesNeverGetBlocks(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.enableWholeBlocks()
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`)
	w.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'e1', 'hq', 'East', 'lan')`)
	w.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'r1', 'hq', 'lan', 'e1', 'attached', '192.0.2.0/24', 'eth0')`)

	// plc (Modbus 502), med (DICOM 104), prt (JetDirect 9100), srv (plain Linux in the same range), srv2 (different range).
	w.newcomer("plc", "192.0.2.10")
	w.exec(`INSERT INTO device_names (org_id, device_id, name, source, first_seen, last_seen) VALUES ('acme', 'plc', 'Boiler PLC', 'user', $1, $1)`, w.now)
	w.apply(w.found(w.askAlone("plc", "lan"), 0, complete, ports{502: {}}, nil, nil))

	w.newcomer("med", "192.0.2.11")
	w.exec(`INSERT INTO device_names (org_id, device_id, name, source, first_seen, last_seen) VALUES ('acme', 'med', 'Infusion Pump', 'user', $1, $1)`, w.now)
	w.apply(w.found(w.askAlone("med", "lan"), 0, complete, ports{104: {}}, nil, nil))

	w.newcomer("prt", "192.0.2.12")
	w.apply(w.found(w.askAlone("prt", "lan"), 0, complete, ports{9100: {}}, nil, nil))

	w.newcomer("srv", "192.0.2.20")
	w.apply(w.found(w.askAlone("srv", "lan"), 0, complete, ports{22: ssh("9.6")}, nil, nil))

	w.newcomer("srv2", "198.51.100.20")
	w.apply(w.found(w.askAlone("srv2", "lan"), 0, complete, ports{22: ssh("9.6")}, nil, nil))

	w.step(day)

	for id, wantWhy := range map[string]BlockWhy{
		"plc":  BlockWhyMachine,
		"med":  BlockWhyMachine,
		"prt":  BlockWhyPrinter,
		"srv":  BlockWhyRangeController,
		"srv2": BlockWhyNone,
	} {
		st, err := BlockProgress(t.Context(), w.pool, "acme", identity.DeviceID(id), "lan", w.now)
		if err != nil {
			t.Fatal(err)
		}
		if st.WhyNot != wantWhy {
			t.Errorf("%s: WhyNot = %q, want %q", id, st.WhyNot, wantWhy)
		}
		if id == "srv" && st.BlockerName != "Infusion Pump" && st.BlockerName != "Boiler PLC" {
			t.Errorf("srv blocker = %q, want Infusion Pump or Boiler PLC", st.BlockerName)
		}
		j := w.askAlone(id, "lan")
		if wantWhy != BlockWhyNone && j.GetBlock() != nil {
			t.Errorf("%s (%s) must never get a block, got %+v", id, wantWhy, j.GetBlock())
		}
		if wantWhy == BlockWhyNone && j.GetBlock() == nil {
			t.Errorf("%s should get a block", id)
		}
	}

	// Overriding the range lets srv get blocks while plc still never gets blocks.
	w.exec(`UPDATE ranges SET whole_blocks_override = true WHERE org_id = 'acme' AND range_id = 'r1'`)
	stSrv, _ := BlockProgress(t.Context(), w.pool, "acme", "srv", "lan", w.now)
	stPLC, _ := BlockProgress(t.Context(), w.pool, "acme", "plc", "lan", w.now)
	if stSrv.WhyNot != BlockWhyNone {
		t.Errorf("after range override, srv WhyNot = %q, want none", stSrv.WhyNot)
	}
	if stPLC.WhyNot != BlockWhyMachine {
		t.Errorf("after range override, plc WhyNot = %q, want machine", stPLC.WhyNot)
	}
}

func TestIntegrationHalfSlotCapAndPriorityForNewAndRequested(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.enableWholeBlocks()
	// Worker has 4 places -> at most 2 block jobs at once; 2 places remain for requested / new / ordinary.
	w.exec(`UPDATE workers SET places = 4 WHERE org_id = 'acme' AND worker_id = 'w1'`)

	for i := 1; i <= 5; i++ {
		id := fmt.Sprintf("d%d", i)
		w.newcomer(id, fmt.Sprintf("192.0.2.%d", 10+i))
	}
	// Complete initial scans so they are eligible for daily blocks tomorrow.
	for i := 1; i <= 5; i++ {
		id := fmt.Sprintf("d%d", i)
		w.apply(w.found(w.askAlone(id, "lan"), 0, complete, ports{22: ssh("9.6")}, nil, nil))
	}
	w.step(day + time.Hour)

	// Add a brand-new device dnew right now: it must go first and MUST NOT get a block.
	w.newcomer("dnew", "192.0.2.99")
	w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason, asked_at) VALUES ('acme', 'dnew', 'lan', $1, 'new_device', $1)
		ON CONFLICT (org_id, device_id, address_space_id) DO UPDATE SET due_at = $1, reason = 'new_device', asked_at = $1`, w.now)

	jobs := w.issue()
	blocks := 0
	sawNew := false
	for _, j := range jobs {
		if j.GetBlock() != nil {
			blocks++
		}
		if j.GetDeviceId() == "dnew" {
			sawNew = true
			if j.GetBlock() != nil {
				t.Errorf("new device dnew must never get a block on its first scan: %+v", j.GetBlock())
			}
		}
	}
	if !sawNew {
		t.Errorf("new device dnew did not go first (got %d jobs)", len(jobs))
	}
	if blocks > 2 {
		t.Errorf("blocks issued = %d, exceeds half of 4 places (max 2)", blocks)
	}
}

func TestIntegrationStoppedBlockCooldownHarmEscalationRangeStopAndClosingWait(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.enableWholeBlocks()
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`)
	w.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'e1', 'hq', 'East', 'lan')`)
	w.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'r1', 'hq', 'lan', 'e1', 'attached', '192.0.2.0/24', 'eth0')`)

	// Non-sleeper device d1 + two neighbors d2, d3 in the same range, plus sleeper device dsleep.
	for i, id := range []string{"d1", "d2", "d3", "dsleep"} {
		w.newcomer(id, fmt.Sprintf("192.0.2.%d", 30+i))
		w.apply(w.found(w.askAlone(id, "lan"), 0, complete, ports{22: ssh("9.6"), 80: {Protocol: "http"}}, nil, nil))
	}
	// Mark dsleep as having been silent in an ordinary scan 2 days ago.
	w.step(day)
	w.apply(w.found(w.askAlone("dsleep", "lan"), 0, complete, nil, nil, nil)) // silent ordinary scan
	w.step(day)
	w.apply(w.found(w.askAlone("dsleep", "lan"), 0, complete, ports{22: ssh("9.6"), 80: {Protocol: "http"}}, nil, nil))
	w.step(day)

	// 1) Sleeper stops during block -> paused 1 hour only, harm_count stays 0.
	js := w.askAlone("dsleep", "lan")
	if js.GetBlock() == nil {
		t.Fatal("dsleep did not get a block")
	}
	w.apply(w.found(js, 0, complete, ports{22: ssh("9.6"), 80: {Protocol: "http"}}, nil, nil))
	w.apply(w.blockResult(js, cutShort, 250, nil, nil, true, false, false, false))
	var harm int
	var quarter, off bool
	if err := w.pool.QueryRow(t.Context(), `SELECT harm_count, quarter_pace, blocked_off FROM device_block_state WHERE org_id = 'acme' AND device_id = 'dsleep'`).Scan(&harm, &quarter, &off); err != nil {
		t.Fatal(err)
	}
	if harm != 0 || quarter || off {
		t.Errorf("sleeper should only pause: harm=%d quarter=%v off=%v", harm, quarter, off)
	}

	// 2) Non-sleeper d1 stops 1st time -> paused 24h, quarter_pace=true, AND closings wait at least 1 hour!
	j1 := w.askAlone("d1", "lan")
	if j1.GetBlock() == nil || j1.GetBlock().GetRate() != 50 {
		t.Fatalf("d1 1st block = %+v, want full pace 50/s", j1.GetBlock())
	}
	w.apply(w.found(j1, 0, complete, ports{22: ssh("9.6"), 80: {Protocol: "http"}}, nil, nil))
	w.apply(w.blockResult(j1, cutShort, 250, nil, nil, true, false, false, false))

	// 20 minutes after stopped block (still < 1h), port 80 is refused while 22 stays open -> MUST WAIT (1h closing hold)!
	w.step(20 * time.Minute)
	jClose := w.askAlone("d1", "lan")
	if jClose.GetBlock() != nil {
		t.Fatalf("d1 must be paused after stopped block, got %+v", jClose.GetBlock())
	}
	w.apply(w.found(jClose, 0, complete, ports{22: ssh("9.6")}, []uint16{80}, nil))
	w.want("closing held within 1h after stopped block", `SELECT count(*) FROM active_services WHERE device_id = 'd1' AND port = 80`, "1")

	// After > 1 hour, another look confirming port 80 refused closes it.
	w.step(50 * time.Minute)
	jClose2 := w.askAlone("d1", "lan")
	w.apply(w.found(jClose2, 0, complete, ports{22: ssh("9.6")}, []uint16{80}, nil))
	w.want("closing settles after 1h", `SELECT count(*) FROM active_services WHERE device_id = 'd1' AND port = 80`, "0")

	// After 24h pause, d1 gets its 2nd block at quarter pace (12/s, conc 5), and stops again -> paused 7d.
	w.step(24 * time.Hour)
	j2 := w.askAlone("d1", "lan")
	if j2.GetBlock() == nil || j2.GetBlock().GetRate() != 12 || j2.GetBlock().GetConcurrency() != 5 {
		t.Fatalf("d1 2nd block after harm = %+v, want quarter pace 12/5", j2.GetBlock())
	}
	w.apply(w.found(j2, 0, complete, ports{22: ssh("9.6")}, nil, nil))
	w.apply(w.blockResult(j2, cutShort, 500, nil, nil, true, false, false, false))
	stMid, _ := BlockProgress(t.Context(), w.pool, "acme", "d1", "lan", w.now.Add(2*day))
	if stMid.WhyNot != BlockWhyPaused {
		t.Errorf("after 2nd harm, day +2 WhyNot = %q, want paused (7d)", stMid.WhyNot)
	}

	// After 7d pause, d1 stops a 3rd time -> blocked_off = true until ResetDeviceBlocks.
	w.step(day)
	w.apply(w.found(w.askAlone("d1", "lan"), 0, complete, ports{22: ssh("9.6")}, nil, nil)) // it's well again
	w.step(6*day + time.Hour)
	j3 := w.askAlone("d1", "lan")
	if j3.GetBlock() == nil {
		t.Fatal("d1 3rd block should run after 7d pause")
	}
	w.apply(w.found(j3, 0, complete, ports{22: ssh("9.6")}, nil, nil))
	w.apply(w.blockResult(j3, cutShort, 750, nil, nil, true, false, false, false))
	stOff, _ := BlockProgress(t.Context(), w.pool, "acme", "d1", "lan", w.now.Add(30*day))
	if stOff.WhyNot != BlockWhyHarmSuspected {
		t.Errorf("after 3rd harm, WhyNot = %q, want harm_suspected", stOff.WhyNot)
	}

	// 3) Three non-sleeper failures in the same range within 1 hour with w1 -> 24h block_stops row for 192.0.2.0/24!
	// d1 just failed now; fail d2 and d3 within 10 minutes.
	w.step(5 * time.Minute)
	for _, id := range []string{"d2", "d3"} {
		jb := w.askAlone(id, "lan")
		if jb.GetBlock() == nil {
			t.Fatalf("%s did not get a block", id)
		}
		w.apply(w.found(jb, 0, complete, ports{22: ssh("9.6")}, nil, nil))
		w.apply(w.blockResult(jb, cutShort, 250, nil, nil, true, false, false, false))
	}
	var stopCount int
	if err := w.pool.QueryRow(t.Context(), `SELECT count(*) FROM block_stops WHERE org_id = 'acme' AND address_space_id = 'lan' AND cidr = '192.0.2.0/24' AND until_at > $1`, w.now.Add(23*time.Hour)).Scan(&stopCount); err != nil || stopCount < 1 {
		t.Errorf("expected 24h range block_stop after 3 non-sleeper failures in 1h, got count=%d err=%v", stopCount, err)
	}
}

func TestIntegrationOneDeviceAllOpenPortsRefusedWaitsAtOnce(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.enableWholeBlocks()
	w.newcomer("d1", home)
	w.apply(w.found(w.askAlone("d1", "lan"), 0, complete, ports{22: ssh("9.6"), 80: {Protocol: "http"}}, nil, nil))
	w.step(day)

	// One device alone has ALL previously open TCP ports (22 and 80) refused with zero open -> held at once!
	w.apply(w.found(w.askAlone("d1", "lan"), 0, complete, nil, []uint16{22, 80}, nil))
	w.clean()
	w.want("held immediately on one device alone", `SELECT count(*) FROM active_services WHERE device_id = 'd1'`, "2")

	// 15 minutes later, still all refused -> still held.
	w.step(lookAgain)
	w.apply(w.found(w.askAlone("d1", "lan"), 0, complete, nil, []uint16{22, 80}, nil))
	w.clean()
	w.want("still held at 15 minutes", `SELECT count(*) FROM active_services WHERE device_id = 'd1'`, "2")

	// However long that goes on, nothing closes, and people hear once that something shuts the worker out.
	for range 8 {
		w.step(day)
		w.apply(w.found(w.askAlone("d1", "lan"), 0, complete, nil, []uint16{22, 80}, nil))
		w.clean()
		w.roundNews()
	}
	w.want("still held after a week", `SELECT count(*) FROM active_services WHERE device_id = 'd1'`, "2")
	if n := len(w.toldOf("worker.shut_out")); n != 1 {
		t.Errorf("in a week, people heard %d times that the worker is shut out, want once", n)
	}

	// One port answers again, so the other one has really closed.
	w.step(day)
	w.apply(w.found(w.askAlone("d1", "lan"), 0, complete, ports{22: ssh("9.6")}, []uint16{80}, nil))
	w.clean()
	w.want("once one of them answers", `SELECT port FROM active_services WHERE device_id = 'd1'`, "22")
}
