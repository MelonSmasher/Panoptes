package scan

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

type blockFakeDialer struct {
	mu          sync.Mutex
	open        map[uint16]bool
	silent      map[uint16]bool
	stopAfter   int32 // after this many non-sign dials, host stops answering everything
	dials       atomic.Int32
	signChecks  atomic.Int32
	knocked     atomic.Bool
	blockErr    atomic.Pointer[error]
	stopBlockAt int32 // after this many non-sign dials, set ErrBlockStopped
	dialOrder   []uint16
}

func (f *blockFakeDialer) Check(netip.Addr) error                  { return nil }
func (f *blockFakeDialer) Route(context.Context, netip.Addr) error { return nil }
func (f *blockFakeDialer) KnockNear(context.Context, netip.Addr)   { f.knocked.Store(true) }
func (f *blockFakeDialer) CheckBlock(netip.Addr) error {
	if p := f.blockErr.Load(); p != nil {
		return *p
	}
	return nil
}

func (f *blockFakeDialer) TCP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	isSign := ctx.Value(signOfLife{}) != nil
	if !isSign {
		if p := f.blockErr.Load(); p != nil {
			return nil, *p
		}
		n := f.dials.Add(1)
		if f.stopBlockAt > 0 && n >= f.stopBlockAt {
			err := dial.ErrBlockStopped
			f.blockErr.Store(&err)
			return nil, err
		}
		f.mu.Lock()
		f.dialOrder = append(f.dialOrder, to.Port())
		f.mu.Unlock()
	} else {
		f.signChecks.Add(1)
	}
	if f.stopAfter > 0 && f.dials.Load() >= f.stopAfter {
		return nil, dial.ErrSilent
	}
	f.mu.Lock()
	isOpen := f.open[to.Port()]
	isSilent := f.silent[to.Port()]
	f.mu.Unlock()
	if isOpen {
		a, b := net.Pipe()
		_ = b.Close()
		return a, nil
	}
	if isSilent {
		return nil, dial.ErrSilent
	}
	return nil, dial.ErrClosed
}

type blockFakeProber struct {
	mu        sync.Mutex
	tcpCalls  []uint16
	listCalls []uint16
	protocols map[uint16]string
}

func (p *blockFakeProber) TCP(_ context.Context, c net.Conn, to netip.AddrPort) *enrichv1.Service {
	_ = c.Close()
	p.mu.Lock()
	p.tcpCalls = append(p.tcpCalls, to.Port())
	proto := p.protocols[to.Port()]
	p.mu.Unlock()
	return &enrichv1.Service{Protocol: proto}
}

func (p *blockFakeProber) Listen(_ context.Context, c net.Conn, to netip.AddrPort) *enrichv1.Service {
	_ = c.Close()
	p.mu.Lock()
	p.listCalls = append(p.listCalls, to.Port())
	proto := p.protocols[to.Port()]
	p.mu.Unlock()
	return &enrichv1.Service{Protocol: proto}
}

func (p *blockFakeProber) Usual(uint16, enrichv1.Question) bool { return false }
func (p *blockFakeProber) More(context.Context, netip.AddrPort, []enrichv1.Question) contract.More {
	return contract.More{}
}
func (p *blockFakeProber) Named(context.Context, netip.AddrPort, string, bool) (*enrichv1.Service, error) {
	return nil, dial.ErrSilent
}
func (p *blockFakeProber) Site(context.Context, netip.AddrPort, string, bool) (*enrichv1.Site, string, error) {
	return nil, "", dial.ErrSilent
}
func (p *blockFakeProber) UDP(context.Context, netip.Addr, enrichv1.UdpProbe) (*enrichv1.Service, error) {
	return nil, dial.ErrSilent
}

func blockTestJob(ip netip.Addr, b *enrichv1.Block) *enrichv1.Job {
	return &enrichv1.Job{
		JobId:          "job-block-1",
		OrgId:          "acme",
		AddressSpaceId: "lan",
		DeviceId:       "dev-1",
		IssuedAt:       timestamppb.Now(),
		StartBefore:    timestamppb.New(time.Now().Add(time.Hour)),
		Targets:        []*enrichv1.Target{{Ip: ip.AsSlice(), Generation: 1}},
		Profile: &enrichv1.Profile{
			Name: "default", TcpPorts: []*enrichv1.PortRange{{First: 80, Last: 80}, {First: 443, Last: 443}},
			Identify: true, Rate: 500, Concurrency: 10,
			ConnectTimeout: durationpb.New(time.Second), TimeLimit: durationpb.New(5 * time.Minute),
		},
		Block: b,
	}
}

func TestBlockTwoPhaseSeparateRunOrderedPiecesAndSignOfLife(t *testing.T) {
	origPatience := patience
	patience = []time.Duration{time.Millisecond, time.Millisecond}
	defer func() { patience = origPatience }()

	ip := netip.MustParseAddr("198.51.100.10")
	d := &blockFakeDialer{open: map[uint16]bool{80: true, 41235: true}}
	p := &blockFakeProber{protocols: map[uint16]string{80: "http", 41235: "http"}}
	job := blockTestJob(ip, &enrichv1.Block{
		Number: 4, StartPort: 41000, EndPort: 41599, Rate: 500, Concurrency: 10,
		TimeLimit: durationpb.New(5 * time.Minute),
	})
	if err := contract.CheckJob(job); err != nil {
		t.Fatal(err)
	}

	var results []*enrichv1.Result
	err := Run(t.Context(), job, d, p, nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), func(r *enrichv1.Result) error {
		if err := contract.CheckResult(r); err != nil {
			t.Errorf("CheckResult failed: %v", err)
		}
		if err := contract.CheckAnswers(job, r); err != nil {
			t.Errorf("CheckAnswers failed: %v", err)
		}
		results = append(results, r)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	var p1Run, blockRun string
	var blockOutcome enrichv1.JobOutcome
	var covered uint32
	var unchecked bool
	var foundBlock41235 bool
	for _, r := range results {
		if !r.GetBlock() {
			p1Run = r.GetRunId()
		} else {
			blockRun = r.GetRunId()
			if r.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_UNSPECIFIED {
				blockOutcome = r.GetOutcome()
				covered = r.GetBlockCoveredTo()
				unchecked = r.GetBlockUnchecked()
			}
			for _, tr := range r.GetTargets() {
				for _, svc := range tr.GetServices() {
					if svc.GetPort() == 41235 {
						foundBlock41235 = true
					}
				}
			}
		}
	}
	if p1Run == "" || blockRun == "" || p1Run == blockRun {
		t.Fatalf("expected distinct run_ids for phase1 (%q) and block (%q)", p1Run, blockRun)
	}
	if blockOutcome != enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE || covered != 41599 || unchecked || !foundBlock41235 {
		t.Errorf("block outcome=%v covered=%d unchecked=%v found41235=%v", blockOutcome, covered, unchecked, foundBlock41235)
	}
	// Ordered 250-port pieces: ports in piece 0 (41000..41249) must all be dialed before piece 2 (41500..41599).
	d.mu.Lock()
	order := slices.Clone(d.dialOrder)
	d.mu.Unlock()
	lastPiece0, firstPiece2 := -1, len(order)
	for i, port := range order {
		if port >= 41000 && port < 41250 {
			lastPiece0 = i
		}
		if port >= 41500 && port <= 41599 && firstPiece2 == len(order) {
			firstPiece2 = i
		}
	}
	if lastPiece0 >= firstPiece2 {
		t.Errorf("pieces were not ordered: last of piece 0 at %d, first of piece 2 at %d", lastPiece0, firstPiece2)
	}
}

func TestBlockStopsAndRollsBackUnconfirmedPieceWhenDeviceStopsAnswering(t *testing.T) {
	origPatience := patience
	patience = []time.Duration{time.Millisecond, time.Millisecond}
	defer func() { patience = origPatience }()

	ip := netip.MustParseAddr("198.51.100.11")
	// Phase 1 tries 2 ports (80, 443). Piece 0 tries 250 ports (41000..41249) and passes sign of life.
	// During piece 1 (after 300 dials), host hangs and stops answering everything.
	d := &blockFakeDialer{open: map[uint16]bool{80: true}, stopAfter: 300}
	p := &blockFakeProber{protocols: map[uint16]string{80: "http"}}
	job := blockTestJob(ip, &enrichv1.Block{
		Number: 4, StartPort: 41000, EndPort: 41749, Rate: 500, Concurrency: 10,
		TimeLimit: durationpb.New(5 * time.Minute),
	})

	var blockRes []*enrichv1.Result
	err := Run(t.Context(), job, d, p, nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), func(r *enrichv1.Result) error {
		if r.GetBlock() {
			blockRes = append(blockRes, r)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var stopped bool
	var covered uint32
	var outcome enrichv1.JobOutcome
	for _, r := range blockRes {
		if r.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_UNSPECIFIED {
			outcome = r.GetOutcome()
			covered = r.GetBlockCoveredTo()
		}
		for _, tr := range r.GetTargets() {
			stopped = stopped || tr.GetStoppedAnswering()
		}
	}
	if !stopped || outcome != enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT || covered != 41249 {
		t.Errorf("stopped=%v outcome=%v covered=%d, want stopped=true CUT_SHORT covered=41249", stopped, outcome, covered)
	}
}

func TestBlockEarlySignOfLifeAfter60ConsecutiveSilentAttempts(t *testing.T) {
	origPatience := patience
	patience = []time.Duration{time.Millisecond, time.Millisecond}
	defer func() { patience = origPatience }()

	ip := netip.MustParseAddr("198.51.100.12")
	silent := map[uint16]bool{}
	for port := uint16(41000); port <= 41249; port++ {
		silent[port] = true
	}
	// Host answers port 80 in phase 1, then drops all block ports AND stops answering port 80 after 50 dials.
	// Early check at 60 silent attempts must catch it well before 250 ports.
	d := &blockFakeDialer{open: map[uint16]bool{80: true}, silent: silent, stopAfter: 50}
	p := &blockFakeProber{protocols: map[uint16]string{80: "http"}}
	job := blockTestJob(ip, &enrichv1.Block{
		Number: 4, StartPort: 41000, EndPort: 41249, Rate: 500, Concurrency: 1,
		TimeLimit: durationpb.New(5 * time.Minute),
	})

	var stopped bool
	if err := Run(t.Context(), job, d, p, nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), func(r *enrichv1.Result) error {
		if r.GetBlock() {
			for _, tr := range r.GetTargets() {
				stopped = stopped || tr.GetStoppedAnswering()
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !stopped {
		t.Fatal("expected early sign-of-life check to stop the block")
	}
	if dials := d.dials.Load(); dials > 100 {
		t.Errorf("early sign-of-life should have stopped around 60 silent attempts, got %d dials", dials)
	}
}

func TestBlockTakesEverythingAbortsAt33WordlessPortsAndStoresZeroServices(t *testing.T) {
	origPatience := patience
	patience = []time.Duration{time.Millisecond, time.Millisecond}
	defer func() { patience = origPatience }()

	ip := netip.MustParseAddr("198.51.100.13")
	open := map[uint16]bool{80: true}
	for port := uint16(41000); port < 41050; port++ {
		open[port] = true
	}
	d := &blockFakeDialer{open: open}
	// Port 80 speaks HTTP; ports 41000..41049 say nothing (wordless).
	p := &blockFakeProber{protocols: map[uint16]string{80: "http"}}
	job := blockTestJob(ip, &enrichv1.Block{
		Number: 4, StartPort: 41000, EndPort: 41249, Rate: 500, Concurrency: 4,
		TimeLimit: durationpb.New(5 * time.Minute),
	})

	var takesAll bool
	var blockServices int
	var covered uint32
	if err := Run(t.Context(), job, d, p, nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), func(r *enrichv1.Result) error {
		if err := contract.CheckResult(r); err != nil {
			t.Errorf("CheckResult failed: %v", err)
		}
		if r.GetBlock() {
			takesAll = takesAll || r.GetBlockTakesEverything()
			covered = r.GetBlockCoveredTo()
			for _, tr := range r.GetTargets() {
				blockServices += len(tr.GetServices())
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !takesAll || blockServices != 0 || covered != 0 {
		t.Errorf("takesAll=%v blockServices=%d covered=%d, want true, 0, 0", takesAll, blockServices, covered)
	}
}

func TestBlockListenOnlyOnNonUsualPorts(t *testing.T) {
	origPatience := patience
	patience = []time.Duration{time.Millisecond, time.Millisecond}
	defer func() { patience = origPatience }()

	ip := netip.MustParseAddr("198.51.100.14")
	d := &blockFakeDialer{open: map[uint16]bool{80: true, 41235: true}}
	p := &blockFakeProber{protocols: map[uint16]string{80: "http"}}
	job := blockTestJob(ip, &enrichv1.Block{
		Number: 4, StartPort: 41230, EndPort: 41240, Rate: 500, Concurrency: 4,
		ListenOnly: true, TimeLimit: durationpb.New(5 * time.Minute),
	})

	if err := Run(t.Context(), job, d, p, nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), func(*enrichv1.Result) error {
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if slices.Contains(p.tcpCalls, 41235) {
		t.Errorf("listen-only block sent active TCP probe to unusual port 41235 (tcpCalls=%v)", p.tcpCalls)
	}
	if !slices.Contains(p.listCalls, 41235) {
		t.Errorf("listen-only block did not call Listen on port 41235 (listCalls=%v)", p.listCalls)
	}
}

func TestBlockSkipsMachineAndPrinterDetectedInPhase1(t *testing.T) {
	for name, port := range map[string]uint16{"controller": 502, "medical": 104, "printer": 9100} {
		t.Run(name, func(t *testing.T) {
			ip := netip.MustParseAddr("198.51.100.15")
			d := &blockFakeDialer{open: map[uint16]bool{port: true}}
			p := &blockFakeProber{}
			job := blockTestJob(ip, &enrichv1.Block{
				Number: 4, StartPort: 41000, EndPort: 41050, Rate: 500, Concurrency: 4,
				TimeLimit: durationpb.New(5 * time.Minute),
			})
			job.Profile.TcpPorts = []*enrichv1.PortRange{{First: uint32(port), Last: uint32(port)}}
			var blockOutcome enrichv1.JobOutcome
			if err := Run(t.Context(), job, d, p, nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), func(r *enrichv1.Result) error {
				if r.GetBlock() && r.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_UNSPECIFIED {
					blockOutcome = r.GetOutcome()
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if blockOutcome != enrichv1.JobOutcome_JOB_OUTCOME_REFUSED {
				t.Errorf("%s (port %d): block outcome = %v, want REFUSED", name, port, blockOutcome)
			}
			if d.dials.Load() > 2 {
				t.Errorf("%s: block dialed %d ports, want only phase 1", name, d.dials.Load())
			}
		})
	}
}

func TestBlockRefusedPortSignOfLifeMarksUnchecked(t *testing.T) {
	origPatience := patience
	patience = []time.Duration{time.Millisecond, time.Millisecond}
	defer func() { patience = origPatience }()

	ip := netip.MustParseAddr("198.51.100.16")
	// No open ports at all: all ports return ErrClosed.
	d := &blockFakeDialer{open: map[uint16]bool{}}
	p := &blockFakeProber{}
	job := blockTestJob(ip, &enrichv1.Block{
		Number: 4, StartPort: 41000, EndPort: 41099, Rate: 500, Concurrency: 4,
		TimeLimit: durationpb.New(5 * time.Minute),
	})

	var unchecked bool
	var covered uint32
	if err := Run(t.Context(), job, d, p, nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), func(r *enrichv1.Result) error {
		if r.GetBlock() && r.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_UNSPECIFIED {
			unchecked = r.GetBlockUnchecked()
			covered = r.GetBlockCoveredTo()
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !unchecked || covered != 41099 {
		t.Errorf("refused-only sign of life: unchecked=%v covered=%d, want true and 41099", unchecked, covered)
	}
}

func TestBlockStopInterruptsRunningBlockAndStandaloneKnocksNear(t *testing.T) {
	origPatience := patience
	patience = []time.Duration{time.Millisecond, time.Millisecond}
	defer func() { patience = origPatience }()

	ip := netip.MustParseAddr("198.51.100.17")
	// Standalone block: skips phase 1, calls KnockNear, probes known port 80, stops when ErrBlockStopped fires mid-piece 1.
	d := &blockFakeDialer{open: map[uint16]bool{80: true}, stopBlockAt: 280}
	p := &blockFakeProber{protocols: map[uint16]string{80: "http"}}
	job := blockTestJob(ip, &enrichv1.Block{
		Number: 4, StartPort: 41000, EndPort: 41599, Rate: 500, Concurrency: 4,
		Only: true, TimeLimit: durationpb.New(5 * time.Minute),
	})
	job.Profile.TcpPorts = nil
	job.KnownPorts = []*enrichv1.KnownPort{{Transport: tcp, Port: 80, Protocol: "http"}}
	if err := contract.CheckJob(job); err != nil {
		t.Fatal(err)
	}

	var sawPhase1, blockStopped bool
	var covered uint32
	if err := Run(t.Context(), job, d, p, nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), func(r *enrichv1.Result) error {
		if !r.GetBlock() {
			sawPhase1 = true
		} else if r.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_UNSPECIFIED {
			blockStopped = r.GetBlockStopped()
			covered = r.GetBlockCoveredTo()
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if sawPhase1 {
		t.Error("standalone block ran phase 1")
	}
	if !d.knocked.Load() {
		t.Error("standalone block did not call KnockNear")
	}
	if !blockStopped || covered != 41249 {
		t.Errorf("blockStopped=%v covered=%d, want true and 41249", blockStopped, covered)
	}
}
