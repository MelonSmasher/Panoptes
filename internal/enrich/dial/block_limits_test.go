package dial

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

func TestLimitsBlockStopsAndStaleCutoff(t *testing.T) {
	t.Parallel()
	now := 10 * time.Second
	l := &Limits{clock: func() time.Duration { return now }}
	ip := netip.MustParseAddr("198.51.100.10")
	other := netip.MustParseAddr("198.51.100.20")

	l.Set(now, map[string][]netip.Prefix{"lan": {}})
	// Before SetBlocks has ever been called, CheckBlock returns ErrOutdated.
	if err := l.CheckBlock("lan", ip); !errors.Is(err, ErrOutdated) {
		t.Fatalf("before SetBlocks: got %v, want ErrOutdated", err)
	}

	// Blocks off for the space stops every IP.
	l.SetBlocks(now, map[string]BlockStops{"lan": {Off: true}})
	if err := l.CheckBlock("lan", ip); !errors.Is(err, ErrBlockStopped) {
		t.Fatalf("blocks off: got %v, want ErrBlockStopped", err)
	}
	// Regular Check still allows ordinary scans.
	if err := l.Check("lan", ip); err != nil {
		t.Fatalf("regular Check affected by blocks off: %v", err)
	}

	// Range/device block exclusion stops only matching IPs.
	l.SetBlocks(now, map[string]BlockStops{
		"lan": {Off: false, Exclusions: []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")}},
	})
	if err := l.CheckBlock("lan", ip); !errors.Is(err, ErrBlockStopped) {
		t.Errorf("excluded IP: got %v, want ErrBlockStopped", err)
	}
	if err := l.CheckBlock("lan", other); err != nil {
		t.Errorf("other IP: got %v, want nil", err)
	}

	// Stale after MaxAge (75s) returns ErrOutdated and ends blocks.
	now += MaxAge
	if err := l.CheckBlock("lan", other); !errors.Is(err, ErrOutdated) {
		t.Errorf("after MaxAge: got %v, want ErrOutdated", err)
	}
}

func TestForBlockSharesRoutedLimiterAndEnforcesBlockStops(t *testing.T) {
	t.Parallel()
	now := 10 * time.Second
	l := &Limits{clock: func() time.Duration { return now }}
	l.Set(now, map[string][]netip.Prefix{"lan": {}})
	l.SetBlocks(now, map[string]BlockStops{"lan": {Off: false}})

	g, err := NewGate(Config{
		Own:    func(context.Context) ([]netip.Prefix, error) { return nil, nil },
		Limits: l,
		Nets:   func() []netip.Prefix { return nil }, // force routed path
	})
	if err != nil {
		t.Fatal(err)
	}
	g.SetRouted(map[string]int{"lan": 600}) // 10/s

	ip := netip.MustParseAddr("198.51.100.42")
	job := &enrichv1.Job{
		JobId:          "j1",
		OrgId:          "acme",
		AddressSpaceId: "lan",
		DeviceId:       "d1",
		IssuedAt:       timestamppb.Now(),
		StartBefore:    timestamppb.New(time.Now().Add(time.Hour)),
		Targets:        []*enrichv1.Target{{Ip: ip.AsSlice(), Generation: 1}},
		Profile: &enrichv1.Profile{
			Name: "default", TcpPorts: []*enrichv1.PortRange{{First: 80, Last: 80}},
			Rate: 50, Concurrency: 20, ConnectTimeout: durationpb.New(time.Second), TimeLimit: durationpb.New(time.Minute),
		},
		Block: &enrichv1.Block{
			Number: 1, StartPort: 9363, EndPort: 10000, Rate: 12, Concurrency: 5,
			TimeLimit: durationpb.New(time.Hour),
		},
	}
	d, err := g.For(t.Context(), job)
	if err != nil {
		t.Fatal(err)
	}
	bd := d.ForBlock(job, nil)
	if bd.gate != d.gate {
		t.Fatal("block dialer does not share Gate (and shared routed limiter)")
	}
	if cap(bd.slots) != 5 {
		t.Errorf("block concurrency = %d, want 5 (quarter pace)", cap(bd.slots))
	}
	if err := bd.Check(ip); err != nil {
		t.Errorf("Check before stop: %v", err)
	}
	// Turning blocks off stops the block dialer immediately without stopping ordinary scans.
	l.SetBlocks(now+time.Second, map[string]BlockStops{"lan": {Off: true}})
	if err := bd.Check(ip); !errors.Is(err, ErrBlockStopped) {
		t.Errorf("block dialer Check after blocks off: %v, want ErrBlockStopped", err)
	}
	if err := d.Check(ip); err != nil {
		t.Errorf("ordinary dialer Check affected by blocks off: %v", err)
	}
}

// Whoever has a connection of a block to a port that's only listened to can't write to it, and neither can the comparison.
func TestABlocksDialerDoesntWriteWhereItOnlyListens(t *testing.T) {
	t.Parallel()
	limits := nothingExcluded()
	limits.SetBlocks(Moment()+24*time.Hour, map[string]BlockStops{"lan": {}})
	d := dialer(t, Config{Limits: limits}, job("192.0.2.10"))
	b := d.ForBlock(job("192.0.2.10"), func(port uint16) bool { return port == 80 })
	c, _, err := opened(t, b, "192.0.2.10", false) // on port 80
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte("x")); !errors.Is(err, ErrReadOnly) {
		t.Errorf("writing to it: %v, want ErrReadOnly", err)
	}
	if only, ok := c.(interface{ ReadOnly() bool }); !ok || !only.ReadOnly() {
		t.Error("the connection doesn't say that nothing may be written to it")
	}
	if b.Controls(job("192.0.2.10")).listens == nil {
		t.Error("the controls of a block get questions where the device gets none")
	}
	if d.listens != nil {
		t.Error("the dialer of the first phase has the block's rules")
	}
}
