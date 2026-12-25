package collect

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultConntrackShare is how much of the free part of the host's connection tracking table
// the collectors may fill, unless the config says otherwise.
const DefaultConntrackShare = 0.25

// conntrackTable is the state of the kernel's connection tracking table.
type conntrackTable struct {
	// tracked is false on a host that doesn't track connections. Nothing can fill up then.
	tracked  bool
	max, now int
	// How long the kernel keeps the entry of a SYN and of an echo request.
	synTimeout, icmpTimeout time.Duration
}

func readConntrack() (conntrackTable, error) {
	read := func(name string) (int, error) {
		b, err := os.ReadFile("/proc/sys/net/netfilter/" + name) //nolint:gosec // the names are the ones below
		if err != nil {
			return 0, err
		}
		return strconv.Atoi(strings.TrimSpace(string(b)))
	}
	var t conntrackTable
	var syn, icmp int
	for name, value := range map[string]*int{
		"nf_conntrack_max":                  &t.max,
		"nf_conntrack_count":                &t.now,
		"nf_conntrack_tcp_timeout_syn_sent": &syn,
		"nf_conntrack_icmp_timeout":         &icmp,
	} {
		n, err := read(name)
		if errors.Is(err, fs.ErrNotExist) {
			return conntrackTable{}, nil
		}
		if err != nil {
			return conntrackTable{}, fmt.Errorf("reading how full the connection tracking table is: %w", err)
		}
		*value = n
	}
	t.tracked = t.max > 0 // zero means there's no limit
	t.synTimeout, t.icmpTimeout = time.Duration(syn)*time.Second, time.Duration(icmp)*time.Second
	return t, nil
}

// entries keeps the collectors from filling up the host's connection tracking table. When
// that's full, the kernel drops every new connection of the host: the bus, the published
// ports, everything.
//
// Each probe leaves an entry that lives until its timeout, whether or not anyone answers.
// So it counts the entries that all runs together may still have there, and lets a new one
// in only while that's under a share of what the table has free. The kernel's own count
// includes these entries, which makes the share a bit smaller than it says, never larger.
type entries struct {
	clk  Clock
	read func() (conntrackTable, error)

	turn chan struct{} // held by the caller that's waiting for room, so that they queue

	mu     sync.Mutex
	share  float64
	table  conntrackTable
	readAt time.Time
	held   int
	start  time.Time
	ends   map[int64]int // how many of the held entries end in each second after start
	letGo  int64         // the last second whose entries have been let go
}

func newEntries(clk Clock, read func() (conntrackTable, error)) *entries {
	return &entries{
		clk: clk, share: DefaultConntrackShare, read: read,
		turn: make(chan struct{}, 1), start: clk.Now(), ends: map[int64]int{},
	}
}

func (e *entries) setShare(share float64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.share = share
}

// refreshEvery is how old the numbers of the table can be.
const refreshEvery = time.Second

// take waits until there's room for one more entry, and holds it. The caller then calls
// either sent or release.
func (e *entries) take(ctx context.Context) error {
	select {
	case e.turn <- struct{}{}:
		defer func() { <-e.turn }()
	case <-ctx.Done():
		return context.Cause(ctx)
	}
	for {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		ok, err := e.tryTake()
		if ok || err != nil {
			return err
		}
		if err := sleep(ctx, e.clk, refreshEvery/4); err != nil {
			return err
		}
	}
}

func (e *entries) tryTake() (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.refresh(e.clk.Now()); err != nil {
		return false, err
	}
	if e.table.tracked && e.held >= e.allowed() {
		return false, nil
	}
	e.held++
	return true, nil
}

// release gives back an entry that nothing was sent for.
func (e *entries) release() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.held--
}

// sent says that the probe goes out now. The entry is held for as long as the kernel can
// keep it: the timeout of that kind of probe, counted from its last packet, which for a
// connect is the second SYN.
func (e *entries) sent(timeout func(conntrackTable) time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	last := e.clk.Now().Add(connectWait)
	e.ends[int64(last.Add(timeout(e.table)).Sub(e.start)/time.Second)+1]++
}

// refresh lets go of the entries that have timed out, and reads the table again if it's time.
func (e *entries) refresh(now time.Time) error {
	if s := int64(now.Sub(e.start) / time.Second); s > e.letGo {
		for end, n := range e.ends {
			if end <= s {
				e.held -= n
				delete(e.ends, end)
			}
		}
		e.letGo = s
	}
	if !e.readAt.IsZero() && now.Sub(e.readAt) < refreshEvery {
		return nil
	}
	t, err := e.read()
	if err != nil {
		return err
	}
	e.table, e.readAt = t, now
	return nil
}

func (e *entries) allowed() int {
	return int(e.share * float64(max(e.table.max-e.table.now, 0)))
}

// ConntrackHealth is how full the host's connection tracking table is.
type ConntrackHealth struct {
	// Tracked is whether the host tracks connections at all. If not, the rest is zero.
	Tracked bool
	// Max is the most entries the table can have, and Used is how many it has.
	Max, Used int
	// Held is how many of them can be from the eye's probes, and Allowed is how many it may
	// have. While Held is at Allowed, sweeps wait.
	Held, Allowed int
}

func (e *entries) health() (ConntrackHealth, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.refresh(e.clk.Now()); err != nil || !e.table.tracked {
		return ConntrackHealth{}, err
	}
	return ConntrackHealth{Tracked: true, Max: e.table.max, Used: e.table.now, Held: e.held, Allowed: e.allowed()}, nil
}
