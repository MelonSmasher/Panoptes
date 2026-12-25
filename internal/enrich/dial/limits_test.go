package dial

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestLimits(t *testing.T) {
	t.Parallel()
	now := time.Hour
	l := &Limits{clock: func() time.Duration { return now }}
	ip, other := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.11")
	want := func(what, space string, ip netip.Addr, want error) {
		t.Helper()
		err := l.Check(space, ip)
		switch refused := (*RefusedError)(nil); {
		case errors.As(want, &refused):
			if why(err) != refused.Why {
				t.Errorf("%s: %v, want %v", what, err, want)
			}
		case !errors.Is(err, want):
			t.Errorf("%s: %v, want %v", what, err, want)
		}
	}
	excluded, forbidden := &RefusedError{Why: Excluded}, &RefusedError{Why: Forbidden}
	want("before the first answer", "lan", ip, ErrOutdated)
	if l.Assigned("lan") || l.Fresh() {
		t.Error("something is known before the first answer")
	}
	l.Set(now, map[string][]netip.Prefix{"lan": {netip.MustParsePrefix("192.0.2.10/32")}, "lab": nil})
	want("an exclusion", "lan", ip, excluded)
	want("its neighbor", "lan", other, nil)
	want("in another address space", "lab", ip, nil)
	want("where the worker isn't assigned", "dmz", ip, forbidden)

	l.Set(now-time.Second, map[string][]netip.Prefix{"lan": nil}) // a slow answer to an earlier question
	want("after an older answer", "lan", ip, excluded)
	now += MaxAge - time.Millisecond
	want("just before it's outdated", "lan", other, nil)
	now += time.Millisecond
	want("when it's outdated", "lan", other, ErrOutdated)
	want("when it's outdated, excluded or not", "lan", ip, ErrOutdated)
	if l.Fresh() || !l.Assigned("lan") {
		t.Error("it's fresh, or not assigned any more")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := l.Wait(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("waiting for nothing: %v", err)
	}
	waited := make(chan error)
	go func() { waited <- l.Wait(t.Context()) }()
	l.Set(now-MaxAge, nil) // too old by the time that it's there
	select {
	case err := <-waited:
		t.Fatalf("an answer that's outdated already will do: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	l.Set(now, map[string][]netip.Prefix{"lan": nil})
	if err := <-waited; err != nil {
		t.Error(err)
	}
	want("once it has been lifted", "lan", ip, nil)
}

// An exclusion has to get everywhere within two minutes, the worst case included.
func TestExclusionsCountWithinTwoMinutes(t *testing.T) {
	t.Parallel()
	g, err := NewGate(Config{Own: func(context.Context) ([]netip.Prefix, error) { return nil, nil }, Limits: &Limits{}})
	if err != nil {
		t.Fatal(err)
	}
	if worst := MaxAge + g.cfg.Lifetime; worst > 2*time.Minute {
		t.Errorf("a connection can be open %v after the last answer", worst)
	}
}
