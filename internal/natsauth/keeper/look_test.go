package keeper

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"

	"github.com/melonsmasher/panoptes/internal/roles/startup/startuptest"
)

// bus stands for a NATS server that says what a test wants. Its clock only runs when it's told to.
type bus struct {
	*guard
	account string
	signer  nkeys.KeyPair
	now     time.Time
	here    time.Time // by the guard's clock
	open    []*conn
	next    uint64
	kicked  []uint64 // since the last look
	deaf    bool     // it doesn't hear that it should cut somebody
	between func()   // happens after the first page
	fail    error
}

type conn struct {
	id    uint64
	start time.Time
	jwt   string
	sent  int64
}

func newBus(t *testing.T) *bus {
	t.Helper()
	keys, _, err := OpenKeys(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b := &bus{account: keys.Accounts.Eyes, now: time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)}
	if b.signer, err = nkeys.CreateAccount(); err != nil {
		t.Fatal(err)
	}
	b.guard = newGuard(Config{Keys: keys, Log: slog.New(slog.DiscardHandler)}, nil)
	b.here = b.now
	b.clock = func() time.Time { return b.here }
	b.signers[b.account] = []string{public(t, b.signer)}
	b.ask = func(_ context.Context, account string, offset, _ int) ([]answer, error) {
		if b.fail != nil {
			return nil, b.fail
		}
		var a answer
		a.Server.ID, a.Data.Now = "N1", b.now
		if account != b.account {
			return []answer{a}, nil
		}
		a.Data.Total = len(b.open)
		for _, c := range b.open[min(offset, len(b.open)):min(offset+page, len(b.open))] {
			a.Data.Connections = append(a.Data.Connections, struct {
				ID    uint64 `json:"cid"`
				Start time.Time
				Msgs  int64 `json:"in_msgs"`
				Bytes int64 `json:"in_bytes"`
				JWT   string
			}{c.id, c.start, c.sent, c.sent, c.jwt})
		}
		if offset == 0 && b.between != nil {
			b.between()
		}
		return []answer{a}, nil
	}
	b.kick = func(c connection) error {
		b.kicked = append(b.kicked, c.id)
		if i := slices.IndexFunc(b.open, func(o *conn) bool { return o.id == c.id }); i >= 0 && !b.deaf {
			gone := b.open[i]
			// It says so later, like the real one: the guard is busy right now.
			go b.disconnected(b.event(gone))
			b.open = slices.Delete(b.open, i, i+1)
		}
		return nil
	}
	return b
}

func public(t *testing.T, k nkeys.KeyPair) string {
	t.Helper()
	key, err := k.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// eye returns an nkey, and a JWT for it.
func (b *bus) eye(t *testing.T) (nkey, token string) {
	t.Helper()
	user, err := nkeys.CreateUser()
	if err != nil {
		t.Fatal(err)
	}
	claims := jwt.NewUserClaims(public(t, user))
	claims.IssuerAccount = b.account
	if token, err = claims.Encode(b.signer); err != nil {
		t.Fatal(err)
	}
	return claims.Subject, token
}

func (b *bus) event(c *conn) (e event) {
	e.Server.ID, e.Client.ID, e.Client.Acc, e.Client.JWT = "N1", c.id, b.account, c.jwt
	e.Client.Start, e.Client.Stop = c.start, b.now
	e.Sent.Msgs, e.Sent.Bytes = c.sent, c.sent
	return e
}

// connect lets somebody in, and returns the connection.
func (b *bus) connect(nkey, token string) *conn {
	c := b.quietly(token)
	e := b.event(c)
	e.Client.User = nkey
	b.connected(e)
	return c
}

// quietly is the same, but the guard doesn't hear of it.
func (b *bus) quietly(token string) *conn {
	b.next++
	c := &conn{id: b.next, start: b.now, jwt: token}
	b.open = append(b.open, c)
	return c
}

func (b *bus) disconnect(c *conn) {
	b.open = slices.DeleteFunc(b.open, func(o *conn) bool { return o == c })
	b.disconnected(b.event(c))
}

// after lets time pass, looks, and returns how much somebody sends a second.
func (b *bus) after(t *testing.T, d time.Duration, nkey string) int {
	t.Helper()
	b.now, b.here, b.kicked = b.now.Add(d), b.here.Add(d), nil
	rates, _, err := b.look(t.Context())
	if err != nil && b.fail == nil {
		t.Fatal(err)
	}
	return rates[nkey].Messages
}

const every = 5 * time.Second

// Whoever floods the bus and is gone before the next look has flooded it all the same.
func TestLookCountsWhoIsGone(t *testing.T) {
	t.Parallel()
	b := newBus(t)
	east, token := b.eye(t)
	b.after(t, 0, east)
	for range 3 {
		c := b.connect(east, token)
		c.sent = 500_000
		b.now = b.now.Add(every - time.Second)
		b.disconnect(c)
		if got := b.after(t, time.Second, east); got != 100_000 {
			t.Errorf("after a flood of 500,000 in 5 seconds, it's at %d a second", got)
		}
	}
	if got := b.after(t, every, east); got != 0 {
		t.Errorf("after a break, it's at %d a second", got)
	}
}

// If somebody couldn't be cut off, they're told to go at each look until they do. What they send after the
// second time is another flood.
func TestLookCutsAgain(t *testing.T) {
	t.Parallel()
	b := newBus(t)
	east, token := b.eye(t)
	b.after(t, 0, east)
	c := b.connect(east, token)
	b.deaf = true
	for i, want := range []int{100_000, 0, 100_000} {
		c.sent += 500_000
		got := b.after(t, every, east)
		if got != want {
			t.Errorf("at look %d, it's at %d a second, want %d", i+1, got, want)
		}
		if got > 0 {
			b.cutAll(east, b.now)
		}
		if !slices.Equal(b.kicked, []uint64{c.id}) {
			t.Errorf("at look %d, these were told to go: %v", i+1, b.kicked)
		}
	}
	// Somebody who's on the way out isn't told again and again, however often they connect.
	b.kicked = nil
	for range 10 {
		b.connect(east, token)
	}
	if want := []uint64{2, 3, 4, 5, 6, 7, 8, 9}; !slices.Equal(b.kicked, want) {
		t.Errorf("of ten more connections, these were told to go: %v, want %v", b.kicked, want)
	}
}

// A look that failed doesn't make the guard forget how much everybody had sent by the one before.
func TestLookAfterOneThatFailed(t *testing.T) {
	t.Parallel()
	b := newBus(t)
	east, token := b.eye(t)
	c := b.connect(east, token)
	if _, complete, err := b.look(t.Context()); err != nil || complete {
		t.Errorf("the first look was complete, or failed: %v", err)
	}
	c.sent = 250_000
	b.fail = errors.New("the server is busy")
	b.after(t, every, east)
	b.fail = nil
	c.sent = 1_000_000
	if got := b.after(t, every, east); got != 100_000 {
		t.Errorf("after 1,000,000 in 10 seconds, with a look that failed, it's at %d a second", got)
	}
	if _, complete, err := b.look(t.Context()); err != nil || !complete {
		t.Errorf("a later look isn't complete: %v", err)
	}
}

// If a connection ends while the guard asks for one page after another, it misses one that's still there.
// That one is counted from where it was, not from its beginning.
func TestLookAtManyConnections(t *testing.T) {
	t.Parallel()
	b := newBus(t)
	var last string
	var c *conn
	first, token := b.eye(t)
	gone := b.connect(first, token)
	for range page + 10 {
		last, token = b.eye(t)
		c = b.connect(last, token)
		c.sent = 1000
		if b.next == page+1 {
			break
		}
	}
	missed := last // it's the first on the second page
	for range 10 {
		nkey, token := b.eye(t)
		b.connect(nkey, token)
	}
	c.sent = 10_000_000 // over many days
	b.after(t, 0, missed)
	b.between = func() { b.between = nil; b.disconnect(gone) }
	c.sent += 5000
	if got := b.after(t, every, missed); got != 0 {
		t.Fatalf("it was seen, at %d a second, so this doesn't test anything", got)
	}
	c.sent += 5000
	if got := b.after(t, every, missed); got != 1000 {
		t.Errorf("after 10,000 in 10 seconds, it's at %d a second", got)
	}
}

// The server's clock is set back while an eye catches up. That doesn't make it any faster.
func TestLookWhenTheClockJumps(t *testing.T) {
	t.Parallel()
	b := newBus(t)
	east, token := b.eye(t)
	c := b.connect(east, token)
	b.after(t, every, east)
	for _, jump := range []time.Duration{0, -time.Minute, 0, -every, -4 * time.Second, 0} {
		c.sent += 25_000
		b.now = b.now.Add(jump)
		if got := b.after(t, every, east); got != 5000 {
			t.Errorf("when the clock has jumped by %v, an eye that sends 5000 a second is at %d", jump, got)
		}
	}
}

// The same goes for one that the guard has never heard of.
func TestLookAtSomebodyNew(t *testing.T) {
	t.Parallel()
	b := newBus(t)
	east, eastToken := b.eye(t)
	west, westToken := b.eye(t)
	old := b.quietly(eastToken)
	old.sent = 10_000_000
	hidden := b.open
	b.open = nil
	b.after(t, every, east)
	b.open = hidden
	if got := b.after(t, every, east); got != 0 {
		t.Errorf("a connection that has been there for long is at %d a second at first sight", got)
	}
	old.sent += 5000
	if got := b.after(t, every, east); got != 1000 {
		t.Errorf("then it's at %d a second", got)
	}
	b.now = b.now.Add(every - 100*time.Millisecond)
	b.quietly(westToken).sent = 5000
	if got := b.after(t, 100*time.Millisecond, west); got != 1000 {
		t.Errorf("one that has just come, and sent 5000, is at %d a second", got)
	}
}

// Who somebody is comes from the JWT that they logged in with, whatever they do later.
func TestLookGoesByTheFirstLogin(t *testing.T) {
	t.Parallel()
	b := newBus(t)
	east, eastToken := b.eye(t)
	west, westToken := b.eye(t)
	b.after(t, 0, east)

	c := b.connect(east, eastToken)
	c.sent, c.jwt = 500_000, westToken // the server shows this one even if it refuses it
	if got := b.after(t, every, west); got != 0 {
		t.Errorf("another eye is charged with %d a second", got)
	}
	c.sent += 500_000
	b.disconnect(c)
	b.now = b.now.Add(every)
	rates, _, err := b.look(t.Context())
	if err != nil || rates[west].Messages != 0 || rates[east].Messages != 100_000 {
		t.Errorf("when it has gone, the rates are %v, %v", rates, err)
	}

	// If its second login is good, it's still the same one, and has to go.
	c = b.connect(east, eastToken)
	b.kicked = nil
	c.jwt = westToken
	e := b.event(c)
	e.Client.User = west
	b.connected(e)
	if !slices.Equal(b.kicked, []uint64{c.id}) {
		t.Errorf("after a second login as somebody else, these were told to go: %v", b.kicked)
	}

	// One that nobody we know has signed doesn't count as anybody's.
	forger, err := nkeys.CreateAccount()
	if err != nil {
		t.Fatal(err)
	}
	claims := jwt.NewUserClaims(west)
	claims.IssuerAccount = b.account
	forged, err := claims.Encode(forger)
	if err != nil {
		t.Fatal(err)
	}
	b.now = b.now.Add(time.Second)
	c = b.quietly(forged)
	c.sent = 500_000
	b.now = b.now.Add(every - time.Second)
	rates, _, err = b.look(t.Context())
	if own := fmt.Sprintf("connection %d to N1", c.id); err != nil || rates[west].Messages != 0 || rates[own].Messages != 100_000 {
		t.Errorf("with a forged JWT, the rates are %v, %v", rates, err)
	}
}

// Whoever is suspended for another name has to be proven to have done it. Somebody else's JWT isn't a secret like
// their key is, and the server shows it before it has refused it.
func TestSuspendedForAnotherName(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		logins func(b *bus, east, eastToken, west, westToken string)
		want   func(east, west string) []string
	}{
		"as itself": {
			func(b *bus, east, eastToken, _, _ string) { b.connect(east, eastToken) },
			func(string, string) []string { return nil },
		},
		"as somebody": {
			func(b *bus, _, eastToken, _, _ string) { b.connect("somebody", eastToken) },
			func(east, _ string) []string { return []string{east} },
		},
		"later": {
			func(b *bus, east, eastToken, _, _ string) {
				e := b.event(b.connect(east, eastToken))
				e.Client.User = "somebody"
				b.connected(e)
			},
			func(east, _ string) []string { return []string{east} },
		},
		"it has the keys of both": {
			func(b *bus, east, eastToken, west, westToken string) {
				c := b.connect(east, eastToken)
				c.jwt = westToken
				e := b.event(c)
				e.Client.User = west
				b.connected(e)
			},
			func(east, west string) []string { return []string{west, east} },
		},
		// The guard has only just started, or missed the first login. The server has shown it the neighbor's
		// JWT in the moment before it refused it, or before it was logged in again.
		"with a JWT that nobody has checked": {
			func(b *bus, east, eastToken, _, westToken string) {
				c := b.quietly(westToken)
				if _, _, err := b.look(t.Context()); err != nil {
					t.Error(err)
				}
				c.jwt = eastToken
				e := b.event(c)
				e.Client.User = east
				b.connected(e)
			},
			func(east, _ string) []string { return []string{east} },
		},
		"with a JWT that nobody we know has signed": {
			func(b *bus, _, eastToken, west, _ string) {
				b.signers[b.account] = nil
				b.connect(west, eastToken)
			},
			func(string, string) []string { return nil },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newBus(t)
			east, eastToken := b.eye(t)
			west, westToken := b.eye(t)
			tt.logins(b, east, eastToken, west, westToken)
			var got []string
			for len(b.misnamed) > 0 {
				got = append(got, <-b.misnamed)
			}
			if want := tt.want(east, west); !slices.Equal(got, want) {
				t.Errorf("%v would be suspended, want %v (east is %s, and west %s)", got, want, east, west)
			}
		})
	}
	// Far more of them than there's room for don't hold up the guard.
	b := newBus(t)
	_, token := b.eye(t)
	for range 1000 {
		b.connect("somebody", token)
	}
}

// Whoever floods the bus twice in 5 minutes, or three times in an hour, is suspended. Then it counts anew.
func TestFloodsNowAndThen(t *testing.T) {
	t.Parallel()
	const minute = time.Minute
	for name, tt := range map[string]struct {
		floods, suspended []time.Duration // since the first flood
	}{
		"once":                       {[]time.Duration{0}, nil},
		"again right away":           {[]time.Duration{0, minute, 2 * minute, 3 * minute}, []time.Duration{minute, 3 * minute}},
		"after 5 minutes":            {[]time.Duration{0, 5 * minute}, []time.Duration{5 * minute}},
		"after a bit longer":         {[]time.Duration{0, 6 * minute}, nil},
		"three times in an hour":     {[]time.Duration{0, 20 * minute, 40 * minute, 60 * minute, 80 * minute}, []time.Duration{40 * minute}},
		"at its beginning and end":   {[]time.Duration{0, 30 * minute, 60 * minute}, []time.Duration{60 * minute}},
		"three times in a bit more":  {[]time.Duration{0, 30 * minute, 61 * minute}, nil},
		"every 31 minutes, for days": {slices.Collect(every31(100)), nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newBus(t)
			east, _ := b.eye(t)
			west, _ := b.eye(t)
			var got []time.Duration
			var since time.Duration
			b.suspend = func(_ context.Context, nkey string, _ Reason) error {
				if nkey != east {
					t.Error("somebody else is suspended")
				}
				got = append(got, since)
				return nil
			}
			b.flood(t.Context(), west, Second{}, b.now) // which is none of east's business
			for _, since = range tt.floods {
				b.flood(t.Context(), east, Second{}, b.now.Add(since))
			}
			if !slices.Equal(got, tt.suspended) {
				t.Errorf("it's suspended after %v, want %v", got, tt.suspended)
			}
		})
	}
}

func every31(n int) iter.Seq[time.Duration] {
	return func(yield func(time.Duration) bool) {
		for i := range n {
			if !yield(time.Duration(i) * 31 * time.Minute) {
				return
			}
		}
	}
}

// If it can't even listen, the guard goes on trying.
func TestTheGuardNeverGivesUp(t *testing.T) {
	t.Parallel()
	b := newBus(t)
	closed, err := nats.Connect("nats://127.0.0.1:1", nats.RetryOnFailedConnect(true))
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	b.system = closed
	ctx, cancel := context.WithTimeout(t.Context(), 2500*time.Millisecond)
	defer cancel()
	var tries attempts
	b.log = slog.New(&tries)
	b.run(ctx)
	if tries.n < 2 {
		t.Errorf("in 2.5 seconds, it has tried %d times", tries.n)
	}
}

// The server starts at the same time, so it's only worth a warning later that it doesn't answer. It's said once, and once more then.
func TestTheServerMayAnswerLater(t *testing.T) {
	t.Parallel()
	away, err := nats.Connect("nats://127.0.0.1:1", nats.RetryOnFailedConnect(true), nats.MaxReconnects(-1))
	if err != nil {
		t.Fatal(err)
	}
	defer away.Close()
	if n := startuptest.QuietAtFirst(t, "can't look for floods on the bus; still trying", func(t *testing.T, log *slog.Logger) func(context.Context) {
		b := newBus(t)
		b.system, b.fail, b.log = away, errors.New("nobody answers"), log
		return b.run
	}); n != 2 {
		t.Errorf("it says so %d times, want 2", n)
	}
}

type attempts struct {
	slog.TextHandler
	n int
}

func (a *attempts) Enabled(context.Context, slog.Level) bool { return true }
func (a *attempts) Handle(_ context.Context, r slog.Record) error {
	if r.Level == slog.LevelError {
		a.n++
	}
	return nil
}
