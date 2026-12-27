package keeper_test

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/nats-io/nkeys"

	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/keeper"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
)

// guarded is a server with the role, which remembers suspensions like the database does.
type guarded struct {
	*natstest.Server

	mu        sync.Mutex
	suspended map[string]time.Time
	named     []string // who was, for another name
	// onlyFloods is for a test that wants to see that a flood alone is enough.
	onlyFloods atomic.Bool
	rates      []keeper.Second
	looks      atomic.Int64 // how often the guard has noted that it's at work
}

func startGuarded(t *testing.T, limits keeper.Limits) *guarded {
	t.Helper()
	return startGuardedWith(t, limits, nil)
}

// startGuardedWith calls trouble, if there is one, before it notes down who's suspended.
func startGuardedWith(t *testing.T, limits keeper.Limits, trouble func() error) *guarded {
	t.Helper()
	i := install(t)
	if _, err := keeper.New(i.config); err != nil {
		t.Fatal(err)
	}
	g := &guarded{suspended: map[string]time.Time{}}
	i.config.Limits = limits
	i.config.Guarding = func(context.Context) error { g.looks.Add(1); return nil }
	i.config.Suspend = func(_ context.Context, nkey string, why keeper.Reason) error {
		if trouble != nil {
			if err := trouble(); err != nil {
				return err
			}
		}
		if why.OtherName && g.onlyFloods.Load() {
			return nil
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		g.suspended[nkey] = time.Now()
		if why.OtherName {
			g.named = append(g.named, nkey)
		} else {
			g.rates = append(g.rates, why.Sent)
		}
		return nil
	}
	i.config.Suspended = func(context.Context) (map[string]time.Time, error) {
		g.mu.Lock()
		defer g.mu.Unlock()
		return maps.Clone(g.suspended), nil
	}
	g.Server = natstest.StartWith(t, i.config.Keys, i.read(t, "server/auth.conf"), t.TempDir())
	i.run(t, g.Server)
	js, err := jetstream.New(g.Service(t, permissions.Relay))
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "there's a stream", func() bool {
		_, err := js.CreateStream(t.Context(), jetstream.StreamConfig{Name: "OBS", Subjects: []string{"obs.>"}, MaxMsgs: 1000})
		return err == nil
	})
	return g
}

func (g *guarded) isSuspended(nkey string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	_, ok := g.suspended[nkey]
	return ok
}

// host is an eye with its keys, which can connect more than once.
type host struct {
	g    *guarded
	id   string
	user nkeys.KeyPair
	nkey string
}

func (g *guarded) host(t *testing.T, id string) *host {
	t.Helper()
	user, nkey := natstest.NewUser(t)
	return &host{g, id, user, nkey}
}

func (h *host) token(t *testing.T) string {
	t.Helper()
	grant, err := permissions.Eye("acme", "hq", h.id, h.nkey)
	if err != nil {
		t.Fatal(err)
	}
	token, err := h.g.Issuer(t, natsauth.Eyes).Issue(h.id, h.nkey, grant)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func (h *host) connect(t *testing.T, token string, opts ...nats.Option) (*nats.Conn, error) {
	t.Helper()
	nc, err := nats.Connect(h.g.URL(), append(natstest.Login(h.user, h.nkey, token), opts...)...)
	if err == nil {
		t.Cleanup(nc.Close)
	}
	return nc, err
}

func (h *host) delivers(t *testing.T, nc *nats.Conn) bool {
	t.Helper()
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, err = js.Publish(ctx, natsauth.EyeSubject("obs.acme.hq."+h.id+".gap"), nil)
	return err == nil
}

// An eye whose network comes and goes leaves dead connections behind. The guard cuts those, and never the
// one that the eye is on now.
func TestReconnectingInARow(t *testing.T) {
	t.Parallel()
	g := startGuarded(t, keeper.Limits{Every: 100 * time.Millisecond})
	east, west := g.host(t, "east"), g.host(t, "west")
	other, err := west.connect(t, west.token(t), nats.NoReconnect())
	if err != nil {
		t.Fatal(err)
	}
	var conns []*nats.Conn
	for range 4 { // the first, and three times again without closing the one before
		nc, err := east.connect(t, east.token(t), nats.NoReconnect())
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, nc)
		if !east.delivers(t, nc) {
			t.Fatal("the newest connection doesn't deliver")
		}
	}
	eventually(t, "the oldest two are cut", func() bool { return conns[0].IsClosed() && conns[1].IsClosed() })
	time.Sleep(500 * time.Millisecond) // for the guard to look a few times
	if !east.delivers(t, conns[3]) || conns[2].IsClosed() {
		t.Error("one of the newest two was cut")
	}
	if !west.delivers(t, other) {
		t.Error("another eye was cut")
	}
	if g.isSuspended(east.nkey) {
		t.Error("an honest eye was suspended")
	}
}

// flood sends far more than it should until the test ends, over connections that come back.
func (h *host) flood(t *testing.T) {
	t.Helper()
	nc, err := h.connect(t, h.token(t), nats.ErrorHandler(func(*nats.Conn, *nats.Subscription, error) {}), nats.IgnoreAuthErrorAbort())
	if err != nil {
		t.Fatal(err)
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
			}
			for range 1000 {
				_ = nc.Publish(natsauth.EyeSubject("hb.acme."+h.id), []byte("x"))
			}
			if !nc.IsConnected() {
				time.Sleep(time.Millisecond)
			}
		}
	}()
	t.Cleanup(func() { close(stop); <-stopped })
}

// Whatever happens to the guard, it goes on by itself. After each kind of trouble, it still notices a
// flood.
func TestTheGuardGoesOn(t *testing.T) {
	t.Parallel()
	limits := keeper.Limits{Every: 300 * time.Millisecond, Eyes: keeper.Second{Messages: 2000}}
	t.Run("after a panic", func(t *testing.T) {
		t.Parallel()
		var tries atomic.Int32
		g := startGuardedWith(t, limits, func() error {
			if tries.Add(1) <= 2 {
				panic("something nobody thought of")
			}
			return nil
		})
		east := g.host(t, "east")
		east.flood(t)
		eventually(t, "the flood is stopped", func() bool { return g.isSuspended(east.nkey) })
		if n := tries.Load(); n < 3 {
			t.Errorf("it only tried %d times, so it never panicked", n)
		}
	})
	t.Run("after an error", func(t *testing.T) {
		t.Parallel()
		var tries atomic.Int32
		g := startGuardedWith(t, limits, func() error {
			if tries.Add(1) <= 2 {
				return errors.New("the database is away")
			}
			return nil
		})
		east := g.host(t, "east")
		east.flood(t)
		eventually(t, "the flood is stopped", func() bool { return g.isSuspended(east.nkey) })
	})
	t.Run("after a lost connection", func(t *testing.T) {
		t.Parallel()
		g := startGuarded(t, limits)
		eventually(t, "it's at work", func() bool { return g.looks.Load() > 0 })
		g.Stop()
		time.Sleep(time.Second) // several looks
		g.Restart(t)
		east := g.host(t, "east")
		eventually(t, "the server lets eyes in again", func() bool {
			nc, err := east.connect(t, east.token(t), nats.NoReconnect())
			if err == nil {
				nc.Close()
			}
			return err == nil
		})
		east.flood(t)
		eventually(t, "the flood is stopped", func() bool { return g.isSuspended(east.nkey) })
	})
}

// login connects by hand, and says more than honest ones do.
func (h *host) login(t *testing.T, token string, more map[string]any) (*byHand, error) {
	t.Helper()
	c, err := (&net.Dialer{Timeout: 20 * time.Second}).DialContext(t.Context(), "tcp", strings.TrimPrefix(h.g.URL(), "nats://"))
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = c.Close() })
	b := &byHand{Conn: c, r: bufio.NewReader(c), h: h}
	line, err := b.r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	var info struct{ Nonce string }
	if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "INFO ")), &info); err != nil {
		return nil, err
	}
	b.nonce = info.Nonce
	return b, b.again(t, token, more)
}

// byHand is a connection without a client library.
type byHand struct {
	net.Conn
	r     *bufio.Reader
	h     *host
	nonce string
}

// again logs in, which a connection can do more than once.
func (b *byHand) again(t *testing.T, token string, more map[string]any) error {
	t.Helper()
	sig, err := b.h.user.Sign([]byte(b.nonce))
	if err != nil {
		t.Fatal(err)
	}
	options := map[string]any{"jwt": token, "sig": base64.RawURLEncoding.EncodeToString(sig), "protocol": 1, "verbose": false}
	maps.Copy(options, more)
	var text strings.Builder
	enc := json.NewEncoder(&text)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(options); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(b, "CONNECT %s\r\nPING\r\n", strings.TrimSpace(text.String())); err != nil {
		return err
	}
	for {
		line, err := b.r.ReadString('\n')
		switch {
		case err != nil:
			return err
		case strings.HasPrefix(line, "PONG"):
			return nil
		case strings.HasPrefix(line, "-ERR"):
			return errors.New(line)
		}
	}
}

// send sends heartbeats, one after another.
func (b *byHand) send(n int) error {
	_, err := b.Write([]byte(strings.Repeat("PUB "+natsauth.EyeSubject("hb.acme."+b.h.id)+" 1\r\nx\r\n", n)))
	return err
}

// A client can call itself whatever it likes when it logs in, and the server passes that on. It's still
// known by its nkey, and nobody else has to suffer for it.
func TestFloodsUnderAnotherName(t *testing.T) {
	t.Parallel()
	for what, name := range map[string]func(neighbor string) map[string]any{
		"as nobody":               func(string) map[string]any { return nil },
		"with a random user":      func(string) map[string]any { return map[string]any{"user": rand.Text()} },
		"as a neighbor":           func(neighbor string) map[string]any { return map[string]any{"user": neighbor} },
		"with a neighbor's nkey":  func(neighbor string) map[string]any { return map[string]any{"nkey": neighbor} },
		"and logs in once more":   func(string) map[string]any { return map[string]any{"name": "twice"} },
		"with a neighbor's token": func(string) map[string]any { return map[string]any{"name": "token"} },
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			g := startGuarded(t, keeper.Limits{Every: 300 * time.Millisecond, Eyes: keeper.Second{Messages: 2000}})
			g.onlyFloods.Store(true)
			east, west := g.host(t, "east"), g.host(t, "west")
			honest, err := west.connect(t, west.token(t), nats.NoReconnect())
			if err != nil {
				t.Fatal(err)
			}
			eventually(t, "the guard is at work", func() bool { return g.looks.Load() > 0 })
			own, neighbors := east.token(t), west.token(t)
			eventually(t, "it's suspended", func() bool {
				more := name(west.nkey)
				c, err := east.login(t, own, more)
				if err != nil {
					return g.isSuspended(east.nkey)
				}
				defer func() { _ = c.Close() }()
				for start := time.Now(); time.Since(start) < 200*time.Millisecond; {
					if c.send(1000) != nil {
						break
					}
				}
				switch more["name"] {
				case "twice":
					_ = c.again(t, own, map[string]any{"user": west.nkey})
				case "token":
					_ = c.again(t, neighbors, nil) // which fails, because the neighbor hasn't signed for it
				}
				return g.isSuspended(east.nkey)
			})
			if g.isSuspended(west.nkey) || honest.IsClosed() || !west.delivers(t, honest) {
				t.Error("the neighbor had to suffer for it")
			}
		})
	}
}

// Whoever logs in under another name is suspended for that alone, although it sends nothing, and also if the
// database is away for a moment. Whoever's name it was isn't, and neither is one that comes back often.
func TestLoginsUnderAnotherName(t *testing.T) {
	t.Parallel()
	for what, login := range map[string]func(t *testing.T, east *host, own string, west *host, neighbors string) (bad bool){
		"as a neighbor": func(t *testing.T, east *host, own string, west *host, _ string) bool {
			_, _ = east.login(t, own, map[string]any{"user": west.nkey})
			return true
		},
		"with a neighbor's nkey": func(t *testing.T, east *host, own string, west *host, _ string) bool {
			_, _ = east.login(t, own, map[string]any{"nkey": west.nkey})
			return true
		},
		"the second time": func(t *testing.T, east *host, own string, _ *host, _ string) bool {
			if c, err := east.login(t, own, nil); err == nil {
				_ = c.again(t, own, map[string]any{"user": "somebody"})
			}
			return true
		},
		// The neighbor hasn't signed for it, so the server refuses it.
		"with a neighbor's token": func(t *testing.T, east *host, own string, _ *host, neighbors string) bool {
			if c, err := east.login(t, own, nil); err == nil {
				_ = c.again(t, neighbors, nil)
			}
			return false
		},
		"as itself, in a row": func(t *testing.T, east *host, own string, _ *host, _ string) bool {
			for range 20 {
				if c, err := east.login(t, own, nil); err == nil {
					_ = c.again(t, own, nil)
				}
			}
			return false
		},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			var tries atomic.Int64
			g := startGuardedWith(t, keeper.Limits{}, func() error {
				if tries.Add(1) == 1 {
					return errors.New("the database is away")
				}
				return nil
			})
			east, west := g.host(t, "east"), g.host(t, "west")
			honest, err := west.connect(t, west.token(t), nats.NoReconnect())
			if err != nil {
				t.Fatal(err)
			}
			eventually(t, "the guard is at work", func() bool { return g.looks.Load() > 0 })
			own := east.token(t)
			if login(t, east, own, west, west.token(t)) {
				eventually(t, "it's suspended", func() bool { return g.isSuspended(east.nkey) })
				eventually(t, "it can't come back", func() bool { _, err := east.connect(t, own, nats.NoReconnect()); return err != nil })
			} else {
				time.Sleep(3 * time.Second)
			}
			if honest.IsClosed() || !west.delivers(t, honest) {
				t.Error("the neighbor had to suffer for it")
			}
			g.mu.Lock()
			defer g.mu.Unlock()
			for nkey := range g.suspended {
				if nkey != east.nkey || !slices.Contains(g.named, nkey) {
					t.Errorf("%s is suspended, and for another name: %v", nkey, g.named)
				}
			}
			if tries.Load() > 0 != (len(g.named) > 0) {
				t.Errorf("it was to be suspended %d times", tries.Load())
			}
		})
	}
}

// What somebody was sent doesn't count when they leave either.
func TestLeavingIsNoFlood(t *testing.T) {
	t.Parallel()
	g := startGuarded(t, keeper.Limits{Every: 200 * time.Millisecond, Eyes: keeper.Second{Messages: 500}})
	east := g.host(t, "east")
	token := east.token(t)
	api := g.Service(t, permissions.API)
	for range 4 {
		nc, err := east.connect(t, token, nats.NoReconnect())
		if err != nil {
			t.Fatal(err)
		}
		var got atomic.Int64
		if _, err := nc.Subscribe(natsauth.EyeSubject("cmd.acme.east"), func(*nats.Msg) { got.Add(1) }); err != nil {
			t.Fatal(err)
		}
		if err := nc.Flush(); err != nil {
			t.Fatal(err)
		}
		for range 3000 {
			if err := api.Publish("cmd.acme.east", nil); err != nil {
				t.Fatal(err)
			}
		}
		eventually(t, "that's delivered", func() bool { return api.Flush() == nil && got.Load() == 3000 })
		nc.Close()
		time.Sleep(300 * time.Millisecond)
	}
	if g.isSuspended(east.nkey) {
		t.Error("an eye was suspended for what others sent it")
	}
}

// However long the names are that clients give themselves, and however many there are, the guard still
// gets to see everybody.
func TestManyConnectionsWithLongNames(t *testing.T) {
	// Run this load test separately from the other tests in this package.
	g := startGuarded(t, keeper.Limits{Every: time.Second, Eyes: keeper.Second{Messages: 2000}, Connections: 2000})
	crowd, last := g.host(t, "crowd"), g.host(t, "last")
	token := crowd.token(t)
	// Side by side: on a busy machine, one after the other took minutes.
	var logins sync.WaitGroup
	for range 11 {
		logins.Go(func() {
			for range 100 {
				// The server writes each of these as six characters.
				if _, err := crowd.login(t, token, map[string]any{"name": strings.Repeat("<", 1500)}); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	logins.Wait()
	if t.Failed() {
		return
	}
	last.flood(t)
	eventually(t, "the flood is stopped", func() bool { return g.isSuspended(last.nkey) })
	if g.isSuspended(crowd.nkey) {
		t.Error("somebody who did nothing was suspended")
	}
}

// Whoever floods the bus is cut off, and suspended when it does so again. It can come back with a JWT from
// after that.
func TestFloods(t *testing.T) {
	t.Parallel()
	t.Run("many messages", func(t *testing.T) {
		t.Parallel()
		testFlood(t, keeper.Limits{Every: 500 * time.Millisecond, Eyes: keeper.Second{Messages: 5000}}, 1000, 1)
	})
	t.Run("large messages", func(t *testing.T) {
		t.Parallel()
		testFlood(t, keeper.Limits{Every: 500 * time.Millisecond, Eyes: keeper.Second{Bytes: 5_000_000}}, 10, 500_000)
	})
}

func testFlood(t *testing.T, limit keeper.Limits, burst, size int) {
	t.Helper()
	g := startGuarded(t, limit)
	east, west := g.host(t, "east"), g.host(t, "west")
	honest, err := west.connect(t, west.token(t))
	if err != nil {
		t.Fatal(err)
	}
	token := east.token(t)
	bad, err := east.connect(t, token, nats.ErrorHandler(func(*nats.Conn, *nats.Subscription, error) {}), nats.IgnoreAuthErrorAbort())
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var flood sync.WaitGroup
	defer flood.Wait()
	defer close(stop)
	flood.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			for range burst {
				_ = bad.Publish(natsauth.EyeSubject("hb.acme.east"), make([]byte, size))
			}
			if !bad.IsConnected() {
				time.Sleep(time.Millisecond)
			}
		}
	})
	eventually(t, "the flood is stopped", func() bool { return g.isSuspended(east.nkey) })
	if bad.Stats().Reconnects == 0 {
		t.Error("it was suspended for its first flood, and not only cut off")
	}
	eventually(t, "it can't come back", func() bool {
		nc, err := east.connect(t, token, nats.NoReconnect())
		if err == nil {
			nc.Close()
		}
		return natstest.Refused(err)
	})
	g.mu.Lock()
	for _, rate := range g.rates {
		if rate.Messages <= limit.Eyes.Messages && rate.Bytes <= limit.Eyes.Bytes {
			t.Errorf("it was suspended for %+v a second", rate)
		}
	}
	g.mu.Unlock()
	if !west.delivers(t, honest) || g.isSuspended(west.nkey) {
		t.Error("an honest eye had to suffer for it")
	}

	time.Sleep(1100 * time.Millisecond) // JWTs have whole seconds in them
	back, err := east.connect(t, east.token(t), nats.NoReconnect())
	if err != nil {
		t.Fatalf("with a newer JWT, it can't come back: %v", err)
	}
	if !east.delivers(t, back) {
		t.Error("it came back, but can't deliver")
	}
}

// Now and then, the server gets the same accounts again. It can lose an answer that's on its way just
// then. Whoever waited for that asks again, and gets it.
func TestTheSameAccountsAgain(t *testing.T) {
	t.Parallel()
	g := startGuarded(t, keeper.Limits{})
	east := g.host(t, "east")
	nc, err := east.connect(t, east.token(t), nats.NoReconnect())
	if err != nil {
		t.Fatal(err)
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
				g.Update(t, g.Keys.Describe(nil, nil)...)
			}
		}
	}()
	defer func() { close(stop); <-stopped }()
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	again := 0
	for n := 0; n < 500; {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		_, err := js.Publish(ctx, natsauth.EyeSubject("obs.acme.hq.east.gap"), nil, jetstream.WithMsgID(strconv.Itoa(n)))
		cancel()
		if err == nil {
			n++
		} else if again++; again > 25 {
			t.Fatalf("a lot of messages aren't confirmed, such as number %d: %v", n, err)
		}
	}
	if nc.IsClosed() {
		t.Error("the eye was thrown out")
	}
}

// What's delivered to an eye, and what many eyes send together, is no flood.
func TestNoFlood(t *testing.T) {
	t.Parallel()
	g := startGuarded(t, keeper.Limits{Every: 200 * time.Millisecond, Eyes: keeper.Second{Messages: 500}})
	east := g.host(t, "east")
	nc, err := east.connect(t, east.token(t), nats.NoReconnect())
	if err != nil {
		t.Fatal(err)
	}
	var got atomic.Int64
	if _, err := nc.Subscribe(natsauth.EyeSubject("cmd.acme.east"), func(*nats.Msg) { got.Add(1) }); err != nil {
		t.Fatal(err)
	}
	if err := nc.Flush(); err != nil {
		t.Fatal(err)
	}
	api := g.Service(t, permissions.API)
	eventually(t, "a lot is delivered", func() bool {
		for range 1000 {
			if err := api.Publish("cmd.acme.east", nil); err != nil {
				t.Fatal(err)
			}
		}
		return api.Flush() == nil && got.Load() > 10_000
	})
	time.Sleep(500 * time.Millisecond)
	if nc.IsClosed() || g.isSuspended(east.nkey) {
		t.Error("an eye was cut off for what others sent it")
	}
}
