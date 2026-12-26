package keeper

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"

	"github.com/melonsmasher/panoptes/internal/roles/startup"
)

// Second is how much somebody sends in one.
type Second struct{ Messages, Bytes int }

// Reason is why somebody is shut out for a while.
type Reason struct {
	// Sent is how much they sent, if it was that.
	Sent Second
	// OtherName is whether they logged in under another name than their own instead.
	OtherName bool
}

// Limits are how much eyes and workers may do before the guard steps in. The defaults, in withDefaults,
// are the only place where the numbers are.
type Limits struct {
	// Eyes and Workers are how much one of them can send. It's far more than an honest one does.
	Eyes, Workers Second
	// Connections is how many an identity can have at a time.
	Connections int
	// Every is how often to look, on average. When exactly is random, or somebody could pause just then.
	Every time.Duration
	// Again is how soon after one flood another one counts as the same attack.
	Again time.Duration
	// Often is how many floods within Within do too, however far they are apart. Otherwise somebody could
	// flood the bus now and then for good, and nobody would hear of it.
	Often  int
	Within time.Duration
}

func (l Limits) withDefaults() Limits {
	or := func(value *int, def int) {
		if *value <= 0 {
			*value = def
		}
	}
	// An eye that catches up after an outage keeps itself to 5,000 messages and 20 MB a second: see
	// MaxSent and MaxSentBytes in internal/eye. This is ten times as many messages, and three times as
	// many bytes. More bytes are too much for the server: it remembers the ID of each message for a
	// moment, and whoever sends a message can make that very long.
	or(&l.Eyes.Messages, 50_000)
	or(&l.Eyes.Bytes, 60_000_000)
	// A worker sends one result at a time for each job, of up to 1 MB, and waits until it's confirmed.
	// That's 4 MB in a burst, and a few MB a second at most over time.
	or(&l.Workers.Messages, 50_000)
	or(&l.Workers.Bytes, 60_000_000)
	// Each has one. While it reconnects, the server may not have noticed yet that the one before is dead.
	or(&l.Connections, 2)
	if l.Every <= 0 {
		l.Every = 5 * time.Second
	}
	if l.Again <= 0 {
		l.Again = 5 * time.Minute
	}
	or(&l.Often, 3)
	if l.Within <= 0 {
		l.Within = time.Hour
	}
	return l
}

// A guard keeps a stolen eye or worker from taking the bus down. The server remembers every request
// until it's answered, and a flood of them can come in faster than it can answer. It has no limit for
// that, so this looks at what the server says about its connections:
//
//   - An identity has no more than a few connections. When there's another one, the oldest goes. An
//     honest eye whose network comes and goes is on the newest.
//   - Whoever sends far more than an honest one ever would is cut off. It comes straight back. If it
//     then does that again, or keeps doing it now and then, it's suspended.
//   - Whoever logs in under another name than its own is suspended right away. No honest one does.
//
// It only counts what clients send, not what's delivered to them. Whoever has stolen an eye can read
// this, so:
//
//   - Who somebody is comes from the JWT that they logged in with. The server also has a name for each
//     connection, but that's whatever the client called itself.
//   - Connections that are gone count too, or a flood that ends just before each look would be free.
//   - Nothing is forgotten because of a look that failed, or a connection that it missed.
//
// The server has no numbers for what isn't a message, such as PINGs. Many of those slow the others down
// about as much as a flood of messages does, but they don't pile up anywhere.
type guard struct {
	accounts []string
	signers  map[string][]string // the keys that sign for each account
	most     map[string]Second   // by account
	limits   Limits
	suspend  func(ctx context.Context, nkey string, why Reason) error
	guarding func(context.Context) error
	log      *slog.Logger

	// How it talks to the servers.
	system *nats.Conn
	ask    func(ctx context.Context, account string, offset, servers int) ([]answer, error)
	kick   func(connection) error

	mu    sync.Mutex
	conns map[connection]*sender
	// of has the same connections by whose they are.
	of map[string]map[connection]*sender
	// sent is what everybody has sent since the last look.
	sent []stretch
	// gone are the connections that ended since the current look began. What a server says about one of
	// them may be from before that.
	gone map[connection]bool
	// looked is when each server was last looked at, by its own clock, and lookedHere by ours. A server's
	// clock can be set back.
	looked, lookedHere map[string]time.Time
	// clock is ours.
	clock func() time.Time
	// flooded is when each identity was cut off lately, in that order.
	flooded map[string][]time.Time
	// misnamed are those that logged in under another name, until they're suspended for it.
	misnamed chan string
}

// connection is one of them, on one of the servers.
type connection struct {
	server string
	id     uint64
}

// pace is how much somebody in an account sends a second.
type pace struct {
	Second
	account string
}

// traffic is how much somebody has sent.
type traffic struct{ messages, bytes int64 }

func (t traffic) minus(o traffic) traffic {
	return traffic{t.messages - o.messages, t.bytes - o.bytes}
}

// sender is who's on a connection.
type sender struct {
	nkey, account string
	// proven is whether the server has checked that it's them. What it says when it's asked who's there may
	// be a login that it hasn't checked yet, with somebody else's JWT.
	proven bool
	start  time.Time // by the server's clock
	sent   traffic   // as of `at`, which is by that clock too
	at     time.Time
	seen   time.Time // when a server last spoke of it, by ours
	// leaving is whether it was told to go. If it's still there at the next look, it's told again.
	leaving bool
	// tail is whether that was because of a flood. What still came until it left isn't another one.
	tail bool
}

// stretch is what somebody sent over a connection in some time.
type stretch struct {
	nkey, account, server string
	traffic
	took  time.Duration
	noted time.Time
}

func newGuard(cfg Config, system *nats.Conn) *guard {
	accounts, limits := cfg.Keys.Accounts, cfg.Limits.withDefaults()
	g := &guard{
		accounts: []string{accounts.Eyes, accounts.Workers},
		signers:  map[string][]string{accounts.Eyes: cfg.Keys.Eyes.Public(), accounts.Workers: cfg.Keys.Workers.Public()},
		most:     map[string]Second{accounts.Eyes: limits.Eyes, accounts.Workers: limits.Workers},
		limits:   limits, suspend: cfg.Suspend, guarding: cfg.Guarding, log: cfg.Log,
		system: system, flooded: map[string][]time.Time{}, misnamed: make(chan string, 64), clock: time.Now,
	}
	g.ask, g.kick = g.askServers, g.kickFrom
	g.forget()
	return g
}

// forget starts over. Who has flooded the bus stays known.
func (g *guard) forget() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.conns, g.of, g.sent = map[connection]*sender{}, map[string]map[connection]*sender{}, nil
	g.gone, g.looked, g.lookedHere = map[connection]bool{}, map[string]time.Time{}, map[string]time.Time{}
}

const (
	// restartAfter is how soon the guard starts again after it has stopped.
	restartAfter = time.Second
	// tries is how often to try to suspend somebody for another name. A flood comes again, and that needn't.
	tries = 3
	// databaseFor is how long the database has for a note. It mustn't hold up the guard.
	databaseFor = 10 * time.Second
	// noteEvery is how often it's noted that somebody looks.
	noteEvery = time.Minute
	// forgetAfter is how long to remember a connection that no server speaks of any more.
	forgetAfter = time.Minute
	// maxName is how much of what somebody calls itself goes into the log.
	maxName = 100

	// page is how many connections to ask for at a time. The server sorts all of them for each page, so
	// small ones are more work.
	page = 1024
	// quiet is how long to wait for another server's answer, after one's.
	quiet = 300 * time.Millisecond
	// lookFor is how long a server has for its first. In a flood, it's busy.
	lookFor = 10 * time.Second
)

// run works until ctx is cancelled. While it can't, everything else on the bus goes on.
func (g *guard) run(ctx context.Context) {
	for ctx.Err() == nil {
		err := g.watch(ctx)
		if ctx.Err() != nil {
			return
		}
		g.log.ErrorContext(ctx, "the guard against floods on the bus has stopped; starting it again", "error", err, "in", restartAfter)
		select {
		case <-ctx.Done():
		case <-time.After(restartAfter):
		}
	}
}

// caught turns a panic into an error. Whatever is wrong with one message or one look, the next one has to
// be looked at too.
func caught(err *error) {
	if p := recover(); p != nil {
		*err = fmt.Errorf("keeper: the guard panicked: %v\n%s", p, debug.Stack())
	}
}

// watch looks until ctx is cancelled, or something goes wrong that it can't deal with.
func (g *guard) watch(ctx context.Context) (err error) {
	defer caught(&err)
	g.forget()
	// All of them through one channel, because a connection has to come before it goes.
	events := make(chan *nats.Msg, 1<<16)
	for _, account := range g.accounts {
		for _, what := range []string{"CONNECT", "DISCONNECT"} {
			sub, err := g.system.ChanSubscribe("$SYS.ACCOUNT."+account+"."+what, events)
			if err != nil {
				return fmt.Errorf("keeper: listening for connections: %w", err)
			}
			defer func() { _ = sub.Unsubscribe() }()
		}
	}
	var hearing sync.WaitGroup
	defer hearing.Wait()
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	hearing.Go(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case m := <-events:
				if err := g.hear(m); err != nil {
					g.log.ErrorContext(ctx, "couldn't deal with an event of the NATS server", "error", err)
				}
			}
		}
	})
	hearing.Go(func() { g.suspendMisnamed(ctx) })
	noted, last, phase := time.Time{}, "", startup.Begin()
	for {
		rates, complete, err := g.look(ctx)
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err != nil:
			if level := phase.Level(); level.String()+err.Error() != last {
				last = level.String() + err.Error()
				g.log.Log(ctx, level, "can't look for floods on the bus; still trying", "error", err)
			}
		default:
			last = ""
			if complete && g.guarding != nil && time.Since(noted) > noteEvery {
				once, cancel := context.WithTimeout(ctx, databaseFor)
				if err := g.guarding(once); err == nil {
					noted = time.Now()
				} // or it's noted the next time
				cancel()
			}
			for nkey, rate := range rates {
				if most := g.most[rate.account]; rate.Messages > most.Messages || rate.Bytes > most.Bytes {
					g.flood(ctx, nkey, rate.Second, time.Now())
				}
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(g.limits.Every/2 + rand.N(g.limits.Every)): //nolint:gosec // nobody gains much by guessing it
		}
	}
}

// event is what the server says when somebody connects or disconnects.
type event struct {
	Server struct{ ID string }
	Client struct {
		ID          uint64
		User        string
		Acc         string
		JWT         string
		Start, Stop time.Time
	}
	// Sent is what the client has sent. What it has received is there too.
	Sent struct{ Msgs, Bytes int64 }
}

func (g *guard) hear(m *nats.Msg) (err error) {
	defer caught(&err)
	var e event
	if err := json.Unmarshal(m.Data, &e); err != nil {
		return fmt.Errorf("keeper: %w", err)
	}
	if strings.HasSuffix(m.Subject, ".DISCONNECT") {
		g.disconnected(e)
	} else {
		g.connected(e)
	}
	return nil
}

// whose returns the nkey that a connection's JWT is for, or something that stands for the connection if
// it doesn't have a good one. The server has checked the one that somebody is on with. But they can log in
// again on the same connection, and until it has checked that one, it shows that one already.
func (g *guard) whose(c connection, token, account string) (nkey string, good bool) {
	claims, err := jwt.DecodeUserClaims(token) // this checks the signature
	if err != nil || claims.IssuerAccount != account || !slices.Contains(g.signers[account], claims.Issuer) {
		return fmt.Sprintf("connection %d to %s", c.id, c.server), false
	}
	return claims.Subject, true
}

// connected deals with a login. The server only says so once it has checked it.
func (g *guard) connected(e event) {
	c := connection{e.Server.ID, e.Client.ID}
	nkey, good := g.whose(c, e.Client.JWT, e.Client.Acc)
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.conns[c]
	if s == nil {
		s = &sender{nkey: nkey, account: e.Client.Acc, proven: good, start: e.Client.Start, at: e.Client.Start, seen: time.Now()}
		g.add(c, s)
	}
	if s.nkey != nkey || e.Client.User != nkey {
		// Honest ones don't log in twice, or say that they're somebody else.
		if !s.leaving {
			g.log.Warn("cut somebody off who logged in under another name", "nkey", s.nkey, "name", e.Client.User[:min(len(e.Client.User), maxName)])
			g.cut(c, s)
		}
		if good {
			g.noteMisnamed(nkey)
		}
		if s.proven && s.nkey != nkey {
			g.noteMisnamed(s.nkey) // they have the keys of both
		}
		return
	}
	g.crowd(nkey)
}

// noteMisnamed has somebody suspended soon. If too many wait for that, they're only cut off.
func (g *guard) noteMisnamed(nkey string) {
	select {
	case g.misnamed <- nkey:
	default:
	}
}

// suspendMisnamed suspends whoever logged in under another name, until ctx is cancelled.
func (g *guard) suspendMisnamed(ctx context.Context) {
	for {
		var nkey string
		select {
		case <-ctx.Done():
			return
		case nkey = <-g.misnamed:
		}
		for try := range tries {
			once, cancel := context.WithTimeout(ctx, databaseFor)
			err := g.suspend(once, nkey, Reason{OtherName: true})
			cancel()
			if err == nil {
				g.log.ErrorContext(ctx, "somebody logged in to the bus under another name, so it's suspended", "nkey", nkey)
				break
			}
			if ctx.Err() != nil {
				return
			}
			g.log.ErrorContext(ctx, "couldn't suspend somebody who logged in under another name; it's only cut off", "nkey", nkey, "try", try+1, "error", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(restartAfter):
			}
		}
	}
}

func (g *guard) add(c connection, s *sender) {
	g.conns[c] = s
	if g.of[s.nkey] == nil {
		g.of[s.nkey] = map[connection]*sender{}
	}
	g.of[s.nkey][c] = s
}

func (g *guard) remove(c connection) {
	s := g.conns[c]
	delete(g.conns, c)
	delete(g.of[s.nkey], c)
	if len(g.of[s.nkey]) == 0 {
		delete(g.of, s.nkey)
	}
}

// crowd cuts the oldest connections of an identity that has too many.
func (g *guard) crowd(nkey string) {
	var all []connection
	for c, s := range g.of[nkey] {
		if !s.leaving {
			all = append(all, c)
		}
	}
	if len(all) <= g.limits.Connections {
		return
	}
	slices.SortFunc(all, func(a, b connection) int {
		return cmp.Or(g.conns[a].start.Compare(g.conns[b].start), cmp.Compare(a.id, b.id))
	})
	for _, c := range all[:len(all)-g.limits.Connections] {
		g.cut(c, g.conns[c])
	}
}

// cut ends a connection.
func (g *guard) cut(c connection, s *sender) {
	s.leaving = true
	if err := g.kick(c); err != nil {
		g.log.Warn("couldn't cut a connection; trying again soon", "error", err)
	}
}

func (g *guard) kickFrom(c connection) error {
	// Nobody reads the answer, but the server ignores a request that doesn't want one.
	return g.system.PublishRequest("$SYS.REQ.SERVER."+c.server+".KICK", g.system.NewInbox(), fmt.Appendf(nil, `{"cid":%d}`, c.id))
}

func (g *guard) disconnected(e event) {
	c := connection{e.Server.ID, e.Client.ID}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.gone[c] = true
	// The event has a JWT too. But if somebody's second login on a connection failed, it's that one.
	if s := g.conns[c]; s != nil {
		g.count(c, s, traffic{e.Sent.Msgs, e.Sent.Bytes}, e.Client.Stop)
		g.remove(c)
	}
}

// count takes note of how much has come over a connection by now.
func (g *guard) count(c connection, s *sender, sent traffic, at time.Time) {
	if !s.tail {
		g.sent = append(g.sent, stretch{s.nkey, s.account, c.server, sent.minus(s.sent), at.Sub(s.at), time.Now()})
	}
	s.sent, s.at, s.tail = sent, at, false
}

// cutAll ends all connections of an identity that sends too much. It returns whether that has happened too
// often for it to come back.
func (g *guard) cutAll(nkey string, now time.Time) (enough bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for other, all := range g.flooded {
		if all = slices.DeleteFunc(all, func(at time.Time) bool { return now.Sub(at) > g.limits.Within }); len(all) == 0 {
			delete(g.flooded, other)
		} else {
			g.flooded[other] = all
		}
	}
	all := append(g.flooded[nkey], now)
	g.flooded[nkey] = all
	enough = len(all) >= g.limits.Often || len(all) > 1 && now.Sub(all[len(all)-2]) <= g.limits.Again
	for c, s := range g.of[nkey] {
		s.tail = true
		if !s.leaving {
			g.cut(c, s)
		}
	}
	return enough
}

// flood deals with an identity that sends too much. It may be gone by now, and will be back.
func (g *guard) flood(ctx context.Context, nkey string, rate Second, now time.Time) {
	if !g.cutAll(nkey, now) {
		g.log.WarnContext(ctx, "cut off somebody who flooded the bus", "nkey", nkey, "messages_per_second", rate.Messages, "bytes_per_second", rate.Bytes)
		return
	}
	g.log.ErrorContext(ctx, "somebody floods the bus again, so it's suspended", "nkey", nkey, "messages_per_second", rate.Messages, "bytes_per_second", rate.Bytes)
	once, cancel := context.WithTimeout(ctx, databaseFor)
	defer cancel()
	if err := g.suspend(once, nkey, Reason{Sent: rate}); err != nil {
		if ctx.Err() == nil {
			g.log.ErrorContext(ctx, "couldn't suspend it; it's only cut off", "nkey", nkey, "error", err)
		}
		return
	}
	// That settles it. What it still sends until the server knows isn't another reason.
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.flooded, nkey)
}

// answer is what a server says about the connections to an account.
type answer struct {
	Server struct{ ID string }
	Data   struct {
		Now         time.Time
		Connections []struct {
			ID    uint64 `json:"cid"`
			Start time.Time
			Msgs  int64 `json:"in_msgs"`
			Bytes int64 `json:"in_bytes"`
			JWT   string
		}
		Total int
	}
	Error *struct{ Description string }
}

// sight is a connection as a server describes it.
type sight struct {
	account, jwt string
	start, at    time.Time
	sent         traffic
}

// look returns how much each identity has sent a second since the last time. It's complete if there was
// a last time with all servers. If one was never looked at, it only knows about who came since.
func (g *guard) look(ctx context.Context) (rates map[string]pace, complete bool, err error) {
	began := g.clock()
	g.mu.Lock()
	clear(g.gone)
	g.sent = slices.DeleteFunc(g.sent, func(s stretch) bool { return time.Since(s.noted) > forgetAfter })
	g.mu.Unlock()
	seen, asked := map[connection]sight{}, map[string]time.Time{}
	for _, account := range g.accounts {
		servers := 0 // that's not known yet
		for offset, more := 0, true; more; offset += page {
			more = false
			answers, err := g.ask(ctx, account, offset, servers)
			if err != nil {
				return nil, false, err
			}
			servers = len(answers)
			for _, a := range answers {
				if at, ok := asked[a.Server.ID]; !ok || a.Data.Now.Before(at) {
					asked[a.Server.ID] = a.Data.Now
				}
				for _, c := range a.Data.Connections {
					seen[connection{a.Server.ID, c.ID}] = sight{account, c.JWT, c.Start, a.Data.Now, traffic{c.Msgs, c.Bytes}}
				}
				more = more || offset+page < a.Data.Total
			}
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	for c, v := range seen {
		if !g.gone[c] {
			g.see(c, v, now)
		}
	}
	for c, s := range g.conns {
		// If a connection ends while it asks for one page after the other, the next page begins one
		// too late. So a connection that's missing here needn't be gone.
		if now.Sub(s.seen) > forgetAfter {
			g.remove(c)
		}
	}
	for nkey := range g.of {
		g.crowd(nkey)
	}
	return g.rates(asked, began), g.lookedAt(asked, began), nil
}

// see takes note of what a server says about a connection.
func (g *guard) see(c connection, v sight, now time.Time) {
	s := g.conns[c]
	if s == nil {
		nkey, _ := g.whose(c, v.jwt, v.account)
		s = &sender{nkey: nkey, account: v.account, start: v.start, at: v.start}
		if last := g.looked[c.server]; last.IsZero() || !v.start.After(last) {
			// It has been there for longer, and there's no telling when it sent that.
			s.sent, s.at = v.sent, v.at
		}
		g.add(c, s)
	}
	s.seen = now
	g.count(c, s, v.sent, v.at)
	if s.leaving {
		g.cut(c, s) // it can't have heard
	}
}

// rates adds up what everybody has sent, for the servers that were asked at these times, by their clocks and
// by ours.
func (g *guard) rates(asked map[string]time.Time, here time.Time) map[string]pace {
	type sum struct{ messages, bytes float64 }
	sums, accounts := map[string]sum{}, map[string]string{}
	g.sent = slices.DeleteFunc(g.sent, func(s stretch) bool {
		at, ok := asked[s.server]
		if !ok {
			return false // for when it answers again
		}
		// A connection that's new counts as if it had been there since the last look. Everybody may send
		// a lot for a moment.
		took := max(s.took, g.limits.Every/2)
		if last := g.looked[s.server]; !last.IsZero() {
			took = max(took, at.Sub(last), here.Sub(g.lookedHere[s.server]))
		} else {
			took = max(took, g.limits.Every)
		}
		n := sums[s.nkey]
		sums[s.nkey] = sum{n.messages + float64(s.messages)/took.Seconds(), n.bytes + float64(s.bytes)/took.Seconds()}
		accounts[s.nkey] = s.account
		return true
	})
	rates := map[string]pace{}
	for nkey, n := range sums {
		rates[nkey] = pace{Second{int(n.messages), int(n.bytes)}, accounts[nkey]}
	}
	return rates
}

// lookedAt notes down when the servers were looked at, and returns whether all of them had been before.
func (g *guard) lookedAt(asked map[string]time.Time, here time.Time) (before bool) {
	before = len(asked) > 0
	for server := range asked {
		before = before && !g.looked[server].IsZero()
		g.lookedHere[server] = here
	}
	maps.Copy(g.looked, asked)
	return before
}

// askServers gets a page of an account's connections from every server. It waits for this many answers,
// or, if that's zero, until no more come.
func (g *guard) askServers(ctx context.Context, account string, offset, servers int) ([]answer, error) {
	inbox := g.system.NewInbox()
	sub, err := g.system.SubscribeSync(inbox)
	if err != nil {
		return nil, fmt.Errorf("keeper: %w", err)
	}
	defer func() { _ = sub.Unsubscribe() }()
	if err := g.system.PublishRequest("$SYS.REQ.ACCOUNT."+account+".CONNZ", inbox, fmt.Appendf(nil, `{"auth":true,"offset":%d,"limit":%d}`, offset, page)); err != nil {
		return nil, fmt.Errorf("keeper: asking for connections: %w", err)
	}
	var all []answer
	for wait := lookFor; servers == 0 || len(all) < servers; {
		once, cancel := context.WithTimeout(ctx, wait)
		m, err := sub.NextMsgWithContext(once)
		cancel()
		if errors.Is(err, context.DeadlineExceeded) && len(all) > 0 && servers == 0 {
			return all, nil
		}
		if err != nil {
			return nil, fmt.Errorf("keeper: asking for connections: %w", err)
		}
		if len(m.Data) == 0 {
			if m.Header.Get("Status") == "503" {
				return nil, errors.New("keeper: asking for connections: no server answers")
			}
			continue
		}
		var a answer
		if err := json.Unmarshal(m.Data, &a); err != nil {
			return nil, fmt.Errorf("keeper: asking for connections: %w", err)
		}
		if a.Error != nil {
			return nil, fmt.Errorf("keeper: asking for connections: %s", a.Error.Description)
		}
		all = append(all, a)
		if servers == 0 {
			wait = quiet
		}
	}
	return all, nil
}
