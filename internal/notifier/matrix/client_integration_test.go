//go:build integration

package matrix

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.mau.fi/util/jsontime"
	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/crypto"
	"maunium.net/go/mautrix/crypto/verificationhelper"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"

	"github.com/melonsmasher/panoptes/internal/notifier/alert/alerttest"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
)

// One alert goes to two rooms. Only those get to read it who are allowed to and have a verified
// device, whoever else is there.
func TestIntegrationMatrixWhoCanRead(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	botUser := l.account("bot")
	alice, bob, eve := l.person(l.account("alice"), true), l.person(l.account("bob"), false), l.person(l.account("eve"), true)
	one, two := alice.room(true, []id.UserID{botUser}, bob, eve), alice.room(true, []id.UserID{botUser}, bob, eve)
	rooms := []id.RoomID{one, two}
	ch := l.channel(rooms, alice.client.UserID, bob.client.UserID)

	c, _ := l.start(l.login(botUser).AccessToken)
	l.connected(c)
	const name = "<b>nas</b> @room login.example.com"
	for _, room := range rooms {
		l.send(c, ch, room, 1, name)
		l.send(c, ch, room, 1, name) // as if the answer had been lost
	}
	l.send(c, ch, one, 2, "another")

	want := alerttest.NewDevice(1, name)
	for room, n := range map[id.RoomID]int{one: 2, two: 1} {
		got := alice.messages(room, n)
		if len(got) != n {
			t.Errorf("alice has %d messages in %s, want %d: the one that was sent twice counts once", len(got), room, n)
		}
		m := got[0].Content.AsMessage()
		if m.Body != want.Plain(0) || m.FormattedBody != want.HTML(0) || m.Format != event.FormatHTML || m.MsgType != event.MsgText {
			t.Errorf("alice reads %+v", m)
		}
		if raw := string(got[0].Content.VeryRaw); !strings.Contains(raw, `"m.mentions":{}`) || strings.Contains(raw, "@room") {
			t.Errorf("the message could mention somebody: %s", raw)
		}
		if got[0].Sender != botUser {
			t.Errorf("the message is from %s", got[0].Sender)
		}
	}
	bob.kept(3)
	eve.kept(3)
	l.warnings(ch, "no verified identity", string(eve.client.UserID)+" is there", string(eve.client.UserID)+" is there", string(bob.client.UserID)+" has no verified devices")

	// Once bob has verified his device, he gets the next one.
	bob.verify()
	eventually(t, "the bot has noticed", func() bool {
		l.send(c, ch, two, 3, "third")
		b, _ := c.current()
		return b != nil && len(b.store.audience(two).Devices) == 2
	})
	l.send(c, ch, two, 4, "fourth")
	bob.messages(two, 1)
}

func TestIntegrationMatrixRefusals(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	botUser := l.account("bot")
	alice, eve := l.person(l.account("alice"), true), l.person(l.account("eve"), true)
	plain, foreign := alice.room(false, []id.UserID{botUser}), eve.room(true, []id.UserID{botUser})
	empty := alice.room(true, []id.UserID{botUser}, eve)
	ch := l.channel([]id.RoomID{plain, foreign, empty}, alice.client.UserID)
	c, _ := l.start(l.login(botUser).AccessToken)
	b := l.connected(c)

	l.refuses(c, ch, plain, "isn't encrypted", true)
	l.refuses(c, ch, foreign, "isn't in the room", false)
	l.refuses(c, ch, "!nowhere:matrix.test", "isn't in the room", false)
	// Only alice may read, and she leaves.
	if _, err := alice.client.LeaveRoom(t.Context(), empty); err != nil {
		t.Fatal(err)
	}
	l.refuses(c, ch, empty, "verified device", false)

	members, err := eve.client.JoinedMembers(t.Context(), foreign)
	if err != nil || len(members.Joined) != 1 {
		t.Errorf("the bot has followed an invitation from somebody who isn't allowed to read alerts: %v, %v", members, err)
	}
	found, err := alice.client.Messages(t.Context(), plain, "", "", mautrix.DirectionBackward, nil, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range found.Chunk {
		if e.Sender == b.client.UserID && e.StateKey == nil {
			t.Errorf("the bot has said something in the room without encryption: %s", e.Type.Type)
		}
	}

	// It may be turned on later.
	if _, err := alice.client.SendStateEvent(t.Context(), plain, event.StateEncryption, "", &event.EncryptionEventContent{Algorithm: id.AlgorithmMegolmV1}); err != nil {
		t.Fatal(err)
	}
	l.send(c, ch, plain, 1, "printer")
	alice.messages(plain, 1)
}

// Whoever leaves, or isn't allowed any more, can't read what comes after.
func TestIntegrationMatrixNewKeys(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	botUser := l.account("bot")
	alice, carol, dave := l.person(l.account("alice"), true), l.person(l.account("carol"), true), l.person(l.account("dave"), true)
	room := alice.room(true, []id.UserID{botUser}, carol, dave)
	rooms := []id.RoomID{room}
	ch := l.channel(rooms, alice.client.UserID, carol.client.UserID, dave.client.UserID)
	c, _ := l.start(l.login(botUser).AccessToken)
	b := l.connected(c)
	session := func() id.SessionID { return b.store.audience(room).Session }

	l.send(c, ch, room, 1, "first")
	first := session()
	l.send(c, ch, room, 2, "second")
	if session() != first {
		t.Error("there's a new key although nothing has changed")
	}
	carol.messages(room, 2)
	dave.messages(room, 2)

	if _, err := carol.client.LeaveRoom(t.Context(), room); err != nil {
		t.Fatal(err)
	}
	l.send(c, ch, room, 3, "third")
	second := session()
	if second == first {
		t.Error("carol has left, and there's no new key")
	}
	dave.messages(room, 3)
	ch = l.change(ch, rooms, alice.client.UserID)
	l.send(c, ch, room, 4, "fourth")
	if session() == second {
		t.Error("dave isn't allowed any more, and there's no new key")
	}
	alice.messages(room, 4)
	eventually(t, "dave has given up on the fourth", func() bool { dave.mu.Lock(); defer dave.mu.Unlock(); return len(dave.lost) == 1 })
	if got := dave.messages(room, 3); len(got) != 3 {
		t.Errorf("dave can read %d messages, want 3", len(got))
	}

	// Another device of alice's gets the key once it's verified, and not before.
	phone := l.person(alice.client.UserID, false)
	l.send(c, ch, room, 5, "fifth")
	phone.kept(1)
	phone.uses(func() error {
		phone.mach.CrossSigningKeys = alice.mach.CrossSigningKeys
		return phone.mach.SignOwnDevice(t.Context(), phone.mach.OwnIdentity())
	})
	eventually(t, "the bot has noticed", func() bool { return len(b.trustedNow(t.Context(), alice.client.UserID)) == 2 })
	l.send(c, ch, room, 6, "sixth")
	phone.messages(room, 1)
}

// backup remembers the bot's keys as they are, and returns what puts them back.
func (l *lab) backup() (restore func()) {
	l.t.Helper()
	rows, err := l.pool.Query(l.t.Context(), `SELECT user_id, device_id, kind, key, value FROM matrix_crypto WHERE org_id = 'acme'`)
	if err != nil {
		l.t.Fatal(err)
	}
	kept, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) ([]any, error) { return row.Values() })
	if err != nil || len(kept) == 0 {
		l.t.Fatalf("there's nothing to back up: %v", err)
	}
	return func() {
		l.t.Helper()
		l.exec(`DELETE FROM matrix_crypto WHERE org_id = 'acme'`)
		for _, r := range kept {
			l.exec(`INSERT INTO matrix_crypto (org_id, user_id, device_id, kind, key, value) VALUES ('acme', $1, $2, $3, $4, $5)`, r...)
		}
	}
}

// After a restore, the bot has keys that it has used before. Programs take a message with such a key for
// one that somebody plays back, and don't show it.
func TestIntegrationMatrixAfterARestore(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	botUser := l.account("bot")
	alice, carol := l.person(l.account("alice"), true), l.person(l.account("carol"), true)
	room := alice.room(true, []id.UserID{botUser}, carol)
	rooms := []id.RoomID{room}
	ch := l.channel(rooms, alice.client.UserID)
	token := l.login(botUser).AccessToken
	c, stop := l.start(token)
	before := l.connected(c).mach.OwnIdentity()
	// The bot has an identity, which people have verified.
	if out, err := l.setUp(token, true, password); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	l.warnings(ch, string(carol.client.UserID)+" is there")
	l.send(c, ch, room, 1, "first")
	restore := l.backup()
	l.send(c, ch, room, 2, "second")
	// Another reader means another key, and that goes to alice too.
	ch = l.change(ch, rooms, alice.client.UserID, carol.client.UserID)
	eventually(t, "carol gets the key", func() bool {
		l.send(c, ch, room, 3, "third")
		b, _ := c.current()
		return b != nil && len(b.store.audience(room).Devices) == 2
	})
	stop()
	restore()

	c, stop = l.start(token)
	l.connected(c)
	l.send(c, ch, room, 4, "fourth")
	stop()
	// And once more, from the same backup.
	restore()
	c, _ = l.start(token)
	after := l.connected(c)
	l.send(c, ch, room, 5, "fifth")

	// It's the same bot for everybody: the same device, signed with the same identity, and there's no
	// other.
	if me := after.mach.OwnIdentity(); me.DeviceID != before.DeviceID || me.SigningKey != before.SigningKey || me.IdentityKey != before.IdentityKey {
		t.Errorf("it was %+v, and is %+v now", before, me)
	}
	if ok, err := after.signed(t.Context()); err != nil || !ok {
		t.Errorf("its identity doesn't vouch for it any more: %v", err)
	}
	l.warnings(ch)
	keys, err := alice.client.QueryKeys(t.Context(), &mautrix.ReqQueryKeys{DeviceKeys: map[id.UserID]mautrix.DeviceIDList{botUser: {}}})
	if err != nil || len(keys.DeviceKeys[botUser]) != 1 {
		t.Errorf("alice sees %d devices of the bot, %v", len(keys.DeviceKeys[botUser]), err)
	}

	said := func(p *person, name string) bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return slices.ContainsFunc(p.read, func(e *event.Event) bool { return strings.Contains(e.Content.AsMessage().Body, name) })
	}
	for _, name := range []string{"first", "second", "third", "fourth", "fifth"} {
		eventually(t, "alice reads the "+name, func() bool { return said(alice, name) })
	}
	for _, name := range []string{"fourth", "fifth"} {
		eventually(t, "carol reads the "+name, func() bool { return said(carol, name) })
	}
	alice.mu.Lock()
	defer alice.mu.Unlock()
	for _, err := range alice.lost {
		t.Errorf("alice couldn't read a message: %v", err)
	}
	// Her client says that all of them are from a device of the bot that its identity has signed.
	for _, e := range alice.read {
		if e.Mautrix.TrustState < id.TrustStateCrossSignedTOFU {
			t.Errorf("%q is from a device that's %s", e.Content.AsMessage().Body, e.Mautrix.TrustState)
		}
	}
}

// With another PANOPTES_SECRETS_KEY, the bot starts with both, and then without the old one. For everybody else, nothing has changed:
// it's the same device, and it goes on in the same room.
func TestIntegrationMatrixWithAnotherKey(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	botUser := l.account("bot")
	alice := l.person(l.account("alice"), true)
	room := alice.room(true, []id.UserID{botUser})
	ch := l.channel([]id.RoomID{room}, alice.client.UserID)
	token := l.login(botUser).AccessToken
	c, stop := l.start(token)
	l.send(c, ch, room, 1, "first")
	before := l.connected(c).mach.OwnIdentity()
	for i, now := range [][]string{{"b", "a"}, {"b"}} {
		stop()
		l.keys = keys(t, now...)
		l.channels = channel.NewStore(l.pool, l.keys, nil)
		c, stop = l.start(token)
		if me := l.connected(c).mach.OwnIdentity(); me.DeviceID != before.DeviceID || me.SigningKey != before.SigningKey || me.IdentityKey != before.IdentityKey {
			t.Errorf("with the keys %v, it's %+v, and was %+v", now, me, before)
		}
		l.send(c, ch, room, i+2, "another one")
	}
	alice.messages(room, 3)
}

// If somebody's identity changes, it could be the homeserver's doing.
func TestIntegrationMatrixChangedIdentity(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	botUser := l.account("bot")
	alice := l.person(l.account("alice"), true)
	room := alice.room(true, []id.UserID{botUser})
	rooms := []id.RoomID{room}
	ch := l.channel(rooms, alice.client.UserID)
	c, _ := l.start(l.login(botUser).AccessToken)
	l.send(c, ch, room, 1, "first")
	alice.messages(room, 1)

	alice.verify() // makes another identity
	l.warnings(ch, "no verified identity", "has changed")
	l.refuses(c, ch, room, "verified device", false)

	// The administrator asks her, takes her off, and adds her again.
	other := l.person(l.account("other"), true)
	ch = l.change(ch, rooms, other.client.UserID)
	b := l.connected(c)
	eventually(t, "alice is forgotten", func() bool { return !slices.Contains(b.store.known(), alice.client.UserID) })
	ch = l.change(ch, rooms, alice.client.UserID)
	l.warnings(ch, "no verified identity")
	l.send(c, ch, room, 2, "second")
	alice.messages(room, 2)
}

// The bot goes on with the keys it has, whichever process it runs in.
func TestIntegrationMatrixOneAtATime(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	botUser := l.account("bot")
	alice := l.person(l.account("alice"), true)
	room := alice.room(true, []id.UserID{botUser})
	ch := l.channel([]id.RoomID{room}, alice.client.UserID)
	token := l.login(botUser).AccessToken

	first, stop := l.start(token)
	old := l.connected(first)
	second, _ := l.start(token)
	l.send(first, ch, room, 1, "first")
	session := old.store.audience(room).Session
	if second.Holding() || !first.Holding() {
		t.Error("the second one has the lock, or the first one doesn't")
	}
	l.refuses(second, ch, room, "isn't up yet", false)
	stop()
	eventually(t, "the second one takes over", second.Holding)
	l.send(second, ch, room, 2, "second")
	if first.Holding() {
		t.Error("the first one still believes it has the lock")
	}
	b := l.connected(second)
	if b.store.audience(room).Session == session {
		t.Error("the second one goes on with the first one's key, and can't know whether that was used since")
	}
	got := alice.messages(room, 2)
	if len(got) != 2 {
		t.Errorf("alice can read %d messages, want 2", len(got))
	}

	// The first one missed that it lost the lock. It can't use a key any more.
	err := old.send(context.WithoutCancel(t.Context()), room, []id.UserID{alice.client.UserID}, event.EventMessage, &event.MessageEventContent{MsgType: event.MsgText, Body: "late"}, "late")
	if !errors.Is(err, errTakenOver) {
		t.Errorf("the one that was replaced sends all the same: %v", err)
	}
}

// slowConn answers late once it's told to, as a database does that has a lot to do.
type slowConn struct {
	net.Conn
	slow *atomic.Bool
}

func (c slowConn) Read(p []byte) (int, error) {
	if c.slow.Load() {
		time.Sleep(200 * time.Millisecond) // the lock is checked every 50
	}
	return c.Conn.Read(p)
}

// A database that's only busy hasn't given the lock to anybody else. Starting anew would mean new keys.
func TestIntegrationMatrixBusyDatabase(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	var slow atomic.Bool
	cfg := l.pool.Config()
	cfg.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := new(net.Dialer).DialContext(ctx, network, addr)
		return slowConn{c, &slow}, err
	}
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	l.pool = pool
	c, _ := l.start(l.login(l.account("bot")).AccessToken)
	b := l.connected(c)
	slow.Store(true)
	time.Sleep(time.Second)
	slow.Store(false)
	if now, _ := c.current(); now != b || strings.Contains(l.log.String(), "lost the lock") {
		t.Error("the bot has started anew")
	}
}

func TestIntegrationMatrixLostKeys(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	botUser := l.account("bot")
	alice := l.person(l.account("alice"), true)
	room := alice.room(true, []id.UserID{botUser})
	ch := l.channel([]id.RoomID{room}, alice.client.UserID)
	token := l.login(botUser).AccessToken
	c, stop := l.start(token)
	l.send(c, ch, room, 1, "first")
	stop()

	if _, err := l.pool.Exec(t.Context(), `DELETE FROM matrix_devices WHERE org_id = 'acme'`); err != nil {
		t.Fatal(err)
	}
	c, stop = l.start(token)
	eventually(t, "it says that it needs a new token", func() bool {
		_, err := c.Send(t.Context(), ch, string(room), alerttest.NewDevice(2, "second"))
		return err != nil && strings.Contains(err.Error(), "new access token")
	})
	stop()

	fresh := l.login(botUser)
	c, _ = l.start(fresh.AccessToken)
	l.send(c, ch, room, 3, "third")
	alice.messages(room, 2)
	var devices []string
	if err := l.pool.QueryRow(t.Context(), `SELECT array_agg(device_id) FROM matrix_devices WHERE org_id = 'acme'`).Scan(&devices); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(devices, []string{string(fresh.DeviceID)}) {
		t.Errorf("the devices are %q, want only the new one, %s", devices, fresh.DeviceID)
	}
}

func TestIntegrationMatrixBadToken(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	ch := l.channel([]id.RoomID{"!a:matrix.test"}, "@alice:matrix.test")
	c, _ := l.start("nonsense")
	eventually(t, "it says what's wrong with the token", func() bool {
		_, err := c.Send(t.Context(), ch, "!a:matrix.test", alerttest.NewDevice(1, "x"))
		return err != nil && strings.Contains(err.Error(), "doesn't accept the access token")
	})
	if strings.Contains(l.log.String(), "nonsense") {
		t.Error("the token is in the log")
	}
}

// setUp runs the command, and gives these answers to what it asks.
func (l *lab) setUp(token string, create bool, answers ...string) (string, error) {
	l.t.Helper()
	var out strings.Builder
	err := SetUp(l.t.Context(), l.config(token), create, func(question string) (string, error) {
		_, _ = io.WriteString(&out, question)
		if len(answers) == 0 {
			return "", errors.New("nobody answers")
		}
		answer := answers[0]
		answers = answers[1:]
		return answer, nil
	}, &out)
	return out.String(), err
}

func TestIntegrationMatrixSetUp(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	botUser := l.account("bot")
	alice := l.person(l.account("alice"), true)
	room := alice.room(true, []id.UserID{botUser})
	ch := l.channel([]id.RoomID{room}, alice.client.UserID)
	token := l.login(botUser).AccessToken
	if _, err := l.setUp(token, true); err == nil || !strings.Contains(err.Error(), "hasn't signed in") {
		t.Errorf("before the notifier has run: %v", err)
	}
	c, stop := l.start(token)
	l.connected(c)
	l.warnings(ch, "no verified identity")
	if _, err := l.setUp(token, false, "x"); err == nil || !strings.Contains(err.Error(), "--new") {
		t.Errorf("without an identity: %v", err)
	}
	out, err := l.setUp(token, true, password)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	_, rest, _ := strings.Cut(out, "is:\n\n    ")
	recovery, _, _ := strings.Cut(rest, "\n")
	if len(recovery) < 40 {
		t.Fatalf("there's no recovery key in:\n%s", out)
	}
	l.warnings(ch)
	if _, err := l.setUp(token, true, password); err == nil || !strings.Contains(err.Error(), "already") {
		t.Errorf("a second identity: %v", err)
	}
	stop()

	// The bot's next device is signed with the same identity.
	token = l.login(botUser).AccessToken
	c, _ = l.start(token)
	l.connected(c)
	l.warnings(ch, "no verified identity")
	if _, err := l.setUp(token, false, "EsTc 1234"); err == nil || !strings.Contains(err.Error(), "doesn't work") {
		t.Errorf("a wrong recovery key: %v", err)
	}
	if out, err := l.setUp(token, false, recovery); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	l.warnings(ch)

	// Neither the recovery key nor what it opens is with the notifier.
	b := l.connected(c)
	if b.mach.CrossSigningKeys != nil {
		t.Error("the notifier has the keys that sign its identity")
	}
	if strings.Contains(l.log.String(), recovery) {
		t.Error("the recovery key is in the log")
	}
}

// comparer is somebody who verifies the bot, with the client that mautrix has for that.
type comparer struct {
	*person
	helper *verificationhelper.VerificationHelper
	store  verificationhelper.VerificationStore

	mu    sync.Mutex
	ready bool
	emoji []string
	done  bool
	off   string
}

func (l *lab) comparer(user id.UserID) *comparer {
	l.t.Helper()
	c := &comparer{store: &checks{store: verificationhelper.NewInMemoryVerificationStore()}}
	c.person = l.person(user, true, func(p *person) {
		p.client.Crypto = memberCrypto{p: p}
		p.syncer.OnEvent(func(_ context.Context, evt *event.Event) {
			// The helper takes an event's own ID for the transaction's. In a room, that's the
			// request's.
			var content struct {
				RelatesTo *event.RelatesTo `json:"m.relates_to"`
			}
			if evt.RoomID != "" && strings.HasPrefix(evt.Type.Type, "m.key.verification.") && json.Unmarshal(evt.Content.VeryRaw, &content) == nil {
				evt.ID = content.RelatesTo.GetReferenceID()
			}
		})
		c.helper = verificationhelper.NewVerificationHelper(p.client, p.mach, c.store, c, false, false, true)
		if err := c.helper.Init(l.t.Context()); err != nil {
			l.t.Fatal(err)
		}
	})
	return c
}

// uses does something with a person's machine.
func (p *person) uses(f func() error) {
	p.l.t.Helper()
	p.using.Lock()
	defer p.using.Unlock()
	if err := f(); err != nil {
		p.l.t.Fatal(err)
	}
}

func (c *comparer) set(f func()) { c.mu.Lock(); defer c.mu.Unlock(); f() }

// waits until something has happened, or the verification was called off.
func (c *comparer) waits(what string, ok func() bool) {
	c.l.t.Helper()
	eventually(c.l.t, what, func() bool { c.mu.Lock(); defer c.mu.Unlock(); return ok() || c.off != "" })
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.off != "" {
		c.l.t.Fatalf("waiting until %s: it was called off: %s", what, c.off)
	}
}

func (c *comparer) VerificationRequested(context.Context, id.VerificationTransactionID, id.UserID, id.DeviceID) {
}
func (c *comparer) VerificationReady(context.Context, id.VerificationTransactionID, id.DeviceID, bool, bool, *verificationhelper.QRCode) {
	c.set(func() { c.ready = true })
}
func (c *comparer) VerificationCancelled(_ context.Context, _ id.VerificationTransactionID, code event.VerificationCancelCode, reason string) {
	c.set(func() { c.off = string(code) + ": " + reason })
}
func (c *comparer) VerificationDone(context.Context, id.VerificationTransactionID, event.VerificationMethod) {
	c.set(func() { c.done = true })
}
func (c *comparer) ShowSAS(_ context.Context, _ id.VerificationTransactionID, _ []rune, names []string, _ []int) {
	c.set(func() { c.emoji = names })
}

// checks is the helper's own store, for several at a time.
type checks struct {
	mu    sync.Mutex
	store verificationhelper.VerificationStore
}

func (c *checks) DeleteVerification(ctx context.Context, txn id.VerificationTransactionID) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.store.DeleteVerification(ctx, txn)
}

func (c *checks) GetVerificationTransaction(ctx context.Context, txn id.VerificationTransactionID) (verificationhelper.VerificationTransaction, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.store.GetVerificationTransaction(ctx, txn)
}

func (c *checks) SaveVerificationTransaction(ctx context.Context, txn verificationhelper.VerificationTransaction) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.store.SaveVerificationTransaction(ctx, txn)
}

func (c *checks) FindVerificationTransactionForUserDevice(ctx context.Context, user id.UserID, device id.DeviceID) (verificationhelper.VerificationTransaction, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.store.FindVerificationTransactionForUserDevice(ctx, user, device)
}

func (c *checks) GetAllVerificationTransactions(ctx context.Context) ([]verificationhelper.VerificationTransaction, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.store.GetAllVerificationTransactions(ctx)
}

// memberCrypto encrypts for everybody in a room, as ordinary clients do.
type memberCrypto struct {
	mautrix.CryptoHelper
	p *person
}

func (m memberCrypto) Encrypt(ctx context.Context, room id.RoomID, typ event.Type, content any) (*event.EncryptedEventContent, error) {
	encrypted, err := m.p.mach.EncryptMegolmEvent(ctx, room, typ, content)
	if !crypto.IsShareError(err) {
		return encrypted, err
	}
	members, err := m.p.client.JoinedMembers(ctx, room)
	if err != nil {
		return nil, err
	}
	if err := m.p.mach.ShareGroupSession(ctx, room, slices.Collect(maps.Keys(members.Joined))); err != nil {
		return nil, err
	}
	return m.p.mach.EncryptMegolmEvent(ctx, room, typ, content)
}

// ask starts a verification in a room.
func (c *comparer) ask(room id.RoomID, whom id.UserID) id.VerificationTransactionID {
	c.l.t.Helper()
	c.using.Lock()
	defer c.using.Unlock()
	resp, err := c.client.SendMessageEvent(c.l.t.Context(), room, event.EventMessage, &event.MessageEventContent{
		MsgType: event.MsgVerificationRequest, Body: "I'd like to verify you", FromDevice: c.client.DeviceID, Methods: []event.VerificationMethod{event.VerificationMethodSAS}, To: whom,
	})
	if err != nil {
		c.l.t.Fatal(err)
	}
	transaction := id.VerificationTransactionID(resp.EventID)
	if err := c.store.SaveVerificationTransaction(c.l.t.Context(), verificationhelper.VerificationTransaction{
		ExpirationTime: jsontime.UM(time.Now().Add(time.Minute)), RoomID: room, VerificationState: verificationhelper.VerificationStateRequested,
		TransactionID: transaction, TheirUserID: whom,
	}); err != nil {
		c.l.t.Fatal(err)
	}
	return transaction
}

// Somebody verifies the bot, and their client then trusts its identity.
func TestIntegrationMatrixVerification(t *testing.T) {
	t.Parallel()
	for what, encrypted := range map[string]*bool{"from device to device": nil, "in an encrypted room": new(true), "in a room that isn't": new(false)} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			l := newLab(t)
			botUser := l.account("bot")
			alice := l.comparer(l.account("alice"))
			ctx := t.Context()
			direct := alice.room(encrypted == nil || *encrypted, []id.UserID{botUser})
			l.channel([]id.RoomID{direct}, alice.client.UserID)
			token := l.login(botUser).AccessToken
			c, _ := l.start(token)
			b := l.connected(c)
			if out, err := l.setUp(token, true, password); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			eventually(t, "the bot is in the room", func() bool {
				m, err := alice.client.JoinedMembers(ctx, direct)
				return err == nil && len(m.Joined) == 2
			})
			trusts := func() (yes bool) {
				alice.uses(func() (err error) { yes, err = alice.mach.IsUserTrusted(ctx, botUser); return err })
				return yes
			}
			alice.uses(func() error { _, err := alice.mach.FetchKeys(ctx, []id.UserID{botUser}, true); return err })
			if trusts() {
				t.Fatal("alice trusts the bot from the start")
			}

			var transaction id.VerificationTransactionID
			if encrypted != nil {
				transaction = alice.ask(direct, botUser)
			} else {
				alice.uses(func() (err error) { transaction, err = alice.helper.StartVerification(ctx, botUser); return err })
			}
			alice.waits("the bot is ready", func() bool { return alice.ready })
			alice.uses(func() error { return alice.helper.StartSAS(ctx, transaction) })
			alice.waits("alice sees emoji", func() bool { return alice.emoji != nil })
			// They're the ones in the bot's log.
			eventually(t, "the bot has logged its emoji", func() bool { return strings.Contains(l.log.String(), "emoji=") })
			_, line, _ := strings.Cut(l.log.String(), "emoji=")
			line, _, _ = strings.Cut(line, "\n")
			for rest, i := line, 0; i < len(alice.emoji); i++ {
				var ok bool
				if _, rest, ok = strings.Cut(rest, " "+alice.emoji[i]); !ok {
					t.Fatalf("alice sees %q, and the bot's log says %s", alice.emoji, line)
				}
			}
			alice.uses(func() error { return alice.helper.ConfirmSAS(ctx, transaction) })
			alice.waits("it's done", func() bool { return alice.done })
			if !trusts() {
				t.Error("alice doesn't trust the bot")
			}
			alice.uses(func() error {
				d, err := alice.mach.GetOrFetchDevice(ctx, botUser, b.client.DeviceID)
				if err == nil && d.Trust != id.TrustStateVerified {
					t.Errorf("alice doesn't trust the bot's device: %+v", d)
				}
				return err
			})
			eventually(t, "the bot has heard", func() bool { return strings.Contains(l.log.String(), "the bot was verified") })
		})
	}
}

// Somebody who isn't allowed to read alerts can't verify the bot, nor find out that it's there.
func TestIntegrationMatrixVerificationByStrangers(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	botUser := l.account("bot")
	alice, eve := l.comparer(l.account("alice")), l.comparer(l.account("eve"))
	room := alice.room(true, []id.UserID{botUser}, eve.person)
	l.channel([]id.RoomID{room}, alice.client.UserID)
	token := l.login(botUser).AccessToken
	c, _ := l.start(token)
	l.connected(c)
	if out, err := l.setUp(token, true, password); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	eventually(t, "the bot is in the room", func() bool {
		m, err := alice.client.JoinedMembers(t.Context(), room)
		return err == nil && len(m.Joined) == 3
	})
	eve.ask(room, botUser)
	for _, who := range []*comparer{eve, alice} {
		who.uses(func() error { _, err := who.helper.StartVerification(t.Context(), botUser); return err })
	}
	// The bot has heard eve before it has heard alice.
	alice.waits("the bot is ready", func() bool { return alice.ready })
	eve.mu.Lock()
	defer eve.mu.Unlock()
	if eve.ready || eve.off != "" {
		t.Errorf("the bot has answered eve: ready %v, called off %q", eve.ready, eve.off)
	}
}
