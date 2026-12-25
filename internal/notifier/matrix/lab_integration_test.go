//go:build integration

package matrix

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/crypto"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"
	"maunium.net/go/mautrix/synapseadmin"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/notifier/alert/alerttest"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

const password = "only for tests"

func keys(t testing.TB, letters ...string) *secrets.Keyring {
	t.Helper()
	var lines []string
	for _, l := range letters {
		lines = append(lines, strings.Repeat(l, 2*secrets.KeySize))
	}
	k, err := secrets.Parse(strings.Join(lines, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// lab is an installation of the organization "acme", and a homeserver. The homeserver is one
// that testdata/servers.sh has started. Without it, the tests that need one are skipped.
type lab struct {
	t        *testing.T
	db       *dbtest.DB
	pool     *pgxpool.Pool
	keys     *secrets.Keyring
	channels *channel.Store
	url      string
	secret   string
	log      *logs
}

// logs keeps what the bot logs.
type logs struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logs) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func newLab(t *testing.T) *lab {
	t.Helper()
	l := emptyLab(t)
	l.exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	l.addPeople()
	return l
}

func (l *lab) exec(sql string, args ...any) {
	l.t.Helper()
	if _, err := l.pool.Exec(l.t.Context(), sql, args...); err != nil {
		l.t.Fatalf("%s: %v", sql, err)
	}
}

// addPeople makes the organization where other people's clients keep their keys. It's younger
// than any other, so the bot doesn't take it for its own.
func (l *lab) addPeople() {
	l.t.Helper()
	l.exec(`INSERT INTO organizations (org_id, name, created_at) VALUES ('people', 'People', now() + interval '1 day')`)
}

// emptyLab is a lab that hasn't been set up. It has no organization yet.
func emptyLab(t *testing.T) *lab {
	t.Helper()
	l := &lab{t: t, url: os.Getenv("PANOPTES_TEST_MATRIX"), secret: os.Getenv("PANOPTES_TEST_MATRIX_SECRET"), keys: keys(t, "a"), log: &logs{}}
	if l.url == "" {
		t.Skip("PANOPTES_TEST_MATRIX isn't set. testdata/servers.sh starts a homeserver for this")
	}
	l.db = dbtest.New(t)
	l.pool = l.db.App
	l.channels = channel.NewStore(l.pool, l.keys, nil)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("the bot's log:\n%s", l.log)
		}
	})
	return l
}

// account registers somebody whose name starts with this.
func (l *lab) account(name string) id.UserID {
	l.t.Helper()
	admin, err := mautrix.NewClient(l.url, "", "")
	if err != nil {
		l.t.Fatal(err)
	}
	resp, err := (&synapseadmin.Client{Client: admin}).SharedSecretRegister(l.t.Context(), l.secret, synapseadmin.ReqSharedSecretRegister{
		Username: strings.ToLower(name + "-" + db.NewID()), Password: password, InhibitLogin: true,
	})
	if err != nil {
		l.t.Fatal(err)
	}
	return resp.UserID
}

// login signs somebody in on a new device.
func (l *lab) login(user id.UserID) *mautrix.Client {
	l.t.Helper()
	c, err := mautrix.NewClient(l.url, "", "")
	if err != nil {
		l.t.Fatal(err)
	}
	if _, err := c.Login(l.t.Context(), &mautrix.ReqLogin{
		Type: mautrix.AuthTypePassword, Identifier: mautrix.UserIdentifier{Type: mautrix.IdentifierTypeUser, User: string(user)},
		Password: password, StoreCredentials: true,
	}); err != nil {
		l.t.Fatal(err)
	}
	return c
}

func (l *lab) config(token string) Config {
	l.t.Helper()
	guard, err := outbound.New(outbound.Config{})
	if err != nil {
		l.t.Fatal(err)
	}
	return Config{
		Pool: l.pool, Keys: l.keys, Channels: l.channels, Guard: guard, Log: slog.New(slog.NewTextHandler(l.log, nil)),
		Homeserver: l.url, Token: func() (string, error) { return token, nil },
		Refresh: time.Second, Check: 50 * time.Millisecond, RetryMin: 100 * time.Millisecond, RetryMax: time.Second,
	}
}

// start runs a bot with this token. stop ends it, and waits until it's gone.
func (l *lab) start(token string) (c *Client, stop func()) {
	l.t.Helper()
	c, err := New(l.config(token))
	if err != nil {
		l.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = c.Run(ctx) }()
	stop = sync.OnceFunc(func() { cancel(); <-done })
	l.t.Cleanup(stop)
	return c, stop
}

func eventually(t testing.TB, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (l *lab) connected(c *Client) *bot {
	l.t.Helper()
	eventually(l.t, "the bot is connected", func() bool { b, _ := c.current(); return b != nil })
	b, _ := c.current()
	return b
}

// person is somebody with a client that can read encrypted messages.
type person struct {
	l      *lab
	client *mautrix.Client
	syncer *syncer
	using  sync.Mutex // for the machine
	mach   *crypto.OlmMachine

	mu   sync.Mutex
	read []*event.Event          // messages that could be decrypted
	lost map[id.EventID]error    // and those that couldn't
	seen map[id.EventID]struct{} // the encrypted ones, all of them
}

// person signs somebody in. If they're verified, their device is signed with an identity, which
// is made if they have none yet. prepare is called before their client starts.
func (l *lab) person(user id.UserID, verified bool, prepare ...func(*person)) *person {
	l.t.Helper()
	p := &person{l: l, client: l.login(user), lost: map[id.EventID]error{}, seen: map[id.EventID]struct{}{}}
	rooms := mautrix.NewMemoryStateStore().(*mautrix.MemoryStateStore)
	p.client.StateStore = rooms
	ctx := l.t.Context()
	s, err := openStore(ctx, l.pool, l.keys, "people", user, p.client.DeviceID)
	if err != nil {
		l.t.Fatal(err)
	}
	p.mach = crypto.NewOlmMachine(p.client, nil, s, rooms)
	if err := errors.Join(p.mach.Load(ctx), p.mach.ShareKeys(ctx, -1)); err != nil {
		l.t.Fatal(err)
	}
	if verified {
		p.verify()
	}
	p.syncer = &syncer{mautrix.NewDefaultSyncer(), &p.using}
	p.client.Syncer = p.syncer
	syncer := p.syncer
	syncer.OnSync(p.mach.ProcessSyncResponse)
	syncer.OnEvent(p.client.StateStoreSyncHandler)
	syncer.OnEventType(event.EventEncrypted, func(ctx context.Context, evt *event.Event) {
		if evt.Sender == p.client.UserID {
			return
		}
		p.mu.Lock()
		p.seen[evt.ID] = struct{}{}
		p.mu.Unlock()
		go p.decrypt(ctx, evt)
	})
	for _, f := range prepare {
		f(p)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = p.client.SyncWithContext(ctx) }()
	l.t.Cleanup(func() { cancel(); <-done })
	return p
}

func (p *person) decrypt(ctx context.Context, evt *event.Event) {
	read := func() (*event.Event, error) {
		p.using.Lock()
		defer p.using.Unlock()
		plain, err := p.mach.DecryptMegolmEvent(ctx, evt)
		if err == nil && strings.HasPrefix(plain.Type.Type, "m.key.verification.") {
			p.syncer.Dispatch(ctx, plain)
		}
		return plain, err
	}
	plain, err := read()
	if errors.Is(err, crypto.ErrNoSessionFound) {
		content := evt.Content.AsEncrypted()
		p.mach.WaitForSession(ctx, evt.RoomID, content.SenderKey, content.SessionID, 3*time.Second)
		plain, err = read()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err != nil {
		p.lost[evt.ID] = err
		return
	}
	p.read = append(p.read, plain)
}

// verify gives them an identity, and signs their device with it.
func (p *person) verify() string {
	p.l.t.Helper()
	p.using.Lock()
	defer p.using.Unlock()
	recovery, _, err := p.mach.GenerateAndUploadCrossSigningKeys(p.l.t.Context(), func(ui *mautrix.RespUserInteractive) any {
		return &mautrix.ReqUIAuthLogin{
			BaseAuthData: mautrix.BaseAuthData{Type: mautrix.AuthTypePassword, Session: ui.Session},
			Identifier:   mautrix.UserIdentifier{Type: mautrix.IdentifierTypeUser, User: p.client.UserID.String()}, Password: password,
		}
	}, "")
	if err == nil {
		err = errors.Join(p.mach.SignOwnDevice(p.l.t.Context(), p.mach.OwnIdentity()), p.mach.SignOwnMasterKey(p.l.t.Context()))
	}
	if err != nil {
		p.l.t.Fatal(err)
	}
	return recovery
}

// room makes one, invites these users, and has those who are persons join.
func (p *person) room(encrypted bool, invite []id.UserID, join ...*person) id.RoomID {
	p.l.t.Helper()
	req := &mautrix.ReqCreateRoom{Preset: "private_chat", Invite: invite}
	for _, o := range join {
		req.Invite = append(req.Invite, o.client.UserID)
	}
	if encrypted {
		req.InitialState = []*event.Event{{Type: event.StateEncryption, Content: event.Content{Parsed: &event.EncryptionEventContent{Algorithm: id.AlgorithmMegolmV1}}}}
	}
	resp, err := p.client.CreateRoom(p.l.t.Context(), req)
	if err != nil {
		p.l.t.Fatal(err)
	}
	for _, o := range join {
		if _, err := o.client.JoinRoomByID(p.l.t.Context(), resp.RoomID); err != nil {
			p.l.t.Fatal(err)
		}
	}
	return resp.RoomID
}

// messages returns what they could read in a room, once there are this many.
func (p *person) messages(room id.RoomID, n int) []*event.Event {
	p.l.t.Helper()
	var found []*event.Event
	eventually(p.l.t, fmt.Sprintf("%s has read %d messages in %s", p.client.UserID, n, room), func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		found = nil
		for _, e := range p.read {
			if e.RoomID == room {
				found = append(found, e)
			}
		}
		return len(found) >= n
	})
	return found
}

// kept waits until they have got this many encrypted messages, and checks that they can read
// none.
func (p *person) kept(n int) {
	p.l.t.Helper()
	eventually(p.l.t, fmt.Sprintf("%s has given up on %d messages", p.client.UserID, n), func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return len(p.seen) >= n && len(p.read)+len(p.lost) == len(p.seen)
	})
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, e := range p.read {
		p.l.t.Errorf("%s can read %q", p.client.UserID, e.Content.AsMessage().Body)
	}
}

// channel makes one for these rooms.
func (l *lab) channel(rooms []id.RoomID, allowed ...id.UserID) *channel.Channel {
	l.t.Helper()
	c, err := l.channels.Create(l.t.Context(), "acme", settings(rooms, allowed...), "")
	if err != nil {
		l.t.Fatal(err)
	}
	return c
}

func settings(rooms []id.RoomID, allowed ...id.UserID) channel.Settings {
	m := &channel.MatrixConfig{}
	for _, r := range rooms {
		m.Rooms = append(m.Rooms, string(r))
	}
	for _, u := range allowed {
		m.AllowedUsers = append(m.AllowedUsers, string(u))
	}
	return channel.Settings{Name: "Chat", Enabled: true, Matrix: m}
}

// change sets who may read a channel.
func (l *lab) change(c *channel.Channel, rooms []id.RoomID, allowed ...id.UserID) *channel.Channel {
	l.t.Helper()
	now, err := l.channels.Update(l.t.Context(), "acme", c.ID, settings(rooms, allowed...), nil)
	if err != nil {
		l.t.Fatal(err)
	}
	return now
}

// warnings waits until the channel's warnings are those that have these texts in them, one each.
func (l *lab) warnings(c *channel.Channel, want ...string) {
	l.t.Helper()
	var got []string
	eventually(l.t, fmt.Sprintf("there are warnings about %q", want), func() bool {
		now, err := l.channels.Get(l.t.Context(), "acme", c.ID)
		if err != nil {
			l.t.Fatal(err)
		}
		got = now.Health.Warnings
		return len(got) == len(want) && !slices.ContainsFunc(want, func(w string) bool {
			return !slices.ContainsFunc(got, func(g string) bool { return strings.Contains(g, w) })
		})
	})
}

// send has the bot send an alert about a device with this name, until it works.
func (l *lab) send(c *Client, ch *channel.Channel, room id.RoomID, n int, name string) {
	l.t.Helper()
	var last error
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if _, last = c.Send(l.t.Context(), ch, string(room), alerttest.NewDevice(n, name)); last == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	l.t.Fatalf("sending to %s: %v", room, last)
}

// refuses checks that the bot doesn't send, and why.
func (l *lab) refuses(c *Client, ch *channel.Channel, room id.RoomID, says string, permanent bool) {
	l.t.Helper()
	_, err := c.Send(l.t.Context(), ch, string(room), alerttest.NewDevice(99, "refused"))
	var f *outbound.Failure
	if !errors.As(err, &f) || !strings.Contains(f.Reason, says) || f.Permanent != permanent {
		l.t.Errorf("Send = %v, want something with %q, permanent: %v", err, says, permanent)
	}
}
