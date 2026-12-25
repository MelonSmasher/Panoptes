// Package matrix delivers alerts to rooms on Matrix, encrypted end to end.
//
// Panoptes is a bot account on somebody's homeserver. It only sends: it takes no commands, and
// answers nobody except to have its identity verified.
//
// # Who can read the alerts
//
// The homeserver can't, and neither can everybody in the room. The key to the messages goes to
// those devices only that belong to a user the channel allows, who is in the room, and that this
// user has signed with their cross-signing identity. The first identity that's seen of a user
// counts as theirs. If it changes, their devices get nothing until an administrator takes them
// off the channel and adds them again.
//
// Before each message, the list of these devices is made anew. If it isn't the list that the
// current key went to, because somebody has left, has a new device or isn't allowed any more,
// there's a new key.
//
// # One at a time
//
// Two processes that use the same keys would encrypt two messages with the same one. So one of
// them holds a lock in Postgres, and runs the client. The others leave Matrix to it. In case it
// loses the lock without noticing, every change to the keys also checks whose they are.
//
// A process never goes on with the keys that another one has sent with. After a restore from a backup,
// they'd be older than what was sent.
//
// # The identity of the bot
//
// The bot has a cross-signing identity too, so that people can verify it once and then rely on
// it. An administrator sets that up with a command of its own (see SetUp). The recovery key
// that it takes stays with them. The notifier never has it, nor the keys that sign.
package matrix

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"
	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/crypto"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

const (
	// requestTimeout is for one request. A sync waits for up to 30 seconds by itself.
	requestTimeout = 90 * time.Second
	// answerTimeout is for a few requests that belong together.
	answerTimeout = 2 * time.Minute

	// lockID is the advisory lock that the process with the client holds.
	lockID int64 = 0x70616e6f_6d617478
)

// Config is what it takes to run the client.
type Config struct {
	Pool *pgxpool.Pool
	Keys *secrets.Keyring
	// Channels has the rooms, and who's allowed to read the alerts there.
	Channels *channel.Store
	Guard    *outbound.Guard
	Log      *slog.Logger

	// Homeserver is its URL, such as https://matrix.example.com.
	Homeserver string
	// Token returns the bot's access token. It's asked for anew with each connection.
	Token func() (string, error)

	// Refresh is how often to look at the rooms, and at everybody's devices. Default 10 minutes.
	Refresh time.Duration
	// Check is how often to make sure of the lock, and to look for changes to the channels.
	// Default 5 seconds.
	Check time.Duration
	// RetryMin and RetryMax bound the wait before connecting again. Defaults 5 seconds and 5
	// minutes.
	RetryMin, RetryMax time.Duration
}

func (c Config) withDefaults() Config {
	or := func(d *time.Duration, def time.Duration) {
		if *d <= 0 {
			*d = def
		}
	}
	or(&c.Refresh, 10*time.Minute)
	or(&c.Check, 5*time.Second)
	or(&c.RetryMin, 5*time.Second)
	or(&c.RetryMax, 5*time.Minute)
	return c
}

// CheckHomeserver says what's wrong with a homeserver's URL.
func CheckHomeserver(raw string) error {
	u, err := mautrix.ParseAndNormalizeBaseURL(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || !strings.HasPrefix(raw, "https://") && !strings.HasPrefix(raw, "http://") {
		return errors.New("that isn't a URL such as https://matrix.example.com")
	}
	return nil
}

// Client is the bot.
type Client struct {
	cfg Config
	log *slog.Logger

	holding atomic.Bool

	mu      sync.Mutex
	bot     *bot              // nil while it isn't connected
	problem *outbound.Failure // why not
}

// New returns a client. It does nothing until it runs.
func New(cfg Config) (*Client, error) {
	if err := CheckHomeserver(cfg.Homeserver); err != nil {
		return nil, fmt.Errorf("matrix: the homeserver: %w", err)
	}
	return &Client{cfg: cfg.withDefaults(), log: cfg.Log, problem: starting()}, nil
}

func starting() *outbound.Failure {
	return &outbound.Failure{Reason: "the connection to the homeserver isn't up yet", Down: true}
}

// Holding reports whether this is the process that delivers to Matrix, if at the moment only by
// saying why it can't.
func (c *Client) Holding() bool { return c.holding.Load() }

func (c *Client) set(b *bot, problem *outbound.Failure) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.bot, c.problem = b, problem
}

func (c *Client) current() (*bot, *outbound.Failure) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bot, c.problem
}

// Run waits for its turn, and then keeps the bot connected, until ctx is cancelled. It returns
// nil.
func (c *Client) Run(ctx context.Context) error {
	if strings.HasPrefix(c.cfg.Homeserver, "http://") {
		c.log.WarnContext(ctx, "the homeserver's URL starts with http://, so the bot's access token is sent unencrypted")
	}
	for ctx.Err() == nil {
		if err := c.hold(ctx); err != nil && ctx.Err() == nil {
			c.log.WarnContext(ctx, "lost the lock for Matrix", "error", err)
		}
		pause(ctx, c.cfg.Check)
	}
	return nil
}

func pause(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// lockTimeout is how long the database may take to say that the lock is still there. If it's only busy,
// giving up the lock would have the bot start anew, with new keys.
const lockTimeout = 5 * time.Second

// hold runs the bot for as long as it has the lock. If somebody else has it, it returns nil.
func (c *Client) hold(ctx context.Context) error {
	lock, err := db.TryLock(ctx, c.cfg.Pool, "$1", lockID)
	if err != nil || lock == nil {
		return err
	}
	defer lock.Release(ctx)
	c.set(nil, starting())
	c.holding.Store(true)
	defer c.holding.Store(false)

	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.connect(ctx)
	}()
	defer func() { stop(nil); <-done }()
	for {
		pause(ctx, c.cfg.Check)
		if ctx.Err() != nil {
			return nil //nolint:nilerr // told to stop
		}
		asking, cancel := context.WithTimeout(ctx, lockTimeout)
		err := lock.Held(asking)
		cancel()
		if err != nil {
			return err
		}
	}
}

// connect keeps the bot connected.
func (c *Client) connect(ctx context.Context) {
	failures := 0
	for ctx.Err() == nil {
		started := time.Now()
		err := c.session(ctx)
		if ctx.Err() != nil {
			break
		}
		if time.Since(started) > c.cfg.RetryMax {
			failures = 0
		}
		f := failure(err)
		f.Down, f.Permanent = true, false // what's meant for Matrix waits for a day, as always
		c.set(nil, f)
		wait := c.cfg.RetryMin
		for range failures {
			wait = min(2*wait, c.cfg.RetryMax)
		}
		failures++
		c.log.WarnContext(ctx, "isn't connected to Matrix", "reason", f.Reason, "error", f.Err, "retry_in", wait)
		pause(ctx, wait)
	}
	c.set(nil, starting())
}

// session signs in and syncs until something goes wrong.
func (c *Client) session(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	b, err := c.signIn(ctx)
	if err != nil {
		cancel()
		return err
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()

	synced := make(chan struct{})
	var once sync.Once
	b.syncer.OnSync(func(context.Context, *mautrix.RespSync, string) bool { once.Do(func() { close(synced) }); return true })
	ended := make(chan error, 1)
	wg.Go(func() { ended <- b.client.SyncWithContext(ctx) })
	select {
	case <-synced:
	case err := <-ended:
		return err
	}
	if err := b.refresh(ctx, true); err != nil {
		return err
	}
	c.set(b, nil)
	c.log.InfoContext(ctx, "connected to Matrix", "user", b.client.UserID, "device", b.client.DeviceID)
	wg.Go(func() { b.watch(ctx) })
	return <-ended
}

// The reasons for not using a device.
var (
	errNoDevice  = &outbound.Failure{Reason: "the access token for Matrix doesn't belong to a device. Sign in with a password to get one that does", Permanent: true}
	errOldDevice = &outbound.Failure{
		Reason: "the keys of the bot's device are gone, or aren't the ones that the homeserver knows. Sign in again as the bot, and give Panoptes the new access token", Permanent: true,
	}
)

// signIn returns the bot, with its keys loaded, and the homeserver knowing them.
func (c *Client) signIn(ctx context.Context) (*bot, error) {
	ctx, cancel := context.WithTimeout(ctx, answerTimeout)
	defer cancel()
	client, err := newClient(ctx, c.cfg)
	if err != nil {
		return nil, err
	}
	orgID, err := organization(ctx, c.cfg.Pool)
	if err != nil {
		return nil, err
	}
	s, err := openStore(ctx, c.cfg.Pool, c.cfg.Keys, orgID, client.UserID, client.DeviceID)
	if err != nil {
		return nil, storeProblem(err)
	}
	b := newBot(c.cfg, client, s)
	if err := b.mach.Load(ctx); err != nil {
		return nil, err
	}
	if err := b.introduce(ctx); err != nil {
		return nil, err
	}
	// Now that this device works, the ones before it are no good any more.
	return b, s.forgetOthers(ctx)
}

func storeProblem(err error) error {
	switch {
	case errors.Is(err, secrets.ErrNoKey):
		return &outbound.Failure{Reason: "Matrix needs the setting PANOPTES_SECRETS_KEY, to keep its keys", Permanent: true, Err: err}
	case errors.Is(err, secrets.ErrCantOpen):
		return &outbound.Failure{
			Reason:    "the keys for Matrix can't be opened, because PANOPTES_SECRETS_KEY has changed. Put the old key back, or sign in again as the bot and give Panoptes the new access token",
			Permanent: true, Err: err,
		}
	}
	return err
}

// newClient signs in, and finds out as whom.
func newClient(ctx context.Context, cfg Config) (*mautrix.Client, error) {
	token, err := cfg.Token()
	if err != nil || token == "" {
		return nil, &outbound.Failure{Reason: "the access token for Matrix can't be read", Permanent: true, Err: err}
	}
	client, err := mautrix.NewClient(cfg.Homeserver, "", token)
	if err != nil {
		return nil, err
	}
	client.Client = cfg.Guard.Client(requestTimeout, client.HomeserverURL.Scheme == "http")
	client.UserAgent = "Panoptes"
	client.IgnoreRateLimit = true                                           // whoever sends waits, and not in the middle of it
	client.Log = zerolog.New(&logWriter{cfg.Log}).Level(zerolog.ErrorLevel) // its warnings are about ordinary things
	who, err := client.Whoami(ctx)
	if err != nil {
		return nil, err
	}
	if who.DeviceID == "" {
		return nil, errNoDevice
	}
	client.UserID, client.DeviceID = who.UserID, who.DeviceID
	return client, nil
}

// organization returns the one that this installation belongs to.
func organization(ctx context.Context, pool *pgxpool.Pool) (string, error) {
	var orgID string
	err := pool.QueryRow(ctx, `SELECT org_id FROM organizations ORDER BY created_at, org_id LIMIT 1`).Scan(&orgID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", &outbound.Failure{Reason: "Panoptes hasn't been set up yet", Err: err}
	}
	if err != nil {
		return "", fmt.Errorf("matrix: looking up the organization: %w", err)
	}
	return orgID, nil
}

// failure turns an error into what people get to see.
func failure(err error) *outbound.Failure {
	var f *outbound.Failure
	if errors.As(err, &f) {
		c := *f // whoever gets it may change it
		return &c
	}
	var answer mautrix.HTTPError
	if !errors.As(err, &answer) || answer.Response == nil {
		return outbound.Failed(err)
	}
	f = outbound.Answered(answer.Response.StatusCode, false)
	f.Err = err
	switch {
	case errors.Is(err, mautrix.MUnknownToken), errors.Is(err, mautrix.MMissingToken):
		f.Reason = "the homeserver doesn't accept the access token any more. Sign in again as the bot, and give Panoptes the new one"
	case errors.Is(err, mautrix.MLimitExceeded):
		f.Reason = "the homeserver wants Panoptes to slow down"
		f.RetryAfter = retryAfter(answer)
	case errors.Is(err, mautrix.MForbidden):
		f.Reason = "the homeserver doesn't let the bot do that"
	}
	return f
}

func retryAfter(answer mautrix.HTTPError) time.Duration {
	if answer.RespError != nil {
		if ms, ok := answer.RespError.ExtraData["retry_after_ms"].(float64); ok && ms > 0 {
			return time.Duration(ms) * time.Millisecond
		}
	}
	if s, err := strconv.ParseUint(answer.Response.Header.Get("Retry-After"), 10, 20); err == nil {
		return time.Duration(s) * time.Second //nolint:gosec // it's below 2^20
	}
	return 0
}

// bot is the client while it's connected.
type bot struct {
	cfg    Config
	log    *slog.Logger
	client *mautrix.Client
	syncer *syncer
	rooms  *mautrix.MemoryStateStore
	store  *store

	// using is held by whoever uses the machine, which isn't made for several at a time. For a
	// message, that's from choosing who gets the key until it's sent.
	using sync.Mutex
	mach  *crypto.OlmMachine

	mu       sync.Mutex
	channels []*channel.Channel      // as they were when it last looked
	invites  map[id.RoomID]id.UserID // rooms the bot is invited to, and by whom

	// checking is held by whoever deals with a verification.
	checking sync.Mutex
	checks   map[string]*verification // by their transaction's ID
}

func newBot(cfg Config, client *mautrix.Client, s *store) *bot {
	b := &bot{
		cfg: cfg, log: cfg.Log, client: client, store: s, rooms: mautrix.NewMemoryStateStore().(*mautrix.MemoryStateStore),
		invites: map[id.RoomID]id.UserID{}, checks: map[string]*verification{},
	}
	b.syncer = &syncer{mautrix.NewDefaultSyncer(), &b.using}
	client.StateStore, client.Syncer = b.rooms, b.syncer
	client.SyncPresence = event.PresenceOffline

	log := client.Log
	b.mach = crypto.NewOlmMachine(client, &log, s, b.rooms)
	b.mach.SendKeysMinTrust = id.TrustStateCrossSignedTOFU
	b.mach.ShareKeysMinTrust = id.TrustStateCrossSignedTOFU
	b.mach.AllowKeyShare = b.mayAskAgain

	// The bot hears no more than it has to: who's in its rooms, and what it takes to verify it.
	nothing := &mautrix.FilterPart{NotTypes: []event.Type{{Type: "*"}}}
	b.syncer.FilterJSON = &mautrix.Filter{
		AccountData: nothing, Presence: nothing,
		Room: &mautrix.RoomFilter{
			AccountData: nothing, Ephemeral: nothing,
			State: &mautrix.FilterPart{LazyLoadMembers: true, Types: []event.Type{event.StateMember, event.StateEncryption}},
			Timeline: &mautrix.FilterPart{Limit: 20, LazyLoadMembers: true, Types: append([]event.Type{
				event.StateMember, event.StateEncryption, event.EventEncrypted, event.EventMessage,
			}, inRoom...)},
		},
	}
	b.syncer.OnSync(b.mach.ProcessSyncResponse)
	b.syncer.OnEvent(client.StateStoreSyncHandler)
	b.syncer.OnEventType(event.StateMember, b.onMember)
	b.hearVerifications()
	return b
}

// syncer has the machine while it goes through what's new. So what it calls mustn't wait for
// anybody else who needs it.
type syncer struct {
	*mautrix.DefaultSyncer
	using *sync.Mutex
}

func (s *syncer) ProcessResponse(ctx context.Context, resp *mautrix.RespSync, since string) error {
	s.using.Lock()
	defer s.using.Unlock()
	return s.DefaultSyncer.ProcessResponse(ctx, resp, since)
}

// introduce makes sure that the homeserver knows this device by the keys in the store. If it
// knows it by others, the store was lost, and the device is of no use any more: its old keys
// can't be brought back, and other people's programs would take new ones for an attack.
func (b *bot) introduce(ctx context.Context) error {
	me := b.mach.OwnIdentity()
	keys, err := b.client.QueryKeys(ctx, &mautrix.ReqQueryKeys{DeviceKeys: map[id.UserID]mautrix.DeviceIDList{me.UserID: {me.DeviceID}}})
	if err != nil {
		return err
	}
	theirs, known := keys.DeviceKeys[me.UserID][me.DeviceID]
	known = known && len(theirs.Keys) > 0
	account := b.mach.GetAccount()
	switch {
	case !known && account.Shared:
		return errOldDevice // somebody removed it
	case !known:
		return b.mach.ShareKeys(ctx, -1)
	case theirs.Keys.GetEd25519(me.DeviceID) != me.SigningKey || theirs.Keys.GetCurve25519(me.DeviceID) != me.IdentityKey:
		return errOldDevice
	case !account.Shared:
		account.Shared = true // the answer to the first upload got lost
		return b.store.PutAccount(ctx, account)
	}
	return nil
}

// allowed returns everybody whom some channel allows to read its alerts.
func (b *bot) allowed() []id.UserID {
	b.mu.Lock()
	defer b.mu.Unlock()
	var users []id.UserID
	for _, c := range b.channels {
		users = append(users, readers(c)...)
	}
	slices.Sort(users)
	return slices.Compact(users)
}

func readers(c *channel.Channel) (users []id.UserID) {
	for _, u := range c.Matrix.AllowedUsers {
		users = append(users, id.UserID(u))
	}
	return users
}

// fetch asks the homeserver for these users' devices and identities.
func (b *bot) fetch(ctx context.Context, users []id.UserID) error {
	b.using.Lock()
	defer b.using.Unlock()
	_, err := b.mach.FetchKeys(ctx, users, true)
	return err
}

// mayAskAgain decides about a device that asks for the key to a message. Only one that was
// given it before gets it, and only if it would be given a new one today.
func (b *bot) mayAskAgain(ctx context.Context, d *id.Device, about event.RequestedKeyInfo) *crypto.KeyShareRejection {
	if !slices.Contains(b.allowed(), d.UserID) {
		return &crypto.KeyShareRejectNoResponse
	}
	if had, err := b.store.IsOutboundGroupSessionShared(ctx, d.UserID, d.IdentityKey, about.SessionID); err != nil || !had {
		return &crypto.KeyShareRejectNoResponse
	}
	// The machine asks this from a goroutine of its own, so it isn't in use by the same one.
	b.using.Lock()
	defer b.using.Unlock()
	if trust, err := b.mach.ResolveTrustContext(ctx, d); err != nil || trust < b.mach.ShareKeysMinTrust {
		return &crypto.KeyShareRejectUnverified
	}
	return nil
}

// onMember notices invitations. What else happens in a room is looked up when it matters.
func (b *bot) onMember(ctx context.Context, evt *event.Event) {
	if evt.Mautrix.EventSource&event.SourceInvite == 0 || id.UserID(evt.GetStateKey()) != b.client.UserID ||
		evt.Content.AsMember().Membership != event.MembershipInvite {
		return
	}
	b.mu.Lock()
	b.invites[evt.RoomID] = evt.Sender
	b.mu.Unlock()
	if slices.Contains(b.allowed(), evt.Sender) {
		go b.accept(ctx, evt.RoomID)
	}
}

// accept joins a room that somebody who's allowed to has invited the bot to. It ignores all
// other invitations.
func (b *bot) accept(ctx context.Context, room id.RoomID) bool {
	b.mu.Lock()
	by, invited := b.invites[room]
	b.mu.Unlock()
	if !invited || !slices.Contains(b.allowed(), by) {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, answerTimeout)
	defer cancel()
	if _, err := b.client.JoinRoomByID(ctx, room); err != nil {
		b.log.WarnContext(ctx, "couldn't join a Matrix room", "room", room, "invited_by", by, "error", err)
		return false
	}
	b.mu.Lock()
	delete(b.invites, room)
	b.mu.Unlock()
	b.log.InfoContext(ctx, "joined a Matrix room", "room", room, "invited_by", by)
	return true
}

// watch looks after the rooms until ctx is cancelled.
func (b *bot) watch(ctx context.Context) {
	last := time.Now()
	for {
		pause(ctx, b.cfg.Check)
		if ctx.Err() != nil {
			return
		}
		all := time.Since(last) >= b.cfg.Refresh
		if all {
			last = time.Now()
		}
		if err := b.refresh(ctx, all); err != nil && ctx.Err() == nil {
			b.log.WarnContext(ctx, "couldn't look after the Matrix rooms", "error", err)
		}
	}
}

// refresh reads the channels. If they've changed, or if all is set, it looks at everybody's
// devices and at the rooms, and says what isn't as it should be.
func (b *bot) refresh(ctx context.Context, all bool) error {
	ctx, cancel := context.WithTimeout(ctx, answerTimeout)
	defer cancel()
	list, err := b.cfg.Channels.List(ctx, b.store.orgID)
	if err != nil {
		return err
	}
	list = slices.DeleteFunc(list, func(c *channel.Channel) bool { return c.Matrix == nil })
	b.mu.Lock()
	same := slices.EqualFunc(b.channels, list, func(x, y *channel.Channel) bool { return x.ID == y.ID && x.UpdatedAt.Equal(y.UpdatedAt) })
	b.channels = list
	invites := []id.RoomID{}
	for room := range b.invites {
		invites = append(invites, room)
	}
	b.mu.Unlock()
	if same && !all {
		return nil
	}

	users := append(b.allowed(), b.client.UserID)
	// Whoever isn't allowed any more is a stranger if they ever come back.
	for _, u := range b.store.known() {
		if !slices.Contains(users, u) {
			if err := b.store.forget(ctx, u); err != nil {
				return err
			}
		}
	}
	// The homeserver only tells about devices that change while the bot is there.
	if err := b.fetch(ctx, users); err != nil {
		return err
	}
	for _, room := range invites {
		b.accept(ctx, room)
	}
	for _, c := range list {
		if err := b.cfg.Channels.Warn(ctx, c.OrgID, c.ID, b.inspect(ctx, c)); err != nil {
			return err
		}
	}
	return nil
}

// inspect returns what an administrator should look into about a channel.
func (b *bot) inspect(ctx context.Context, c *channel.Channel) (warnings []string) {
	if signed, err := b.signed(ctx); err == nil && !signed {
		warnings = append(warnings, fmt.Sprintf("The bot %s has no verified identity. Set it up with the command: panoptes %s", b.client.UserID, SetUpCommand))
	}
	const most = 5 // strangers for each room
	allowed, there := readers(c), map[id.UserID]bool{}
	for _, name := range c.Matrix.Rooms {
		room := id.RoomID(name)
		members, err := b.members(ctx, room)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("Room %s: %s.", room, failure(err).Reason))
			continue
		}
		if err := b.encrypted(ctx, room); err != nil {
			warnings = append(warnings, fmt.Sprintf("Room %s: %s.", room, failure(err).Reason))
		}
		strangers := 0
		for _, u := range members {
			there[u] = true
			if u == b.client.UserID || slices.Contains(allowed, u) {
				continue
			}
			if strangers++; strangers <= most {
				warnings = append(warnings, fmt.Sprintf("Room %s: %s is there, but isn't allowed to read the alerts.", room, u))
			}
		}
		if strangers > most {
			warnings = append(warnings, fmt.Sprintf("Room %s: so are %d others who aren't allowed to.", room, strangers-most))
		}
	}
	for _, u := range allowed {
		switch ids, err := b.store.GetCrossSigningKeys(ctx, u); {
		case err != nil || !there[u]:
		case ids[id.XSUsageMaster].Key == "":
			warnings = append(warnings, fmt.Sprintf("%s has no verified devices, and so can't read the alerts.", u))
		case ids[id.XSUsageMaster].Key != ids[id.XSUsageMaster].First:
			warnings = append(warnings, fmt.Sprintf("The identity of %s has changed, so the alerts are kept from them. If they have reset it themselves, "+
				"remove them from the channel, save it, and add them again.", u))
		case len(b.trustedNow(ctx, u)) == 0:
			warnings = append(warnings, fmt.Sprintf("%s has no verified devices, and so can't read the alerts.", u))
		}
	}
	return warnings
}

// signed reports whether the bot's identity vouches for this device, and this device for the
// identity. Both signatures are from SetUp.
func (b *bot) signed(ctx context.Context) (bool, error) {
	master, ok, err := b.identity(ctx)
	if err != nil || !ok {
		return false, err
	}
	ids, err := b.store.GetCrossSigningKeys(ctx, b.client.UserID)
	if err != nil {
		return false, err
	}
	me, self := b.client.UserID, ids[id.XSUsageSelfSigning].Key
	for signed, by := range map[id.Ed25519]id.Ed25519{self: master, b.mach.GetAccount().SigningKey(): self} {
		if ok, err := b.store.IsKeySignedBy(ctx, me, signed, me, by); err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

// identity returns the bot's master key, if this device has signed it. The homeserver could
// make one up, but not the signature.
func (b *bot) identity(ctx context.Context) (id.Ed25519, bool, error) {
	ids, err := b.store.GetCrossSigningKeys(ctx, b.client.UserID)
	if err != nil {
		return "", false, err
	}
	master := ids[id.XSUsageMaster].Key
	if master == "" {
		return "", false, nil
	}
	ok, err := b.store.IsKeySignedBy(ctx, b.client.UserID, master, b.client.UserID, b.mach.GetAccount().SigningKey())
	return master, ok, err
}

// logWriter passes on what mautrix logs.
type logWriter struct{ log *slog.Logger }

func (w *logWriter) Write(line []byte) (int, error) {
	w.log.Warn("from the Matrix library", "entry", strings.TrimSpace(string(line)))
	return len(line), nil
}

// status is what a Send that worked returns.
const status = http.StatusOK
