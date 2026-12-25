package matrix

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.mau.fi/util/dbutil"
	"maunium.net/go/mautrix/crypto"
	"maunium.net/go/mautrix/crypto/olm"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"

	"github.com/melonsmasher/panoptes/internal/db/secrets"
)

// errTakenOver means that another process has the device now. This one mustn't use its keys any
// more: a message key that's used twice gives both messages away.
var errTakenOver = errors.New("matrix: another process has taken over this device")

const (
	// writeTimeout is how long the database has to store a key.
	writeTimeout = 10 * time.Second
	// sessionsKept is how long to keep the keys of old messages. The devices that were sent a
	// key can ask for it again until then.
	sessionsKept = 30 * 24 * time.Hour
)

// The kinds of rows in matrix_crypto.
const (
	kindAccount    = "account"    // the device's own keys
	kindOlm        = "olm"        // sessions with other devices, by their key and the session's ID
	kindInbound    = "inbound"    // keys to read messages with, by room and session
	kindOutbound   = "outbound"   // the key to send messages with, by room
	kindShared     = "shared"     // who was given a key, by session, user and identity key
	kindDevices    = "devices"    // other people's devices, by user
	kindIdentity   = "identity"   // their cross-signing keys, by user
	kindSignatures = "signatures" // who has signed a key, by user and key
	kindAudience   = "audience"   // which devices can read what's sent now, by room
)

// pickleKey is for mautrix, which insists on encrypting what it stores. That's not what
// protects it here.
var pickleKey = []byte("panoptes")

// store keeps the keys of one device. It has all of it in memory, and writes each change to
// Postgres before anything is done with it. Only one process at a time does that.
type store struct {
	pool                    *pgxpool.Pool
	box                     *secrets.Box
	orgID, userID, deviceID string
	epoch                   int64

	mu         sync.Mutex
	account    *crypto.OlmAccount
	olm        map[id.SenderKey]map[id.SessionID]*olmEntry
	inbound    map[id.RoomID]map[id.SessionID]*crypto.InboundGroupSession
	withheld   map[id.RoomID]map[id.SessionID]*event.RoomKeyWithheldEventContent // not stored
	outbound   map[id.RoomID]*crypto.OutboundGroupSession
	shared     map[id.SessionID]map[id.UserID]map[id.IdentityKey]bool
	devices    map[id.UserID]map[id.DeviceID]id.Device
	outdated   map[id.UserID]bool // not stored
	identities map[id.UserID]map[id.CrossSigningUsage]id.CrossSigningKey
	signatures map[id.UserID]map[id.Ed25519]signers
	audiences  map[id.RoomID]audience
	indices    map[messageIndex]seen  // not stored
	hashes     map[[32]byte]time.Time // not stored
}

// signers has the signatures of a key, by who made them and with which key.
type signers map[id.UserID]map[id.Ed25519]string

// olmEntry remembers for itself when a session was used. mautrix changes the session while
// this may be reading it.
type olmEntry struct {
	session            *crypto.OlmSession
	created, decrypted time.Time
	// ours says that it's from this process. Others are only for reading: see openStore.
	ours bool
}

type messageIndex struct {
	session id.SessionID
	index   uint
}

type seen struct {
	event id.EventID
	at    int64
}

var _ crypto.Store = (*store)(nil)

// openStore takes a device over, and loads what's there. A device that's new has an empty
// store.
//
// The database may have been brought back from a backup, and then the keys to encrypt with are as they
// were at that time. Used again, they'd give away messages, and nobody could read the new ones: programs
// take them for old ones that somebody plays back. There's no telling, so each process makes new keys,
// for the rooms and to talk to other devices. What it needs for reading stays.
func openStore(ctx context.Context, pool *pgxpool.Pool, keys *secrets.Keyring, orgID string, userID id.UserID, deviceID id.DeviceID) (*store, error) {
	s := newStore(pool, keys, orgID, userID, deviceID)
	if err := s.box.Usable(); err != nil {
		return nil, err
	}
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			INSERT INTO matrix_devices (org_id, user_id, device_id, epoch) VALUES ($1, $2, $3, 1)
			ON CONFLICT (org_id, user_id, device_id) DO UPDATE SET epoch = matrix_devices.epoch + 1 RETURNING epoch`,
			s.orgID, s.userID, s.deviceID).Scan(&s.epoch); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM matrix_crypto WHERE org_id = $1 AND user_id = $2 AND device_id = $3 AND kind = $4`, s.orgID, s.userID, s.deviceID, kindOutbound); err != nil {
			return err
		}
		return s.load(ctx, tx, true)
	})
	if err != nil {
		return nil, fmt.Errorf("matrix: opening the store: %w", err)
	}
	return s, s.prune(ctx)
}

// readStore loads a device's store to look at it. It can't be written to.
func readStore(ctx context.Context, pool *pgxpool.Pool, keys *secrets.Keyring, orgID string, userID id.UserID, deviceID id.DeviceID) (*store, error) {
	s := newStore(pool, keys, orgID, userID, deviceID)
	if err := s.box.Usable(); err != nil {
		return nil, err
	}
	s.epoch = -1
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return s.load(ctx, tx, false) }); err != nil {
		return nil, fmt.Errorf("matrix: reading the store: %w", err)
	}
	return s, nil
}

func newStore(pool *pgxpool.Pool, keys *secrets.Keyring, orgID string, userID id.UserID, deviceID id.DeviceID) *store {
	return &store{
		pool: pool, box: keys.For("matrix crypto store"), orgID: orgID, userID: string(userID), deviceID: string(deviceID),
		olm:        map[id.SenderKey]map[id.SessionID]*olmEntry{},
		inbound:    map[id.RoomID]map[id.SessionID]*crypto.InboundGroupSession{},
		withheld:   map[id.RoomID]map[id.SessionID]*event.RoomKeyWithheldEventContent{},
		outbound:   map[id.RoomID]*crypto.OutboundGroupSession{},
		shared:     map[id.SessionID]map[id.UserID]map[id.IdentityKey]bool{},
		devices:    map[id.UserID]map[id.DeviceID]id.Device{},
		outdated:   map[id.UserID]bool{},
		identities: map[id.UserID]map[id.CrossSigningUsage]id.CrossSigningKey{},
		signatures: map[id.UserID]map[id.Ed25519]signers{},
		audiences:  map[id.RoomID]audience{},
		indices:    map[messageIndex]seen{},
		hashes:     map[[32]byte]time.Time{},
	}
}

// inner puts a value in a map of maps.
func inner[K1, K2 comparable, V any](m map[K1]map[K2]V, k1 K1, k2 K2, v V) {
	if m[k1] == nil {
		m[k1] = map[K2]V{}
	}
	m[k1][k2] = v
}

// ---------------------------------------------------------------- rows

// key joins the parts of a row's key. None of them has a space in it.
func key(parts ...string) string { return strings.Join(parts, " ") }

func (s *store) place(kind, k string) []string {
	return []string{s.orgID, s.userID, s.deviceID, kind, k}
}

// put stores a value. The caller has the lock.
//
// What it stores may be the only copy of a key that's about to be used, so it doesn't stop
// because somebody has lost interest.
func (s *store) put(ctx context.Context, kind, k string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("matrix: storing %s: %w", kind, err)
	}
	sealed, err := s.box.Seal(raw, s.place(kind, k)...)
	if err != nil {
		return fmt.Errorf("matrix: storing %s: %w", kind, err)
	}
	n, err := s.write(ctx, kind, `
		INSERT INTO matrix_crypto (org_id, user_id, device_id, kind, key, value) SELECT $1::text, $2::text, $3::text, $5::text, $6::text, $7::bytea FROM mine
		ON CONFLICT (org_id, user_id, device_id, kind, key) DO UPDATE SET value = excluded.value`, kind, k, sealed)
	if err == nil && n == 0 {
		return errTakenOver
	}
	return err
}

// remove deletes rows. The caller has the lock. If the device isn't this process's any more, it
// does nothing: the next put finds out.
func (s *store) remove(ctx context.Context, kind string, keys ...string) error {
	if len(keys) == 0 {
		return nil
	}
	_, err := s.write(ctx, kind, `
		DELETE FROM matrix_crypto c USING mine WHERE (c.org_id, c.user_id, c.device_id, c.kind) = ($1, $2, $3, $5) AND c.key = ANY ($6::text[])`, kind, keys)
	return err
}

// write runs a statement that can use "mine", which has a row if the device is still this
// process's. Its first four parameters are taken. It returns how many rows were changed.
func (s *store) write(ctx context.Context, kind, sql string, args ...any) (int64, error) {
	if s.epoch < 0 {
		return 0, errors.New("matrix: this store is only for reading")
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	defer cancel()
	tag, err := s.pool.Exec(ctx, `
		WITH mine AS (SELECT 1 FROM matrix_devices WHERE org_id = $1 AND user_id = $2 AND device_id = $3 AND epoch = $4 FOR SHARE)`+sql,
		append([]any{s.orgID, s.userID, s.deviceID, s.epoch}, args...)...)
	if err != nil {
		return 0, fmt.Errorf("matrix: storing %s: %w", kind, err)
	}
	return tag.RowsAffected(), nil
}

// load reads every row. With reseal, those that an old key sealed are sealed again.
func (s *store) load(ctx context.Context, tx pgx.Tx, reseal bool) error {
	rows, err := tx.Query(ctx, `SELECT kind, key, value FROM matrix_crypto WHERE org_id = $1 AND user_id = $2 AND device_id = $3`, s.orgID, s.userID, s.deviceID)
	if err != nil {
		return err
	}
	type row struct {
		Kind, Key string
		Value     []byte
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
	if err != nil {
		return err
	}
	for _, r := range list {
		raw, err := s.box.Open(r.Value, s.place(r.Kind, r.Key)...)
		if err != nil {
			return fmt.Errorf("%s: %w", r.Kind, err)
		}
		if err := s.take(r.Kind, r.Key, raw); err != nil {
			return fmt.Errorf("%s: %w", r.Kind, err)
		}
		if !reseal || !s.box.Stale(r.Value) {
			continue
		}
		sealed, err := s.box.Seal(raw, s.place(r.Kind, r.Key)...)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE matrix_crypto SET value = $6 WHERE (org_id, user_id, device_id, kind, key) = ($1, $2, $3, $4, $5)`,
			s.orgID, s.userID, s.deviceID, r.Kind, r.Key, sealed); err != nil {
			return err
		}
	}
	return nil
}

// take puts a row's value in its place in memory.
func (s *store) take(kind, k string, raw []byte) error {
	parts := strings.Split(k, " ")
	switch kind {
	case kindAccount:
		var a storedAccount
		if err := json.Unmarshal(raw, &a); err != nil {
			return err
		}
		account, err := a.open()
		s.account = account
		return err
	case kindOlm:
		var o storedOlm
		if err := json.Unmarshal(raw, &o); err != nil {
			return err
		}
		session, err := o.open()
		if err != nil {
			return err
		}
		inner(s.olm, o.Peer, session.ID(), &olmEntry{session: session, created: session.CreationTime, decrypted: session.LastDecryptedTime})
	case kindInbound:
		var i storedInbound
		if err := json.Unmarshal(raw, &i); err != nil {
			return err
		}
		session, err := i.open()
		if err != nil {
			return err
		}
		inner(s.inbound, session.RoomID, session.ID(), session)
	case kindOutbound:
		var o storedOutbound
		if err := json.Unmarshal(raw, &o); err != nil {
			return err
		}
		session, err := o.open()
		if err != nil {
			return err
		}
		s.outbound[session.RoomID] = session
	case kindShared:
		if len(parts) != 3 {
			return fmt.Errorf("the key %q isn't one", k)
		}
		s.share(id.SessionID(parts[0]), id.UserID(parts[1]), id.IdentityKey(parts[2]))
	case kindDevices:
		list := map[id.DeviceID]storedDevice{}
		if err := json.Unmarshal(raw, &list); err != nil {
			return err
		}
		s.devices[id.UserID(k)] = map[id.DeviceID]id.Device{}
		for device, d := range list {
			s.devices[id.UserID(k)][device] = id.Device{
				UserID: id.UserID(k), DeviceID: device, IdentityKey: d.Identity, SigningKey: d.Signing, Trust: id.TrustState(d.Trust), Name: d.Name,
			}
		}
	case kindIdentity:
		list := map[id.CrossSigningUsage]id.CrossSigningKey{}
		if err := json.Unmarshal(raw, &list); err != nil {
			return err
		}
		s.identities[id.UserID(k)] = list
	case kindSignatures:
		if len(parts) != 2 {
			return fmt.Errorf("the key %q isn't one", k)
		}
		list := signers{}
		if err := json.Unmarshal(raw, &list); err != nil {
			return err
		}
		inner(s.signatures, id.UserID(parts[0]), id.Ed25519(parts[1]), list)
	case kindAudience:
		var a audience
		if err := json.Unmarshal(raw, &a); err != nil {
			return err
		}
		s.audiences[id.RoomID(k)] = a
	default:
		return fmt.Errorf("a newer version of Panoptes wrote this")
	}
	return nil
}

// prune forgets the keys of messages that are so old that nobody asks for them.
func (s *store) prune(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var sessions, shares []string
	for room, list := range s.inbound {
		for session, i := range list {
			if time.Since(i.ReceivedAt) > sessionsKept {
				sessions = append(sessions, key(string(room), string(session)))
				delete(list, session)
				for user, devices := range s.shared[session] {
					for identity := range devices {
						shares = append(shares, key(string(session), string(user), string(identity)))
					}
				}
				delete(s.shared, session)
			}
		}
	}
	return errors.Join(s.remove(ctx, kindInbound, sessions...), s.remove(ctx, kindShared, shares...))
}

// forgetOthers removes the organization's other devices, which this one has replaced.
func (s *store) forgetOthers(ctx context.Context) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM matrix_devices WHERE org_id = $1 AND (user_id, device_id) <> ($2, $3)`, s.orgID, s.userID, s.deviceID); err != nil {
		return fmt.Errorf("matrix: removing old devices: %w", err)
	}
	return nil
}

// forget drops what's known about a user, above all which identity was theirs at first. The
// next one that's seen counts as theirs.
func (s *store) forget(ctx context.Context, user id.UserID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var keys []string
	for k := range s.signatures[user] {
		keys = append(keys, key(string(user), string(k)))
	}
	delete(s.signatures, user)
	delete(s.identities, user)
	delete(s.devices, user)
	return errors.Join(s.remove(ctx, kindSignatures, keys...), s.remove(ctx, kindIdentity, string(user)), s.remove(ctx, kindDevices, string(user)))
}

// known returns the users that anything is known about.
func (s *store) known() []id.UserID {
	s.mu.Lock()
	defer s.mu.Unlock()
	users := map[id.UserID]bool{}
	for u := range s.devices {
		users[u] = true
	}
	for u := range s.identities {
		users[u] = true
	}
	return slices.Sorted(maps.Keys(users))
}

// audience is the devices that were given the key of an outbound session.
type audience struct {
	Session id.SessionID `json:"session"`
	Devices []string     `json:"devices"` // each as "<user> <device> <identity key>", in order
}

func (s *store) audience(room id.RoomID) audience {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.audiences[room]
}

func (s *store) setAudience(ctx context.Context, room id.RoomID, a audience) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.put(ctx, kindAudience, string(room), a); err != nil {
		return err
	}
	s.audiences[room] = a
	return nil
}

// ---------------------------------------------------------------- what the rows hold

type storedAccount struct {
	Pickle []byte              `json:"pickle"`
	Shared bool                `json:"shared"`
	Backup id.KeyBackupVersion `json:"backup,omitempty"`
}

func (a *storedAccount) open() (*crypto.OlmAccount, error) {
	account, err := olm.AccountFromPickled(a.Pickle, pickleKey)
	if err != nil {
		return nil, err
	}
	return &crypto.OlmAccount{Internal: account, Shared: a.Shared, KeyBackupVersion: a.Backup}, nil
}

type storedOlm struct {
	Peer      id.SenderKey  `json:"peer"`
	Pickle    []byte        `json:"pickle"`
	Created   time.Time     `json:"created"`
	Encrypted time.Time     `json:"encrypted"`
	Decrypted time.Time     `json:"decrypted"`
	MaxAge    time.Duration `json:"max_age,omitempty"`
}

func (o *storedOlm) open() (*crypto.OlmSession, error) {
	session, err := olm.SessionFromPickled(o.Pickle, pickleKey)
	if err != nil {
		return nil, err
	}
	return &crypto.OlmSession{Internal: session, ExpirationMixin: expires(o.Created, o.Encrypted, o.Decrypted, o.MaxAge)}, nil
}

func expires(created, encrypted, decrypted time.Time, maxAge time.Duration) crypto.ExpirationMixin {
	return crypto.ExpirationMixin{
		TimeMixin: crypto.TimeMixin{CreationTime: created, LastEncryptedTime: encrypted, LastDecryptedTime: decrypted},
		MaxAge:    maxAge,
	}
}

type storedInbound struct {
	Pickle        []byte               `json:"pickle"`
	Room          id.RoomID            `json:"room"`
	SigningKey    id.Ed25519           `json:"signing_key"`
	SenderKey     id.Curve25519        `json:"sender_key"`
	Chains        []string             `json:"chains"`
	Ratchet       crypto.RatchetSafety `json:"ratchet"`
	Received      time.Time            `json:"received"`
	MaxAge        int64                `json:"max_age"`
	MaxMessages   int                  `json:"max_messages"`
	SharedHistory *bool                `json:"shared_history,omitempty"`
	Scheduled     bool                 `json:"scheduled,omitempty"`
	Backup        id.KeyBackupVersion  `json:"backup,omitempty"`
	Source        id.KeySource         `json:"source,omitempty"`
	SourceUser    id.UserID            `json:"source_user,omitempty"`
}

func (i *storedInbound) open() (*crypto.InboundGroupSession, error) {
	session, err := olm.InboundGroupSessionFromPickled(i.Pickle, pickleKey)
	if err != nil {
		return nil, err
	}
	return &crypto.InboundGroupSession{
		Internal: session, SigningKey: i.SigningKey, SenderKey: i.SenderKey, RoomID: i.Room, ForwardingChains: i.Chains, RatchetSafety: i.Ratchet,
		ReceivedAt: i.Received, MaxAge: i.MaxAge, MaxMessages: i.MaxMessages, SharedHistory: i.SharedHistory, IsScheduled: i.Scheduled,
		KeyBackupVersion: i.Backup, KeySource: i.Source, SourceUser: i.SourceUser,
	}, nil
}

type storedOutbound struct {
	Pickle        []byte        `json:"pickle"`
	Room          id.RoomID     `json:"room"`
	Created       time.Time     `json:"created"`
	Encrypted     time.Time     `json:"encrypted"`
	Decrypted     time.Time     `json:"decrypted"`
	MaxAge        time.Duration `json:"max_age"`
	MaxMessages   int           `json:"max_messages"`
	Messages      int           `json:"messages"`
	SharedHistory *bool         `json:"shared_history,omitempty"`
	Users         []recipient   `json:"users"`
	Shared        bool          `json:"shared"`
}

type recipient struct {
	User   id.UserID       `json:"user"`
	Device id.DeviceID     `json:"device"`
	State  crypto.OGSState `json:"state"`
}

func (o *storedOutbound) open() (*crypto.OutboundGroupSession, error) {
	session, err := olm.OutboundGroupSessionFromPickled(o.Pickle, pickleKey)
	if err != nil {
		return nil, err
	}
	users := map[crypto.UserDevice]crypto.OGSState{}
	for _, r := range o.Users {
		users[crypto.UserDevice{UserID: r.User, DeviceID: r.Device}] = r.State
	}
	return &crypto.OutboundGroupSession{
		Internal: session, ExpirationMixin: expires(o.Created, o.Encrypted, o.Decrypted, o.MaxAge), MaxMessages: o.MaxMessages, MessageCount: o.Messages,
		SharedHistory: o.SharedHistory, Users: users, RoomID: o.Room, Shared: o.Shared,
	}, nil
}

type storedDevice struct {
	Identity id.Curve25519 `json:"identity"`
	Signing  id.Ed25519    `json:"signing"`
	Trust    int           `json:"trust,omitempty"`
	Name     string        `json:"name,omitempty"`
}

// ---------------------------------------------------------------- crypto.Store

// Flush has nothing to do: everything is written right away.
func (s *store) Flush(context.Context) error { return nil }

func (s *store) PutAccount(ctx context.Context, a *crypto.OlmAccount) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	pickle, err := a.Internal.Pickle(pickleKey)
	if err != nil {
		return err
	}
	s.account = a
	return s.put(ctx, kindAccount, "", storedAccount{Pickle: pickle, Shared: a.Shared, Backup: a.KeyBackupVersion})
}

func (s *store) GetAccount(context.Context) (*crypto.OlmAccount, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.account, nil
}

func (s *store) AddSession(ctx context.Context, peer id.SenderKey, session *crypto.OlmSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	pickle, err := session.Internal.Pickle(pickleKey)
	if err != nil {
		return err
	}
	had := s.olm[peer][session.ID()]
	inner(s.olm, peer, session.ID(), &olmEntry{session: session, created: session.CreationTime, decrypted: session.LastDecryptedTime, ours: had == nil || had.ours})
	return s.put(ctx, kindOlm, key(string(peer), string(session.ID())), storedOlm{
		Peer: peer, Pickle: pickle, Created: session.CreationTime, Encrypted: session.LastEncryptedTime, Decrypted: session.LastDecryptedTime, MaxAge: session.MaxAge,
	})
}

// UpdateSession is called by whoever has just used the session, and nobody else uses it
// meanwhile.
func (s *store) UpdateSession(ctx context.Context, peer id.SenderKey, session *crypto.OlmSession) error {
	return s.AddSession(ctx, peer, session)
}

func (s *store) DeleteSession(ctx context.Context, peer id.SenderKey, session *crypto.OlmSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.olm[peer], session.ID())
	return s.remove(ctx, kindOlm, key(string(peer), string(session.ID())))
}

// HasSession reports whether there's a session to encrypt with. If there isn't, mautrix makes one.
func (s *store) HasSession(ctx context.Context, peer id.SenderKey) bool {
	session, _ := s.GetLatestSession(ctx, peer)
	return session != nil
}

// entries returns the sessions with a device, the one that was used last to decrypt first.
func (s *store) entries(peer id.SenderKey) []*olmEntry {
	return slices.SortedFunc(maps.Values(s.olm[peer]), func(a, b *olmEntry) int {
		if c := b.decrypted.Compare(a.decrypted); c != 0 {
			return c
		}
		return strings.Compare(string(a.session.ID()), string(b.session.ID()))
	})
}

func (s *store) GetSessions(_ context.Context, peer id.SenderKey) (crypto.OlmSessionList, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := crypto.OlmSessionList{}
	for _, e := range s.entries(peer) {
		list = append(list, e.session)
	}
	return list, nil
}

// GetLatestSession returns the session to encrypt with, or nil.
func (s *store) GetLatestSession(_ context.Context, peer id.SenderKey) (*crypto.OlmSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.entries(peer) {
		if e.ours {
			return e.session, nil
		}
	}
	return nil, nil
}

func (s *store) GetNewestSessionCreationTS(_ context.Context, peer id.SenderKey) (time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var newest time.Time
	for _, e := range s.olm[peer] {
		if e.created.After(newest) {
			newest = e.created
		}
	}
	return newest, nil
}

func (s *store) PutOlmHash(_ context.Context, hash [32]byte, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.hashes[hash]; !ok {
		s.hashes[hash] = at
	}
	return nil
}

func (s *store) GetOlmHash(_ context.Context, hash [32]byte) (time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hashes[hash], nil
}

func (s *store) DeleteOldOlmHashes(_ context.Context, before time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	maps.DeleteFunc(s.hashes, func(_ [32]byte, at time.Time) bool { return at.Before(before) })
	return nil
}

func (s *store) PutGroupSession(ctx context.Context, i *crypto.InboundGroupSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	pickle, err := i.Internal.Pickle(pickleKey)
	if err != nil {
		return err
	}
	inner(s.inbound, i.RoomID, i.ID(), i)
	delete(s.withheld[i.RoomID], i.ID())
	return s.put(ctx, kindInbound, key(string(i.RoomID), string(i.ID())), storedInbound{
		Pickle: pickle, Room: i.RoomID, SigningKey: i.SigningKey, SenderKey: i.SenderKey, Chains: i.ForwardingChains, Ratchet: i.RatchetSafety,
		Received: i.ReceivedAt, MaxAge: i.MaxAge, MaxMessages: i.MaxMessages, SharedHistory: i.SharedHistory, Scheduled: i.IsScheduled,
		Backup: i.KeyBackupVersion, Source: i.KeySource, SourceUser: i.SourceUser,
	})
}

func (s *store) GetGroupSession(_ context.Context, room id.RoomID, session id.SessionID) (*crypto.InboundGroupSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := s.inbound[room][session]; i != nil {
		return i, nil
	}
	if w := s.withheld[room][session]; w != nil {
		return nil, fmt.Errorf("%w (%s)", crypto.ErrGroupSessionWithheld, w.Code)
	}
	return nil, nil
}

func (s *store) RedactGroupSession(ctx context.Context, room id.RoomID, session id.SessionID, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.inbound[room], session)
	return s.remove(ctx, kindInbound, key(string(room), string(session)))
}

func (s *store) RedactGroupSessions(ctx context.Context, room id.RoomID, sender id.SenderKey, _ string) ([]id.SessionID, error) {
	if room == "" && sender == "" {
		return nil, errors.New("matrix: which sessions?")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var gone []id.SessionID
	var keys []string
	for r, list := range s.inbound {
		for session, i := range list {
			if (room == "" || room == r) && (sender == "" || sender == i.SenderKey) {
				gone, keys = append(gone, session), append(keys, key(string(r), string(session)))
				delete(list, session)
			}
		}
	}
	return gone, s.remove(ctx, kindInbound, keys...)
}

// These two are for clients that delete keys to a schedule. This one prunes its store instead.
func (s *store) RedactExpiredGroupSessions(context.Context) ([]id.SessionID, error)  { return nil, nil }
func (s *store) RedactOutdatedGroupSessions(context.Context) ([]id.SessionID, error) { return nil, nil }

func (s *store) PutWithheldGroupSession(_ context.Context, w event.RoomKeyWithheldEventContent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inbound[w.RoomID][w.SessionID] == nil {
		inner(s.withheld, w.RoomID, w.SessionID, &w)
	}
	return nil
}

func (s *store) GetWithheldGroupSession(_ context.Context, room id.RoomID, session id.SessionID) (*event.RoomKeyWithheldEventContent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withheld[room][session], nil
}

// all returns inbound sessions, for exporting them and backing them up, which nobody does here.
func (s *store) all(want func(*crypto.InboundGroupSession) bool) dbutil.RowIter[*crypto.InboundGroupSession] {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []*crypto.InboundGroupSession
	for _, room := range s.inbound {
		for _, i := range room {
			if want(i) {
				list = append(list, i)
			}
		}
	}
	return dbutil.NewSliceIter(list)
}

func (s *store) GetGroupSessionsForRoom(_ context.Context, room id.RoomID) dbutil.RowIter[*crypto.InboundGroupSession] {
	return s.all(func(i *crypto.InboundGroupSession) bool { return i.RoomID == room })
}

func (s *store) GetAllGroupSessions(context.Context) dbutil.RowIter[*crypto.InboundGroupSession] {
	return s.all(func(*crypto.InboundGroupSession) bool { return true })
}

func (s *store) GetGroupSessionsWithoutKeyBackupVersion(_ context.Context, v id.KeyBackupVersion) dbutil.RowIter[*crypto.InboundGroupSession] {
	return s.all(func(i *crypto.InboundGroupSession) bool { return i.KeyBackupVersion != v })
}

func (s *store) MarkGroupSessionsBackedUp(context.Context, id.KeyBackupVersion, map[id.RoomID][]id.SessionID) error {
	return errors.New("matrix: there's no key backup")
}

// AddOutboundGroupSession writes the state of the session's ratchet before anything that was
// encrypted with it goes out. That's what keeps a message key from being used twice.
func (s *store) AddOutboundGroupSession(ctx context.Context, o *crypto.OutboundGroupSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	pickle, err := o.Internal.Pickle(pickleKey)
	if err != nil {
		return err
	}
	stored := storedOutbound{
		Pickle: pickle, Room: o.RoomID, Created: o.CreationTime, Encrypted: o.LastEncryptedTime, Decrypted: o.LastDecryptedTime, MaxAge: o.MaxAge,
		MaxMessages: o.MaxMessages, Messages: o.MessageCount, SharedHistory: o.SharedHistory, Users: []recipient{}, Shared: o.Shared,
	}
	for u, state := range o.Users {
		stored.Users = append(stored.Users, recipient{u.UserID, u.DeviceID, state})
	}
	s.outbound[o.RoomID] = o
	return s.put(ctx, kindOutbound, string(o.RoomID), stored)
}

func (s *store) UpdateOutboundGroupSession(ctx context.Context, o *crypto.OutboundGroupSession) error {
	return s.AddOutboundGroupSession(ctx, o)
}

func (s *store) GetOutboundGroupSession(_ context.Context, room id.RoomID) (*crypto.OutboundGroupSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.outbound[room], nil
}

func (s *store) RemoveOutboundGroupSession(ctx context.Context, room id.RoomID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.outbound[room] == nil {
		return nil
	}
	delete(s.outbound, room)
	return s.remove(ctx, kindOutbound, string(room))
}

func (s *store) share(session id.SessionID, user id.UserID, identity id.IdentityKey) {
	if s.shared[session] == nil {
		s.shared[session] = map[id.UserID]map[id.IdentityKey]bool{}
	}
	inner(s.shared[session], user, identity, true)
}

func (s *store) MarkOutboundGroupSessionShared(ctx context.Context, user id.UserID, identity id.IdentityKey, session id.SessionID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.share(session, user, identity)
	return s.put(ctx, kindShared, key(string(session), string(user), string(identity)), true)
}

func (s *store) IsOutboundGroupSessionShared(_ context.Context, user id.UserID, identity id.IdentityKey, session id.SessionID) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.shared[session][user][identity], nil
}

func (s *store) ValidateMessageIndex(_ context.Context, session id.SessionID, evt id.EventID, index uint, at int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, v := messageIndex{session, index}, seen{evt, at}
	before, ok := s.indices[k]
	if !ok && (evt != "" || at != 0) {
		s.indices[k] = v
	}
	return !ok || before == v, nil
}

// copied returns devices that the caller may change.
func copied(list map[id.DeviceID]id.Device) map[id.DeviceID]*id.Device {
	if list == nil {
		return nil
	}
	out := map[id.DeviceID]*id.Device{}
	for k, d := range list {
		out[k] = &d
	}
	return out
}

func (s *store) GetDevices(_ context.Context, user id.UserID) (map[id.DeviceID]*id.Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return copied(s.devices[user]), nil
}

func (s *store) GetDevice(ctx context.Context, user id.UserID, device id.DeviceID) (*id.Device, error) {
	list, err := s.GetDevices(ctx, user)
	return list[device], err
}

func (s *store) FindDeviceByKey(ctx context.Context, user id.UserID, identity id.IdentityKey) (*id.Device, error) {
	list, err := s.GetDevices(ctx, user)
	for _, d := range list {
		if d.IdentityKey == identity {
			return d, err
		}
	}
	return nil, err
}

func (s *store) PutDevice(ctx context.Context, user id.UserID, device *id.Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	inner(s.devices, user, device.DeviceID, *device)
	return s.putDevices(ctx, user)
}

func (s *store) putDevices(ctx context.Context, user id.UserID) error {
	list := map[id.DeviceID]storedDevice{}
	for k, d := range s.devices[user] {
		list[k] = storedDevice{Identity: d.IdentityKey, Signing: d.SigningKey, Trust: int(d.Trust), Name: d.Name}
	}
	return s.put(ctx, kindDevices, string(user), list)
}

func (s *store) PutDevices(ctx context.Context, user id.UserID, devices map[id.DeviceID]*id.Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := map[id.DeviceID]id.Device{}
	for k, d := range devices {
		list[k] = *d
	}
	s.devices[user] = list
	delete(s.outdated, user)
	return s.putDevices(ctx, user)
}

func (s *store) FilterTrackedUsers(_ context.Context, users []id.UserID) ([]id.UserID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var tracked []id.UserID
	for _, u := range users {
		if s.devices[u] != nil {
			tracked = append(tracked, u)
		}
	}
	return tracked, nil
}

func (s *store) MarkTrackedUsersOutdated(_ context.Context, users []id.UserID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range users {
		if s.devices[u] != nil {
			s.outdated[u] = true
		}
	}
	return nil
}

func (s *store) IncrementTrackedUsersErrorCount(context.Context, []id.UserID) error { return nil }

func (s *store) GetOutdatedTrackedUsers(context.Context) ([]id.UserID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(maps.Keys(s.outdated)), nil
}

// PutCrossSigningKey never changes which key was the first one.
func (s *store) PutCrossSigningKey(ctx context.Context, user id.UserID, usage id.CrossSigningUsage, k id.Ed25519) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	had, ok := s.identities[user][usage]
	if ok && had.Key == k {
		return nil
	}
	if !ok {
		had.First = k
	}
	had.Key = k
	inner(s.identities, user, usage, had)
	return s.put(ctx, kindIdentity, string(user), s.identities[user])
}

func (s *store) GetCrossSigningKeys(_ context.Context, user id.UserID) (map[id.CrossSigningUsage]id.CrossSigningKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if list := maps.Clone(s.identities[user]); list != nil {
		return list, nil
	}
	return map[id.CrossSigningUsage]id.CrossSigningKey{}, nil
}

func (s *store) ResetMasterKeyTOFU(ctx context.Context, user id.UserID, k id.Ed25519) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	master, ok := s.identities[user][id.XSUsageMaster]
	if !ok || master.Key != k {
		return errors.New("matrix: that isn't the user's master key")
	}
	master.First = k
	s.identities[user][id.XSUsageMaster] = master
	return s.put(ctx, kindIdentity, string(user), s.identities[user])
}

func (s *store) PutSignature(ctx context.Context, user id.UserID, signed id.Ed25519, signer id.UserID, with id.Ed25519, signature string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.signatures[user][signed]
	if list[signer][with] == signature {
		return nil
	}
	if list == nil {
		list = signers{}
		inner(s.signatures, user, signed, list)
	}
	inner(list, signer, with, signature)
	return s.put(ctx, kindSignatures, key(string(user), string(signed)), list)
}

func (s *store) GetSignaturesForKeyBy(_ context.Context, user id.UserID, signed id.Ed25519, signer id.UserID) (map[id.Ed25519]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if list := maps.Clone(s.signatures[user][signed][signer]); list != nil {
		return list, nil
	}
	return map[id.Ed25519]string{}, nil
}

func (s *store) IsKeySignedBy(_ context.Context, user id.UserID, signed id.Ed25519, signer id.UserID, with id.Ed25519) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.signatures[user][signed][signer][with]
	return ok, nil
}

func (s *store) DropSignaturesByKey(ctx context.Context, signer id.UserID, with id.Ed25519) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var count int64
	for user, list := range s.signatures {
		for signed, by := range list {
			if _, ok := by[signer][with]; !ok {
				continue
			}
			delete(by[signer], with)
			count++
			if err := s.put(ctx, kindSignatures, key(string(user), string(signed)), by); err != nil {
				return count, err
			}
		}
	}
	return count, nil
}

// The notifier mustn't have secrets such as the keys that sign its identity, so these don't
// keep any.
func (s *store) PutSecret(context.Context, id.Secret, string) error   { return nil }
func (s *store) GetSecret(context.Context, id.Secret) (string, error) { return "", nil }
func (s *store) DeleteSecret(context.Context, id.Secret) error        { return nil }
