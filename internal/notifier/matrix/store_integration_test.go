//go:build integration

package matrix

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"maunium.net/go/mautrix/crypto"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
)

const (
	me     = id.UserID("@bot:example.com")
	device = id.DeviceID("BOT")
	alice  = id.UserID("@alice:example.com")
	room   = id.RoomID("!room:example.com")
)

func database(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := dbtest.NewBeside(t, dbtest.Usual).Seen
	if _, err := pool.Exec(t.Context(), `INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`); err != nil {
		t.Fatal(err)
	}
	return pool
}

func open(t *testing.T, pool *pgxpool.Pool, k *secrets.Keyring) *store {
	t.Helper()
	s, err := openStore(t.Context(), dbtest.AppOf(pool), k, "acme", me, device)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func check(t *testing.T, errs ...error) {
	t.Helper()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
}

// fill puts one of everything into a store, and returns a function that checks that it's all
// there in another, except for the key to send messages with: only whoever made that uses it.
func fill(t *testing.T, s *store) func(t *testing.T, s *store) {
	t.Helper()
	filled := s
	ctx := t.Context()
	account := crypto.NewOlmAccount()
	account.Shared = true
	check(t, s.PutAccount(ctx, account))

	out, err := crypto.NewOutboundGroupSession(room, &event.EncryptionEventContent{RotationPeriodMessages: 50}, nil)
	check(t, err)
	out.Shared = true
	out.Users[crypto.UserDevice{UserID: alice, DeviceID: "PHONE"}] = crypto.OGSAlreadyShared
	signing, identity := account.Keys()
	in, err := crypto.NewInboundGroupSession(identity, signing, room, out.Internal.Key(), out.MaxAge, out.MaxMessages, nil, false)
	check(t, err)
	secret, err := out.Encrypt([]byte("hello"))
	check(t, err, s.AddOutboundGroupSession(ctx, out), s.PutGroupSession(ctx, in))
	check(t, s.MarkOutboundGroupSessionShared(ctx, alice, "alices-key", out.ID()), s.setAudience(ctx, room, audience{out.ID(), []string{"a b c"}}))
	check(t, s.PutDevices(ctx, alice, map[id.DeviceID]*id.Device{
		"PHONE": {UserID: alice, DeviceID: "PHONE", IdentityKey: "alices-key", SigningKey: "alices-signing-key", Trust: id.TrustStateDeviceKeyMismatch, Name: "Phone"},
	}))
	check(t, s.PutCrossSigningKey(ctx, alice, id.XSUsageMaster, "first"), s.PutCrossSigningKey(ctx, alice, id.XSUsageMaster, "second"))
	check(t, s.PutSignature(ctx, alice, "alices-signing-key", alice, "second", "signature"), s.PutSignature(ctx, alice, "alices-signing-key", me, "mine", "another"))

	return func(t *testing.T, s *store) {
		t.Helper()
		ctx := t.Context()
		a, err := s.GetAccount(ctx)
		if err != nil || a == nil || a.SigningKey() != signing || a.IdentityKey() != identity || !a.Shared {
			t.Fatalf("the account isn't the one that was stored: %+v, %v", a, err)
		}
		o, err := s.GetOutboundGroupSession(ctx, room)
		if s != filled {
			if err != nil || o != nil {
				t.Errorf("somebody else can send with the key to %v, %v", o, err)
			}
		} else if err != nil || o == nil || o.ID() != out.ID() || o.MessageCount != 1 || o.MaxMessages != 50 || o.MaxAge != out.MaxAge || !o.Shared ||
			o.Users[crypto.UserDevice{UserID: alice, DeviceID: "PHONE"}] != crypto.OGSAlreadyShared || o.Internal.MessageIndex() != 1 {
			t.Errorf("the outbound session is %+v, %v", o, err)
		}
		i, err := s.GetGroupSession(ctx, room, out.ID())
		if err != nil || i == nil {
			t.Fatalf("the inbound session is %v, %v", i, err)
		}
		if plain, _, err := i.Internal.Decrypt(secret); err != nil || string(plain) != "hello" {
			t.Errorf("the inbound session reads %q, %v", plain, err)
		}
		if ok, err := s.IsOutboundGroupSessionShared(ctx, alice, "alices-key", out.ID()); err != nil || !ok {
			t.Errorf("nobody knows that alice was given the key: %v", err)
		}
		if ok, _ := s.IsOutboundGroupSessionShared(ctx, me, "alices-key", out.ID()); ok {
			t.Error("somebody else was given it too")
		}
		if au := s.audience(room); au.Session != out.ID() || !slices.Equal(au.Devices, []string{"a b c"}) {
			t.Errorf("the audience is %+v", au)
		}
		d, err := s.FindDeviceByKey(ctx, alice, "alices-key")
		if want := (id.Device{UserID: alice, DeviceID: "PHONE", IdentityKey: "alices-key", SigningKey: "alices-signing-key", Trust: id.TrustStateDeviceKeyMismatch, Name: "Phone"}); err != nil || d == nil || *d != want {
			t.Errorf("alice's device is %+v, %v", d, err)
		}
		ids, err := s.GetCrossSigningKeys(ctx, alice)
		if want := (id.CrossSigningKey{Key: "second", First: "first"}); err != nil || ids[id.XSUsageMaster] != want {
			t.Errorf("alice's identity is %+v, %v, want %+v", ids, err, want)
		}
		for signer, with := range map[id.UserID]id.Ed25519{alice: "second", me: "mine"} {
			if ok, err := s.IsKeySignedBy(ctx, alice, "alices-signing-key", signer, with); err != nil || !ok {
				t.Errorf("the signature by %s is gone: %v", signer, err)
			}
		}
	}
}

func TestIntegrationStoreKeepsEverything(t *testing.T) {
	t.Parallel()
	pool := database(t)
	first := open(t, pool, keys(t, "a"))
	is := fill(t, first)
	is(t, first)
	is(t, open(t, pool, keys(t, "a")))

	// After a restart, a session with another device is good for reading what that sends, and there's
	// another one for whatever is sent to it.
	ctx := t.Context()
	hers := crypto.NewOlmAccount()
	check(t, hers.Internal.GenOneTimeKeys(1))
	oneTime, err := hers.Internal.OneTimeKeys()
	check(t, err)
	mine := open(t, pool, keys(t, "a"))
	account, err := mine.GetAccount(ctx)
	check(t, err)
	peer := hers.IdentityKey()
	for _, k := range oneTime {
		internal, err := account.Internal.NewOutboundSession(peer, k)
		check(t, err)
		now := time.Now()
		s := &crypto.OlmSession{Internal: internal, ExpirationMixin: expires(now, now, now, 0)}
		check(t, mine.AddSession(ctx, peer, s))
		_, first, err := s.Encrypt([]byte("one"))
		check(t, err, mine.UpdateSession(ctx, peer, s))
		if back, err := mine.GetLatestSession(ctx, peer); err != nil || back != s || !mine.HasSession(ctx, peer) {
			t.Fatalf("the session is %v, %v", back, err)
		}
		theirs, err := hers.NewInboundSessionFrom(account.IdentityKey(), string(first))
		check(t, err)
		if got, err := theirs.Decrypt(string(first), id.OlmMsgTypePreKey); err != nil || string(got) != "one" {
			t.Errorf("she reads %q, %v", got, err)
		}

		again := open(t, pool, keys(t, "a"))
		if old, err := again.GetLatestSession(ctx, peer); err != nil || old != nil || again.HasSession(ctx, peer) {
			t.Errorf("it goes on to encrypt with %v, %v", old, err)
		}
		list, err := again.GetSessions(ctx, peer)
		if err != nil || len(list) != 1 || list[0].ID() != s.ID() {
			t.Fatalf("the sessions to read with are %v, %v", list, err)
		}
		typ, answer, err := theirs.Encrypt([]byte("two"))
		check(t, err)
		if got, err := list[0].Decrypt(string(answer), typ); err != nil || string(got) != "two" {
			t.Errorf("the answer is %q, %v", got, err)
		}
		// Having read with it doesn't make it one to encrypt with.
		check(t, again.UpdateSession(ctx, peer, list[0]))
		if again.HasSession(ctx, peer) {
			t.Error("it encrypts with an old session once it has read something")
		}
		check(t, again.DeleteSession(ctx, peer, list[0]))
		if list, err := open(t, pool, keys(t, "a")).GetSessions(ctx, peer); err != nil || len(list) != 0 {
			t.Errorf("a session that was deleted is back: %v, %v", list, err)
		}
	}
}

// The database has nothing that can be read, moved or made up.
func TestIntegrationStoreIsSealed(t *testing.T) {
	t.Parallel()
	pool := database(t)
	fill(t, open(t, pool, keys(t, "a")))
	var readable int
	if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM matrix_crypto WHERE position('pickle'::bytea IN value) > 0 OR position('alices'::bytea IN value) > 0`).Scan(&readable); err != nil || readable != 0 {
		t.Errorf("%d rows can be read, %v", readable, err)
	}
	if _, err := openStore(t.Context(), dbtest.AppOf(pool), keys(t, "b"), "acme", me, device); !errors.Is(err, secrets.ErrCantOpen) {
		t.Errorf("with another key: %v, want ErrCantOpen", err)
	}
	if _, err := openStore(t.Context(), dbtest.AppOf(pool), nil, "acme", me, device); !errors.Is(err, secrets.ErrNoKey) {
		t.Errorf("without a key: %v, want ErrNoKey", err)
	}
	if _, err := pool.Exec(t.Context(), `UPDATE matrix_crypto SET key = '@eve:example.com' WHERE kind = 'identity'`); err != nil {
		t.Fatal(err)
	}
	if _, err := openStore(t.Context(), dbtest.AppOf(pool), keys(t, "a"), "acme", me, device); !errors.Is(err, secrets.ErrCantOpen) {
		t.Errorf("with alice's identity moved to eve: %v, want ErrCantOpen", err)
	}
}

func TestIntegrationStoreWithANewKey(t *testing.T) {
	t.Parallel()
	pool := database(t)
	is := fill(t, open(t, pool, keys(t, "a")))
	is(t, open(t, pool, keys(t, "b", "a")))
	is(t, open(t, pool, keys(t, "b"))) // the old key isn't needed any more
}

func TestIntegrationStoreIsOneProcess(t *testing.T) {
	t.Parallel()
	pool := database(t)
	first := open(t, pool, keys(t, "a"))
	is := fill(t, first)
	second := open(t, pool, keys(t, "a"))

	out, err := first.GetOutboundGroupSession(t.Context(), room)
	check(t, err)
	if _, err := out.Encrypt([]byte("late")); err != nil {
		t.Fatal(err)
	}
	if err := first.UpdateOutboundGroupSession(t.Context(), out); !errors.Is(err, errTakenOver) {
		t.Errorf("the first one still writes: %v, want errTakenOver", err)
	}
	check(t, first.RemoveOutboundGroupSession(t.Context(), room)) // which does nothing to the second one's
	is(t, open(t, pool, keys(t, "a")))
	if err := second.PutAccount(t.Context(), crypto.NewOlmAccount()); !errors.Is(err, errTakenOver) {
		t.Errorf("the second one writes after the third has opened it: %v", err)
	}

	reader, err := readStore(t.Context(), dbtest.AppOf(pool), keys(t, "a"), "acme", me, device)
	check(t, err)
	is(t, reader)
	if err := reader.PutAccount(t.Context(), crypto.NewOlmAccount()); err == nil {
		t.Error("a store that's only for reading can be written")
	}
}

func TestIntegrationStoreForgets(t *testing.T) {
	t.Parallel()
	pool := database(t)
	ctx := t.Context()
	s := open(t, pool, keys(t, "a"))
	fill(t, s)
	if got := s.known(); !slices.Equal(got, []id.UserID{alice}) {
		t.Errorf("it knows %q", got)
	}
	check(t, s.forget(ctx, alice))
	for what, s := range map[string]*store{"right away": s, "after a restart": open(t, pool, keys(t, "a"))} {
		ids, err := s.GetCrossSigningKeys(ctx, alice)
		if err != nil || len(ids) != 0 || len(s.known()) != 0 {
			t.Errorf("%s, it still knows alice: %v, %v", what, ids, err)
		}
	}

	// Keys to old messages go, with the list of who has them.
	s = open(t, pool, keys(t, "a"))
	for age, session := range map[time.Duration]string{0: "new", sessionsKept + time.Hour: "old"} {
		out, err := crypto.NewOutboundGroupSession(id.RoomID("!"+session), nil, nil)
		check(t, err)
		in, err := crypto.NewInboundGroupSession("x", "y", out.RoomID, out.Internal.Key(), 0, 0, nil, false)
		check(t, err)
		in.ReceivedAt = time.Now().Add(-age)
		check(t, s.PutGroupSession(ctx, in), s.MarkOutboundGroupSessionShared(ctx, alice, id.IdentityKey(session), out.ID()))
	}
	open(t, pool, keys(t, "a"))
	var left []string
	if err := pool.QueryRow(ctx, `SELECT array_agg(kind || ' ' || key ORDER BY kind, key) FROM matrix_crypto WHERE key LIKE '!new%' OR key LIKE '!old%' OR key LIKE '% new' OR key LIKE '% old'`).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if len(left) != 2 || !strings.HasPrefix(left[0], "inbound !new ") || !strings.HasSuffix(left[1], " new") {
		t.Errorf("what's left is %q, want only the new one", left)
	}

	// Another device takes this one's place.
	other, err := openStore(ctx, dbtest.AppOf(pool), keys(t, "a"), "acme", me, "BOT2")
	check(t, err, other.forgetOthers(ctx))
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM matrix_crypto`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d rows of the old device are left, %v", n, err)
	}
	if err := s.PutAccount(ctx, crypto.NewOlmAccount()); !errors.Is(err, errTakenOver) {
		t.Errorf("the old device's store can still be written: %v", err)
	}
}

func TestIntegrationStoreSmallThings(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := open(t, database(t), keys(t, "a"))
	for i, tt := range []struct {
		event id.EventID
		at    int64
		fine  bool
	}{{"", 0, true}, {"$a", 1, true}, {"$a", 1, true}, {"$b", 1, false}, {"$a", 2, false}} {
		if ok, err := s.ValidateMessageIndex(ctx, "session", tt.event, 5, tt.at); err != nil || ok != tt.fine {
			t.Errorf("step %d: a message index is fine: %v, %v", i, ok, err)
		}
	}
	if list, err := s.FilterTrackedUsers(ctx, []id.UserID{alice, me}); err != nil || len(list) != 0 {
		t.Errorf("it tracks %q, %v", list, err)
	}
	check(t, s.PutDevices(ctx, alice, nil), s.MarkTrackedUsersOutdated(ctx, []id.UserID{alice, me}))
	if list, err := s.GetOutdatedTrackedUsers(ctx); err != nil || fmt.Sprint(list) != "["+string(alice)+"]" {
		t.Errorf("outdated are %q, %v", list, err)
	}
	if devices, err := s.GetDevices(ctx, alice); err != nil || devices == nil || len(devices) != 0 {
		t.Errorf("a user without devices has %v, %v; want an empty list, not nil", devices, err)
	}
	check(t, s.PutWithheldGroupSession(ctx, event.RoomKeyWithheldEventContent{RoomID: room, SessionID: "s", Code: event.RoomKeyWithheldUnverified}))
	if _, err := s.GetGroupSession(ctx, room, "s"); !errors.Is(err, crypto.ErrGroupSessionWithheld) {
		t.Errorf("a session that's withheld: %v", err)
	}
	check(t, s.PutSecret(ctx, id.SecretXSMaster, "a private key"))
	if secret, err := s.GetSecret(ctx, id.SecretXSMaster); err != nil || secret != "" {
		t.Errorf("it keeps secrets: %q, %v", secret, err)
	}
	check(t, s.PutSignature(ctx, alice, "k1", me, "mine", "sig"), s.PutSignature(ctx, alice, "k2", me, "mine", "sig"), s.PutSignature(ctx, alice, "k2", me, "other", "sig"))
	if n, err := s.DropSignaturesByKey(ctx, me, "mine"); err != nil || n != 2 {
		t.Errorf("dropped %d signatures, %v, want 2", n, err)
	}
	if ok, _ := s.IsKeySignedBy(ctx, alice, "k2", me, "other"); !ok {
		t.Error("a signature with another key was dropped too")
	}
	check(t, s.PutOlmHash(ctx, [32]byte{1}, time.Unix(1, 0)), s.PutOlmHash(ctx, [32]byte{2}, time.Unix(3, 0)), s.DeleteOldOlmHashes(ctx, time.Unix(2, 0)))
	one, _ := s.GetOlmHash(ctx, [32]byte{1})
	two, _ := s.GetOlmHash(ctx, [32]byte{2})
	if !one.IsZero() || !two.Equal(time.Unix(3, 0)) {
		t.Errorf("the hashes were handled at %v and %v", one, two)
	}
}
