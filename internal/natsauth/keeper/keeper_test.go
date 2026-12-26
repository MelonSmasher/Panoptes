package keeper_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/nats-io/nkeys"

	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/keeper"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
	"github.com/melonsmasher/panoptes/internal/roles/startup/startuptest"
)

// files returns what's under a directory, by path.
func files(t *testing.T, dir string) map[string]string {
	t.Helper()
	all := map[string]string{}
	if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		name, _ := filepath.Rel(dir, path)
		all[name] = string(b)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return all
}

func TestOpenKeys(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "auth")
	keys, created, err := keeper.OpenKeys(dir)
	if err != nil || !created {
		t.Fatalf("created is %v, with the error %v", created, err)
	}
	first := files(t, dir)
	want := []string{
		"api/curve.seed", "issuer/account", "issuer/curve.pub", "issuer/eye.keys", "issuer/worker.keys",
		"keeper/account", "keeper/operator.seed", "keeper/service.keys", "keeper/system.seed",
	}
	if got := slices.Sorted(maps.Keys(first)); !slices.Equal(got, want) {
		t.Errorf("the files are %v, want %v", got, want)
	}
	for name := range first {
		if info, err := os.Stat(filepath.Join(dir, name)); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s has the mode %v, want 0600", name, info.Mode())
		}
	}
	if ids := keys.Accounts; first["keeper/account"] != ids.Central+"\n" || first["issuer/account"] != ids.Text() || ids.Eyes == ids.Workers || ids.Eyes == ids.Central || ids.Workers == ids.Central {
		t.Errorf("the accounts are %+v, but the files say %q and %q", ids, first["keeper/account"], first["issuer/account"])
	}

	curve, err := nkeys.FromCurveSeed([]byte(first["api/curve.seed"]))
	if err != nil {
		t.Fatalf("the api's curve key: %v", err)
	}
	if public, err := curve.PublicKey(); err != nil || first["issuer/curve.pub"] != public+"\n" {
		t.Errorf("the public half is %q, want %q, %v", first["issuer/curve.pub"], public, err)
	}

	again, created, err := keeper.OpenKeys(dir)
	if err != nil || created {
		t.Fatalf("the second time, created is %v, with the error %v", created, err)
	}
	if again.Accounts != keys.Accounts || again.Operator.PublicKey() != keys.Operator.PublicKey() || !maps.Equal(files(t, dir), first) {
		t.Error("the keys changed the second time")
	}

	// The public half follows the seed, also in an installation from before it had a file.
	for _, damage := range []func(string) error{
		os.Remove, func(path string) error { return os.WriteFile(path, []byte("another"), 0o600) },
	} {
		if err := damage(filepath.Join(dir, "issuer/curve.pub")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := keeper.OpenKeys(dir); err != nil || !maps.Equal(files(t, dir), first) {
			t.Errorf("the public half didn't come back: %v", err)
		}
	}
	// The enrollment endpoint used to have the seed, and the api a copy, or nothing. It's the same key
	// afterwards, and only the api has it.
	for _, api := range []string{"", first["api/curve.seed"], "another"} {
		if err := errors.Join(
			os.WriteFile(filepath.Join(dir, "issuer/curve.seed"), []byte(first["api/curve.seed"]), 0o600), os.RemoveAll(filepath.Join(dir, "api")),
		); err != nil {
			t.Fatal(err)
		}
		if api != "" {
			if err := errors.Join(os.Mkdir(filepath.Join(dir, "api"), 0o755), os.WriteFile(filepath.Join(dir, "api/curve.seed"), []byte(api), 0o600)); err != nil {
				t.Fatal(err)
			}
		}
		if _, created, err := keeper.OpenKeys(dir); err != nil || created || !maps.Equal(files(t, dir), first) {
			t.Errorf("the seed didn't move to the api: created is %v, %v", created, err)
		}
	}
	delete(first, "issuer/curve.pub")

	// New keys beside old ones would lock everyone out.
	for name := range first {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := keeper.OpenKeys(dir); err == nil {
			t.Errorf("without %s, new keys were made", name)
		}
		if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s was created", name)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(first[name]), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, content := range []string{"", "nonsense"} {
		if err := os.WriteFile(filepath.Join(dir, "issuer/eye.keys"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := keeper.OpenKeys(dir); err == nil {
			t.Errorf("%q was taken for the eyes' keys", content)
		}
	}
}

func TestReadKeysReportsEverything(t *testing.T) {
	t.Parallel()
	_, err := keeper.ReadKeys(func(name string) (string, error) { return "", errors.New("no " + name) })
	for _, name := range []string{"operator", "system", "central", "accounts", "eye", "worker", "service"} {
		if err == nil || !strings.Contains(err.Error(), "no "+name) {
			t.Errorf("the error doesn't mention %s: %v", name, err)
		}
	}
}

// installation is a role with its directory, and a list of revoked keys to change.
type installation struct {
	dir    string
	config keeper.Config

	mu      sync.Mutex
	revoked []string
	down    bool // the database is
}

func (i *installation) revoke(keys ...string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.revoked = keys
}

func install(t *testing.T) *installation {
	t.Helper()
	i := &installation{dir: filepath.Join(t.TempDir(), "auth")}
	keys, _, err := keeper.OpenKeys(i.dir)
	if err != nil {
		t.Fatal(err)
	}
	i.config = keeper.Config{
		Keys: keys, Dir: i.dir, ResolverDir: filepath.Join(t.TempDir(), "accounts"),
		Processes: map[string][]string{"panoptes": permissions.Services(), "relay": {permissions.Relay}},
		Poll:      10 * time.Millisecond,
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Revoked: func(context.Context) ([]string, error) {
			i.mu.Lock()
			defer i.mu.Unlock()
			if i.down {
				return nil, errors.New("the database is down")
			}
			return slices.Clone(i.revoked), nil
		},
	}
	return i
}

func (i *installation) read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(i.dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (i *installation) claims(t *testing.T, process string) *jwt.UserClaims {
	t.Helper()
	token, err := jwt.ParseDecoratedJWT([]byte(i.read(t, "services/"+process+".creds")))
	if err != nil {
		t.Fatal(err)
	}
	claims, err := jwt.DecodeUserClaims(token)
	if err != nil {
		t.Fatal(err)
	}
	return claims
}

func TestCredentials(t *testing.T) {
	t.Parallel()
	i := install(t)
	if _, err := keeper.New(i.config); err != nil {
		t.Fatal(err)
	}
	relay := i.claims(t, "relay")
	want, err := permissions.Service(relay.Subject, permissions.Relay)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(relay.Pub.Allow, want.Pub.Allow) {
		t.Errorf("the relay may publish on %v, want %v", relay.Pub.Allow, want.Pub.Allow)
	}
	path := filepath.Join(i.dir, "services/relay.creds")
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the credentials have the mode %v, want 0600", info.Mode())
	}

	// Good credentials are left alone.
	before := i.read(t, "services/relay.creds")
	if _, err := keeper.New(i.config); err != nil {
		t.Fatal(err)
	}
	if i.read(t, "services/relay.creds") != before {
		t.Error("fresh credentials were replaced")
	}

	// An old JWT is replaced, and so is one with other permissions, or from a key that's no
	// longer the first. The nkey stays.
	seed, err := jwt.ParseDecoratedUserNKey([]byte(before))
	if err != nil {
		t.Fatal(err)
	}
	seedBytes, err := seed.Seed()
	if err != nil {
		t.Fatal(err)
	}
	stale := func(name string, ttl time.Duration, grant permissions.Grant) {
		t.Helper()
		issuer, err := natsauth.NewIssuer(i.config.Keys.Central, i.config.Keys.Services)
		if err != nil {
			t.Fatal(err)
		}
		issuer.TTL = ttl
		token, err := issuer.Issue("panoptes relay", relay.Subject, grant)
		if err != nil {
			t.Fatal(err)
		}
		creds, err := jwt.FormatUserConfig(token, seedBytes)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, creds, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := keeper.New(i.config); err != nil {
			t.Fatal(err)
		}
		got := i.claims(t, "relay")
		if left := time.Until(time.Unix(got.Expires, 0)); left < natsauth.UserTTL-time.Minute {
			t.Errorf("%s: the JWT still expires in %v", name, left)
		}
		if got.Subject != relay.Subject || !slices.Equal(got.Pub.Allow, want.Pub.Allow) {
			t.Errorf("%s: the JWT is for %s and allows %v", name, got.Subject, got.Pub.Allow)
		}
	}
	stale("an old JWT", natsauth.UserTTL-natsauth.RenewAfter-time.Minute, want)
	stale("an expired JWT", -time.Hour, want)
	other, err := permissions.Service(relay.Subject, permissions.Relay, permissions.API)
	if err != nil {
		t.Fatal(err)
	}
	stale("other permissions", natsauth.UserTTL, other)

	if err := os.WriteFile(path, []byte("nonsense"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := keeper.New(i.config); err == nil {
		t.Error("a damaged file was replaced, along with the nkey that a running process has")
	}
}

func TestParseProcesses(t *testing.T) {
	t.Parallel()
	got, err := keeper.ParseProcesses("relay=relay, web=api+notifier,all")
	want := map[string][]string{"relay": {"relay"}, "web": {"api", "notifier"}, "all": permissions.Services()}
	if err != nil || !maps.EqualFunc(got, want, slices.Equal) {
		t.Errorf("got %v and the error %v, want %v", got, err, want)
	}
	for _, bad := range []string{"", "=relay", "a/b=relay", "../x", "a,a", "a=api,a=relay", "a,,b"} {
		if got, err := keeper.ParseProcesses(bad); err == nil {
			t.Errorf("%q was taken for %v", bad, got)
		}
	}
}

func TestUnknownService(t *testing.T) {
	t.Parallel()
	i := install(t)
	i.config.Processes = map[string][]string{"x": {"nope"}}
	if _, err := keeper.New(i.config); err == nil {
		t.Error("a service that doesn't exist got credentials")
	}
}

// dial connects to NATS with enough patience for a busy machine.
func dial(url string, opts ...nats.Option) (*nats.Conn, error) {
	return nats.Connect(url, append(slices.Clip(opts), nats.Timeout(30*time.Second))...)
}

// run starts the role against a server, until the test ends.
func (i *installation) run(t *testing.T, srv *natstest.Server) {
	t.Helper()
	k, err := keeper.New(i.config)
	if err != nil {
		t.Fatal(err)
	}
	opts, err := k.Options()
	if err != nil {
		t.Fatal(err)
	}
	system, err := dial(srv.URL(), append(opts, nats.ReconnectWait(10*time.Millisecond))...)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- k.Run(ctx, system) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run returned %v", err)
		}
		system.Close()
	})
}

// lines is a log, line by line.
type lines struct {
	mu  sync.Mutex
	all []string
}

func (l *lines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.all = append(l.all, string(p))
	return len(p), nil
}

func (l *lines) with(s string) (n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range l.all {
		if strings.Contains(line, s) {
			n++
		}
	}
	return n
}

// The log says why there's no connection, and that once, however often it's tried.
func TestNoConnectionIsLogged(t *testing.T) {
	t.Parallel()
	i, log := install(t), &lines{}
	i.config.Log = slog.New(slog.NewTextHandler(log, nil))
	k, err := keeper.New(i.config)
	if err != nil {
		t.Fatal(err)
	}
	opts, err := k.Options()
	if err != nil {
		t.Fatal(err)
	}
	var tries atomic.Int32
	system, err := nats.Connect("nats://127.0.0.1:4222", append(opts,
		nats.ReconnectWait(time.Millisecond), nats.ReconnectJitter(0, 0), nats.SetCustomDialer(noSuchHost{&tries}))...)
	if err != nil {
		t.Fatal(err)
	}
	defer system.Close()
	eventually(t, "a few more attempts", func() bool { return tries.Load() > 10 })
	if n := log.with("no such host"); n != 1 {
		t.Errorf("after %d attempts, the log has the reason %d times, want 1", tries.Load(), n)
	}
}

// Others start at the same time, so what isn't there yet is only worth a warning later. It's said once, and once more then.
func TestTheDatabaseMayComeLater(t *testing.T) {
	t.Parallel()
	if n := startuptest.QuietAtFirst(t, "the NATS server may not know the latest revocations; still trying", func(t *testing.T, log *slog.Logger) func(context.Context) {
		i := install(t)
		i.down, i.config.Poll, i.config.Log = true, time.Second, log
		k, err := keeper.New(i.config)
		if err != nil {
			t.Fatal(err)
		}
		return func(ctx context.Context) {
			if err := k.Run(ctx, nil); err != nil {
				t.Errorf("it ended with %v", err)
			}
		}
	}); n != 2 {
		t.Errorf("it says so %d times, want 2", n)
	}
}

func TestTheServerMayComeLater(t *testing.T) {
	t.Parallel()
	if n := startuptest.QuietAtFirst(t, "can't connect to the system account, so nobody looks for floods, and the NATS server doesn't hear of revoked keys; still trying", func(t *testing.T, log *slog.Logger) func(context.Context) {
		i := install(t)
		i.config.Log = log
		k, err := keeper.New(i.config)
		if err != nil {
			t.Fatal(err)
		}
		opts, err := k.Options()
		if err != nil {
			t.Fatal(err)
		}
		return func(ctx context.Context) {
			var tries atomic.Int32
			system, err := nats.Connect("nats://127.0.0.1:4222", append(opts, nats.ReconnectWait(time.Second), nats.ReconnectJitter(0, 0), nats.SetCustomDialer(noSuchHost{&tries}))...)
			if err != nil {
				t.Error(err)
				return
			}
			<-ctx.Done()
			system.Close()
		}
	}); n != 2 {
		t.Errorf("it says so %d times, want 2", n)
	}
}

// noSuchHost is a dialer for names that nobody knows.
type noSuchHost struct{ tries *atomic.Int32 }

func (d noSuchHost) Dial(_, address string) (net.Conn, error) {
	d.tries.Add(1)
	return nil, &net.DNSError{Err: "no such host", Name: address, IsNotFound: true}
}

// patience is how long eventually waits. A passing test never needs it, but with every CPU taken, 20 s were too few.
const patience = 90 * time.Second

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(patience)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestRun starts a server with nothing but the files that the role wrote, and revokes eyes
// while everything around it fails.
func TestRun(t *testing.T) {
	t.Parallel()
	i := install(t)
	if _, err := keeper.New(i.config); err != nil {
		t.Fatal(err)
	}
	srv := natstest.StartWith(t, i.config.Keys, i.read(t, "server/auth.conf"), t.TempDir())
	i.run(t, srv)

	// A central service, with the file that it's given.
	creds := filepath.Join(i.dir, "services/panoptes.creds")
	service, err := dial(srv.URL(), nats.UserCredentials(creds),
		nats.CustomInboxPrefix(natsauth.InboxPrefix(i.claims(t, "panoptes").Subject)))
	if err != nil {
		t.Fatalf("a service can't log in: %v", err)
	}
	defer service.Close()

	login := func(user func() (*nats.Conn, error)) error {
		nc, err := user()
		if err == nil {
			nc.Close()
		}
		return err
	}
	newEye := func() (nkey string, connect func() (*nats.Conn, error)) {
		user, nkey := natstest.NewUser(t)
		grant, err := permissions.Eye("acme", "hq", "east", nkey)
		if err != nil {
			t.Fatal(err)
		}
		token, err := srv.Issuer(t, natsauth.Eyes).Issue("east", nkey, grant)
		if err != nil {
			t.Fatal(err)
		}
		return nkey, func() (*nats.Conn, error) {
			return dial(srv.URL(), append(natstest.Login(user, nkey, token), nats.NoReconnect())...)
		}
	}
	first, connectFirst := newEye()
	second, connectSecond := newEye()
	if err := errors.Join(login(connectFirst), login(connectSecond)); err != nil {
		t.Fatal(err)
	}

	i.revoke(first)
	eventually(t, "the first eye is shut out", func() bool { return natstest.Refused(login(connectFirst)) })
	if err := login(connectSecond); err != nil {
		t.Errorf("the second eye: %v", err)
	}
	if account := i.read(t, "server/auth.conf"); !configRevokes(t, account, first) {
		t.Error("the server's configuration doesn't have the revocation")
	}

	// The second is revoked while the server is down. The server's own copy of the account
	// is gone when it comes back, and only the configuration is left.
	srv.Stop()
	i.revoke(first, second)
	eventually(t, "the configuration has both", func() bool {
		return configRevokes(t, i.read(t, "server/auth.conf"), first, second)
	})
	if err := os.RemoveAll(i.config.ResolverDir); err != nil {
		t.Fatal(err)
	}
	srv.Configure(t, "listen: \"127.0.0.1:-1\"\n"+i.read(t, "server/auth.conf"))
	srv.Restart(t)
	for name, connect := range map[string]func() (*nats.Conn, error){"first": connectFirst, "second": connectSecond} {
		if err := login(connect); !natstest.Refused(err) {
			t.Errorf("after the restart, the %s eye: %v", name, err)
		}
	}

	// A database that's down doesn't bring anyone back.
	i.mu.Lock()
	i.down = true
	i.mu.Unlock()
	time.Sleep(100 * time.Millisecond)
	if err := login(connectFirst); !natstest.Refused(err) {
		t.Errorf("without the database, the first eye: %v", err)
	}
}

// TestOneAccountIsSplit starts the role in a directory from when everybody was in one account.
func TestOneAccountIsSplit(t *testing.T) {
	t.Parallel()
	i := install(t)
	_, revoked := natstest.NewUser(t)
	user, nkey := natstest.NewUser(t)
	before := files(t, i.dir)
	only := i.config.Keys.Central

	// What it looked like then.
	all := natsauth.Account{ID: only, Name: "panoptes", Streams: true, Revoked: []string{revoked}}
	for _, account := range i.config.Keys.Describe(nil, nil) {
		all.SigningKeys = append(all.SigningKeys, account.SigningKeys...)
	}
	token, err := i.config.Keys.Operator.AccountJWT(all)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir() // the server's
	i.config.ResolverDir = filepath.Join(dir, "accounts")
	config, err := i.config.Keys.Operator.ServerConfig(map[string]string{only: token}, i.config.ResolverDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(
		os.Remove(filepath.Join(i.dir, "keeper/account")), os.WriteFile(filepath.Join(i.dir, "issuer/account"), []byte(only+"\n"), 0o600),
		os.Mkdir(filepath.Join(i.dir, "server"), 0o755), os.WriteFile(filepath.Join(i.dir, "server/auth.conf"), []byte(config), 0o600),
	); err != nil {
		t.Fatal(err)
	}
	// An eye from then, and a message in a stream.
	srv := natstest.StartWith(t, i.config.Keys, config, dir)
	issuer, err := natsauth.NewIssuer(only, i.config.Keys.Eyes)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := permissions.Eye("acme", "hq", "east", nkey)
	if err != nil {
		t.Fatal(err)
	}
	old, err := issuer.Issue("east", nkey, grant)
	if err != nil {
		t.Fatal(err)
	}
	login := func(token string) error {
		nc, err := dial(srv.URL(), append(natstest.Login(user, nkey, token), nats.NoReconnect())...)
		if err == nil {
			nc.Close()
		}
		return err
	}
	if err := login(old); err != nil {
		t.Fatalf("the eye can't log in, so this tests nothing: %v", err)
	}
	js, err := jetstream.New(srv.Admin(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := js.CreateStream(t.Context(), jetstream.StreamConfig{Name: "KEPT", Subjects: []string{"kept"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := js.Publish(t.Context(), "kept", []byte("x")); err != nil {
		t.Fatal(err)
	}

	// JWTs have whole seconds in them, and the server keeps what it has if there's nothing newer.
	time.Sleep(1100 * time.Millisecond)
	keys, created, err := keeper.OpenKeys(i.dir)
	if err != nil || created {
		t.Fatalf("created is %v, with the error %v", created, err)
	}
	if keys.Central != only || keys.Accounts.Eyes == only || keys.Accounts.Workers == only || keys.Accounts.Eyes == keys.Accounts.Workers {
		t.Errorf("the one account %s has become %+v", only, keys.Accounts)
	}
	after := files(t, i.dir)
	for name, was := range before {
		if name != "issuer/account" && after[name] != was {
			t.Errorf("%s has changed", name)
		}
	}
	i.config.Keys = keys
	if _, err := keeper.New(i.config); err != nil {
		t.Fatal(err)
	}
	if !configRevokes(t, i.read(t, "server/auth.conf"), revoked) {
		t.Error("the new configuration lets somebody in again")
	}

	// The server starts again, with what it had on its disk.
	srv.Keys = keys
	srv.Configure(t, fmt.Sprintf("server_name: test\nlisten: \"127.0.0.1:-1\"\njetstream { store_dir: %q }\n%s", filepath.Join(dir, "jetstream"), i.read(t, "server/auth.conf")))
	srv.Restart(t)
	if js, err = jetstream.New(srv.Admin(t)); err != nil {
		t.Fatal(err)
	}
	if stream, err := js.Stream(t.Context(), "KEPT"); err != nil || stream.CachedInfo().State.Msgs != 1 {
		t.Errorf("the stream is gone: %v", err)
	}
	if err := login(old); !natstest.Refused(err) {
		t.Errorf("with its old JWT, the eye gets the error %v", err)
	}
	renewed, err := srv.Issuer(t, natsauth.Eyes).Issue("east", nkey, grant)
	if err != nil {
		t.Fatal(err)
	}
	if err := login(renewed); err != nil {
		t.Errorf("with a new JWT for its old nkey, the eye can't log in: %v", err)
	}
	srv.Worker(t, "acme", "w1", []string{"home"})

	// From then on they stay. And if it was cut short, it's done the next time.
	if again, _, err := keeper.OpenKeys(i.dir); err != nil || again.Accounts != keys.Accounts {
		t.Errorf("the accounts were made again, or got lost: %v", err)
	}
	if err := os.WriteFile(filepath.Join(i.dir, "issuer/account"), []byte(only+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if again, _, err := keeper.OpenKeys(i.dir); err != nil || again.Central != only || again.Accounts.Eyes == only {
		t.Errorf("after it was cut short, the accounts are %+v, with the error %v", again.Accounts, err)
	}
}

// configRevokes is whether these are revoked, for eyes and for workers.
func configRevokes(t *testing.T, config string, revoked ...string) bool {
	t.Helper()
	found := 0
	for word := range strings.FieldsSeq(config) {
		claims, err := jwt.DecodeAccountClaims(strings.Trim(word, `"`))
		if err != nil || claims.Name != "eyes" && claims.Name != "workers" {
			continue
		}
		found++
		for _, nkey := range revoked {
			if !claims.Revocations.IsRevoked(nkey, time.Now()) {
				return false
			}
		}
	}
	if found != 2 {
		t.Fatalf("there are %d accounts for eyes and workers in the configuration", found)
	}
	return true
}

// TestServerConfigIsKept checks that a restart of the role doesn't throw away what the
// configuration says about revocations, unless the keys have changed.
func TestServerConfigIsKept(t *testing.T) {
	t.Parallel()
	i := install(t)
	if _, err := keeper.New(i.config); err != nil {
		t.Fatal(err)
	}
	before := i.read(t, "server/auth.conf")
	if _, err := keeper.New(i.config); err != nil {
		t.Fatal(err)
	}
	if i.read(t, "server/auth.conf") != before {
		t.Error("the configuration was replaced, though nothing had changed")
	}
	other, _, err := keeper.OpenKeys(filepath.Join(t.TempDir(), "other"))
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*keeper.Config){
		"a new signing key":  func(c *keeper.Config) { c.Keys.Eyes = other.Eyes },
		"another directory":  func(c *keeper.Config) { c.ResolverDir = "/elsewhere" },
		"a new operator key": func(c *keeper.Config) { c.Keys.Operator = other.Operator },
	} {
		before := i.read(t, "server/auth.conf")
		config := i.config
		change(&config)
		if _, err := keeper.New(config); err != nil {
			t.Fatal(err)
		}
		if i.read(t, "server/auth.conf") == before {
			t.Errorf("%s didn't change the configuration", name)
		}
	}
}
