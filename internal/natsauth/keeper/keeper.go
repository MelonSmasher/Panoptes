package keeper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"

	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
	"github.com/melonsmasher/panoptes/internal/roles/startup"
)

// Config is how the role is set up.
type Config struct {
	Keys Keys
	// Dir is where OpenKeys has the keys, and where the other files go.
	Dir string
	// ResolverDir is a directory of the NATS server's own, on its data volume.
	ResolverDir string
	// Processes are the processes of central services that need credentials, each with the
	// services it runs.
	Processes map[string][]string
	// Revoked returns the nkeys that may not log in any more.
	Revoked func(context.Context) ([]string, error)
	// Suspended returns the nkeys that are shut out for a while, with when that began. Optional.
	Suspended func(context.Context) (map[string]time.Time, error)
	// Suspend notes down that an nkey is shut out for a while, and why. Whoever issues JWTs goes by that. Without
	// it, there's no guard.
	Suspend func(ctx context.Context, nkey string, why Reason) error
	// Guarding notes down that the guard is at work, so that people can be told if it isn't. Optional.
	Guarding func(context.Context) error
	// Limits are what the guard goes by. The defaults are for everybody but tests.
	Limits Limits
	// Poll is how often to ask. Default 2 s.
	Poll time.Duration
	Log  *slog.Logger
}

// ParseProcesses reads a list of processes and the services that each one runs, such as
// "relay=relay,web=api+notifier". A name alone runs all of them.
func ParseProcesses(text string) (map[string][]string, error) {
	processes := map[string][]string{}
	for item := range strings.SplitSeq(text, ",") {
		name, services, some := strings.Cut(strings.TrimSpace(item), "=")
		if _, twice := processes[name]; twice || !natsauth.ValidID(name) { // it's also a file's name
			return nil, fmt.Errorf("%q isn't a process, or is there twice", item)
		}
		processes[name] = permissions.Services()
		if some {
			processes[name] = strings.Split(services, "+")
		}
	}
	return processes, nil
}

const (
	defaultPoll = 2 * time.Second
	// repush is how often the server gets the account even though nothing has changed.
	repush = 10 * time.Minute
	// checkCreds is how often to look whether a credentials file needs a new JWT.
	checkCreds = time.Minute
	// updateTimeout is how long the server has to answer.
	updateTimeout = 5 * time.Second
)

// Keeper is the role.
type Keeper struct {
	cfg    Config
	issuer *natsauth.Issuer

	// reconnected is set whenever there's a new connection. The server at the other end may
	// have lost what it knew.
	reconnected atomic.Bool

	// The latest JWTs of the accounts, which are also in the server's configuration, and the revoked
	// keys in them. Empty if they have to be signed again.
	accounts []signed
	written  []string
	// The revoked keys that the server knows of.
	pushed   []string
	pushedAt time.Time
}

// signed is an account and its JWT.
type signed struct{ id, token string }

// New sets the role up. It writes what the NATS server and the other processes need in order
// to start, and needs neither the server nor the database for it.
func New(cfg Config) (*Keeper, error) {
	if cfg.Poll <= 0 {
		cfg.Poll = defaultPoll
	}
	issuer, err := natsauth.NewIssuer(cfg.Keys.Central, cfg.Keys.Services)
	if err != nil {
		return nil, err
	}
	k := &Keeper{cfg: cfg, issuer: issuer}
	if err := k.renewCreds(); err != nil {
		return nil, err
	}
	revoked, current, err := k.serverConfig()
	if err != nil {
		return nil, err
	}
	if !current {
		if _, err := k.writeAccounts(revoked, nil); err != nil {
			return nil, err
		}
	}
	return k, nil
}

// Options returns what the connection to the NATS server has to be made with. It's to the
// system account.
func (k *Keeper) Options() ([]nats.Option, error) {
	login, err := k.cfg.Keys.Operator.SystemLogin(permissions.AccountUpdater)
	if err != nil {
		return nil, err
	}
	log := k.cfg.Log
	// Why the last attempt to connect failed, and how loud that was. It's only logged once in a row.
	var last atomic.Value
	last.Store("")
	phase := startup.Begin()
	connected := func(nc *nats.Conn) {
		last.Store("")
		k.reconnected.Store(true)
		log.Info("connected to the system account", "server", nc.ConnectedServerName())
	}
	return append(login,
		nats.Name("panoptes nats-auth"),
		nats.RetryOnFailedConnect(true), nats.MaxReconnects(-1), nats.IgnoreAuthErrorAbort(), nats.ReconnectBufSize(-1),
		nats.ConnectHandler(connected),
		nats.ReconnectHandler(connected),
		nats.ReconnectErrHandler(func(_ *nats.Conn, err error) {
			if err == nil {
				return
			}
			level := phase.Level()
			if text := level.String() + err.Error(); last.Swap(text) != text {
				log.Log(context.Background(), level, "can't connect to the system account, so nobody looks for floods, and the NATS server doesn't hear of revoked keys; still trying", "error", err)
			}
		}),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
			if err != nil {
				log.Warn("disconnected from the system account", "error", err)
			}
		}),
		nats.ErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, err error) {
			log.Error("NATS reported an error", "error", err)
		}),
	), nil
}

// Run keeps everything up to date until ctx is cancelled. It rides out failures of NATS and
// of the database.
func (k *Keeper) Run(ctx context.Context, system *nats.Conn) error {
	poll := time.NewTicker(k.cfg.Poll)
	defer poll.Stop()
	creds := time.NewTicker(checkCreds)
	defer creds.Stop()
	var watch sync.WaitGroup
	defer watch.Wait()
	// Whoever was just suspended is on the bus until the server knows.
	wake := make(chan struct{}, 1)
	if k.cfg.Suspend != nil {
		cfg := k.cfg
		cfg.Suspend = func(ctx context.Context, nkey string, why Reason) error {
			err := k.cfg.Suspend(ctx, nkey, why)
			select {
			case wake <- struct{}{}:
			default:
			}
			return err
		}
		watch.Go(func() { newGuard(cfg, system).run(ctx) })
	}
	last, phase := "", startup.Begin()
	for {
		err := k.update(ctx, system)
		level := phase.Level()
		switch {
		case ctx.Err() != nil:
			return nil //nolint:nilerr // told to stop
		case err == nil:
			last = ""
		case level.String()+err.Error() != last:
			last = level.String() + err.Error()
			k.cfg.Log.Log(ctx, level, "the NATS server may not know the latest revocations; still trying", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-poll.C:
		case <-wake:
		case <-creds.C:
			if err := k.renewCreds(); err != nil {
				k.cfg.Log.ErrorContext(ctx, "renewing the services' credentials failed", "error", err)
			}
		}
	}
}

// update hands the server new versions of the accounts, if it needs them.
func (k *Keeper) update(ctx context.Context, system *nats.Conn) error {
	revoked, err := k.cfg.Revoked(ctx)
	if err != nil {
		return err
	}
	suspended := map[string]time.Time{}
	if k.cfg.Suspended != nil {
		if suspended, err = k.cfg.Suspended(ctx); err != nil {
			return err
		}
	}
	return k.shutOut(ctx, system, revoked, suspended)
}

// shutOut has the server know who may not log in.
func (k *Keeper) shutOut(ctx context.Context, system *nats.Conn, revoked []string, suspended map[string]time.Time) (err error) {
	// All of it as text, to notice a change.
	all := slices.Clone(revoked)
	for nkey, since := range suspended {
		all = append(all, fmt.Sprintf("%s before %d", nkey, since.Unix()))
	}
	slices.Sort(all)
	all = slices.Compact(all)
	if len(k.accounts) == 0 || !slices.Equal(all, k.written) {
		// The file first, even while the server is away: it may be about to start.
		if k.accounts, err = k.writeAccounts(revoked, suspended); err != nil {
			return err
		}
		k.written = all
	}
	changed := !slices.Equal(all, k.pushed)
	everyone := k.reconnected.Load() || time.Since(k.pushedAt) >= repush
	if !changed && !everyone {
		return nil
	}
	if !system.IsConnected() {
		return errors.New("not connected to NATS")
	}
	k.reconnected.Store(false)
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()
	for _, account := range k.accounts {
		if !everyone && account.id == k.cfg.Keys.Central {
			continue // nobody in there is ever revoked
		}
		if err := natsauth.UpdateAccount(ctx, system, account.token); err != nil {
			// The server refuses a version that's older than its own, which another process may
			// have given it. So sign them again.
			k.accounts = nil
			k.reconnected.Store(true)
			return err
		}
	}
	if changed {
		k.cfg.Log.InfoContext(ctx, "the NATS server has the latest revocations", "revoked", len(revoked), "suspended", len(suspended))
	}
	k.pushed, k.pushedAt = all, time.Now()
	return nil
}

// writeAccounts signs new versions of the accounts and puts them in the server's configuration.
func (k *Keeper) writeAccounts(revoked []string, suspended map[string]time.Time) ([]signed, error) {
	keys := k.cfg.Keys
	var accounts []signed
	tokens := map[string]string{}
	for _, account := range keys.Describe(revoked, suspended) {
		token, err := keys.Operator.AccountJWT(account)
		if err != nil {
			return nil, err
		}
		accounts = append(accounts, signed{account.ID, token})
		tokens[account.ID] = token
	}
	config, err := keys.Operator.ServerConfig(tokens, k.cfg.ResolverDir)
	if err != nil {
		return nil, err
	}
	// It has no secrets, and the server may run as another user.
	return accounts, writeFile(filepath.Join(k.cfg.Dir, serverFile), config, 0o644)
}

// serverConfig returns who's revoked in the server's configuration, and whether the rest of it is
// what this role would write now.
func (k *Keeper) serverConfig() (revoked []string, current bool, err error) {
	b, err := os.ReadFile(filepath.Join(k.cfg.Dir, serverFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("keeper: %w", err)
	}
	current = strings.Contains(string(b), fmt.Sprintf("dir: %q", k.cfg.ResolverDir))
	for _, account := range k.cfg.Keys.Describe(nil, nil) {
		have := accountIn(string(b), account.ID)
		if have == nil {
			current = false
			continue
		}
		for nkey := range have.Revocations {
			if nkeys.IsValidPublicUserKey(nkey) {
				revoked = append(revoked, nkey)
			}
		}
		have.Revocations = nil
		same, err := k.same(have, account)
		if err != nil {
			return nil, false, err
		}
		current = current && same
	}
	slices.Sort(revoked)
	return slices.Compact(revoked), current, nil
}

// same reports whether this role would write the same account.
func (k *Keeper) same(have *jwt.AccountClaims, account natsauth.Account) (bool, error) {
	token, err := k.cfg.Keys.Operator.AccountJWT(account)
	if err != nil {
		return false, err
	}
	want, err := jwt.DecodeAccountClaims(token)
	if err != nil {
		return false, fmt.Errorf("keeper: %w", err)
	}
	was, err := json.Marshal(have.Account)
	if err != nil {
		return false, fmt.Errorf("keeper: %w", err)
	}
	is, err := json.Marshal(want.Account)
	if err != nil {
		return false, fmt.Errorf("keeper: %w", err)
	}
	return have.Issuer == want.Issuer && string(was) == string(is), nil
}

// renewCreds puts a new JWT into each credentials file that needs one. The nkey in it stays
// the same, because it's part of the inbox that a running process already uses.
func (k *Keeper) renewCreds() error {
	var problems []error
	for process, services := range k.cfg.Processes {
		problems = append(problems, k.renew(process, services))
	}
	return errors.Join(problems...)
}

func (k *Keeper) renew(process string, services []string) error {
	path := filepath.Join(k.cfg.Dir, credsDir, process+".creds")
	var user nkeys.KeyPair
	old, err := os.ReadFile(path) //nolint:gosec // the administrator chose the directory
	switch {
	case errors.Is(err, fs.ErrNotExist):
		user, err = nkeys.CreateUser()
	case err == nil:
		if user, err = jwt.ParseDecoratedUserNKey(old); err != nil {
			err = errors.New("there's no nkey in it. If it can't be repaired, delete it")
		}
	}
	if err != nil {
		return fmt.Errorf("keeper: %s: %w", path, err)
	}
	defer user.Wipe()
	nkey, err := user.PublicKey()
	if err != nil {
		return fmt.Errorf("keeper: %s: %w", path, err)
	}
	grant, err := permissions.Service(nkey, services...)
	if err != nil {
		return err
	}
	if k.isFresh(old, nkey, grant) {
		return nil
	}
	token, err := k.issuer.Issue("panoptes "+process, nkey, grant)
	if err != nil {
		return err
	}
	seed, err := user.Seed()
	if err != nil {
		return fmt.Errorf("keeper: %s: %w", path, err)
	}
	creds, err := jwt.FormatUserConfig(token, seed)
	if err != nil {
		return fmt.Errorf("keeper: %s: %w", path, err)
	}
	if err := writeFile(path, string(creds), 0o600); err != nil {
		return err
	}
	k.cfg.Log.Info("renewed the credentials of a process", "process", process, "services", services)
	return nil
}

// isFresh reports whether a credentials file will do for now.
func (k *Keeper) isFresh(creds []byte, nkey string, grant permissions.Grant) bool {
	token, err := jwt.ParseDecoratedJWT(creds)
	if err != nil {
		return false
	}
	claims, err := jwt.DecodeUserClaims(token)
	return err == nil &&
		claims.Subject == nkey &&
		claims.Issuer == k.issuer.PublicKey() &&
		claims.IssuerAccount == k.cfg.Keys.Central &&
		time.Until(time.Unix(claims.Expires, 0)) > natsauth.UserTTL-natsauth.RenewAfter &&
		reflect.DeepEqual(claims.UserPermissionLimits, grant.UserPermissionLimits)
}
