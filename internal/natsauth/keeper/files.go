// Package keeper is the role nats-auth. It looks after the keys of the message bus, and is
// the only one that holds the operator's.
//
//   - It creates the keys on the first start.
//   - It writes the part of the NATS server's configuration that says who's in charge.
//   - It tells the server who has been revoked, and which signing keys are good.
//   - It keeps a fresh JWT in the credentials file of each central service.
//
// Eyes and workers get their JWTs from the enrollment endpoint instead, which needs nothing
// but the signing keys of those two.
package keeper

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"

	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
)

// The files in the directory, in one subdirectory for each reader. Each reader can then be
// given its own and no more.
const (
	// For this role alone.
	operatorFile = "keeper/operator.seed"
	systemFile   = "keeper/system.seed"
	serviceFile  = "keeper/service.keys"
	centralFile  = "keeper/account"
	// For the enrollment endpoint, which signs the JWTs of eyes and workers. The first says which
	// accounts those are in.
	accountsFile = "issuer/account"
	eyeFile      = "issuer/eye.keys"
	workerFile   = "issuer/worker.keys"
	// The public half of the key below. It tells eyes with this whose configs to take.
	curvePublicFile = "issuer/curve.pub"
	// For the api, which seals the configs of eyes with this. Nobody else needs it, and least of all
	// the enrollment endpoint, which hosts talk to before they've proven who they are.
	curveFile = "api/curve.seed"
	// Where that was when the endpoint had it too.
	oldCurveFile = "issuer/curve.seed"
	// For the NATS server.
	serverFile = "server/auth.conf"
	// For the central services: services/<process>.creds.
	credsDir = "services"
)

// Keys are what the role works with.
type Keys struct {
	Operator *natsauth.Operator
	natsauth.Accounts
	Eyes    natsauth.Keyring
	Workers natsauth.Keyring
	// Services has to have a seed first. For the other two, public keys are enough.
	Services natsauth.Keyring
}

// Describe describes the accounts: who may sign for each, with what each key may be used for, and who
// may not log in any more, or needs a newer JWT than the one from before a moment. The keys for eyes and workers are with the enrollment endpoint, so they
// come with templates. The one for services stays with this role.
func (k Keys) Describe(revoked []string, suspended map[string]time.Time) []natsauth.Account {
	central, eyes, workers := permissions.Accounts(k.Accounts)
	forEyes, forWorkers := permissions.EyeTemplate(), permissions.WorkerTemplate()
	for _, group := range []struct {
		account  *natsauth.Account
		kind     natsauth.Kind
		keys     natsauth.Keyring
		template *jwt.UserPermissionLimits
	}{{&central, natsauth.Services, k.Services, nil}, {&eyes, natsauth.Eyes, k.Eyes, &forEyes}, {&workers, natsauth.Workers, k.Workers, &forWorkers}} {
		for _, public := range group.keys.Public() {
			group.account.SigningKeys = append(group.account.SigningKeys, natsauth.SigningKey{Public: public, Kind: group.kind, Template: group.template})
		}
	}
	// Nobody notes down which kind of identity a revoked key was. In the wrong account, it does nothing.
	eyes.Revoked, workers.Revoked = revoked, revoked
	eyes.Suspended, workers.Suspended = suspended, suspended
	return []natsauth.Account{central, eyes, workers}
}

// ReadKeys builds the keys from their texts. The names are operator, system, central, accounts, eye,
// worker and service.
func ReadKeys(read func(name string) (string, error)) (Keys, error) {
	var problems []error
	text := func(name string) string {
		s, err := read(name)
		if err != nil {
			problems = append(problems, err)
		}
		return strings.TrimSpace(s)
	}
	keyring := func(name string) natsauth.Keyring {
		s := text(name)
		if s == "" {
			problems = append(problems, fmt.Errorf("the %s keys are missing", name))
			return natsauth.Keyring{}
		}
		ring, err := natsauth.ParseKeyring(s)
		if err != nil {
			problems = append(problems, fmt.Errorf("the %s keys: %w", name, err))
		}
		return ring
	}
	k := Keys{Eyes: keyring("eye"), Workers: keyring("worker"), Services: keyring("service")}
	operator, system, accounts := text("operator"), text("system"), text("accounts")
	k.Central = text("central")
	for kind, account := range map[natsauth.Kind]*string{natsauth.Eyes: &k.Accounts.Eyes, natsauth.Workers: &k.Accounts.Workers} {
		var err error
		if *account, err = natsauth.ParseAccount(accounts, kind); err != nil {
			problems = append(problems, err)
		}
	}
	if err := errors.Join(problems...); err != nil {
		return Keys{}, err
	}
	var err error
	k.Operator, err = natsauth.NewOperator(operator, system)
	return k, err
}

var keyFiles = map[string]string{
	"operator": operatorFile, "system": systemFile, "central": centralFile, "accounts": accountsFile,
	"eye": eyeFile, "worker": workerFile, "service": serviceFile, "curve": curveFile,
}

// OpenKeys reads the keys from the directory. If it has none at all, it creates them, and
// created is true. If only some are there, it fails: making new ones would lock out
// everyone who relies on the old. It also creates the api's curve key, which this role has no
// use for itself.
func OpenKeys(dir string) (k Keys, created bool, err error) {
	if err := errors.Join(moveCurve(dir), splitAccount(dir)); err != nil {
		return Keys{}, false, err
	}
	var missing []string
	for name, file := range keyFiles {
		if _, err := os.Stat(filepath.Join(dir, file)); errors.Is(err, fs.ErrNotExist) {
			missing = append(missing, name)
		} else if err != nil {
			return Keys{}, false, fmt.Errorf("keeper: %w", err)
		}
	}
	switch len(missing) {
	case 0:
	case len(keyFiles):
		if err := createKeys(dir); err != nil {
			return Keys{}, false, err
		}
		created = true
	default:
		return Keys{}, false, fmt.Errorf("keeper: %s has some of its keys, but not these: %s. Restore them from a backup, or delete the rest if nothing uses them yet",
			dir, strings.Join(missing, ", "))
	}
	k, err = ReadKeys(func(name string) (string, error) {
		b, err := os.ReadFile(filepath.Join(dir, keyFiles[name])) //nolint:gosec // the administrator chose it
		return string(b), err
	})
	if err != nil {
		return Keys{}, false, fmt.Errorf("keeper: %w", err)
	}
	seed, err := os.ReadFile(filepath.Join(dir, curveFile)) //nolint:gosec // the administrator chose the directory
	if err != nil {
		return Keys{}, false, fmt.Errorf("keeper: %w", err)
	}
	public, err := curvePublic(string(seed))
	if err != nil {
		return Keys{}, false, err
	}
	return k, created, keep(dir, curvePublicFile, public+"\n")
}

// moveCurve takes the api's key away from the enrollment endpoint, in a directory from before it
// was only the api's. What the api had was a copy.
func moveCurve(dir string) error {
	old := filepath.Join(dir, oldCurveFile)
	seed, err := os.ReadFile(old) //nolint:gosec // the administrator chose the directory
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("keeper: %w", err)
	}
	if err := keep(dir, curveFile, string(seed)); err != nil {
		return err
	}
	if err := os.Remove(old); err != nil {
		return fmt.Errorf("keeper: %w", err)
	}
	return nil
}

// splitAccount moves eyes and workers into accounts of their own, in a directory from when everybody was
// in one. That one is the central services' from then on, because it has the streams. Eyes and workers
// keep their nkeys, and get new JWTs by themselves: the old ones are for an account that doesn't
// take them any more.
func splitAccount(dir string) error {
	b, err := os.ReadFile(filepath.Join(dir, accountsFile)) //nolint:gosec // the administrator chose the directory
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("keeper: %w", err)
	}
	only := strings.TrimSpace(string(b))
	if !nkeys.IsValidPublicAccountKey(only) {
		return nil // it has been split, or OpenKeys says what's wrong with it
	}
	accounts, err := outerAccounts()
	if err != nil {
		return err
	}
	// In this order, so that it can be cut short at any point.
	return errors.Join(keep(dir, centralFile, only+"\n"), keep(dir, accountsFile, accounts))
}

// outerAccounts makes the accounts for eyes and workers. Their seeds are thrown away, because nothing is
// ever signed with them.
func outerAccounts() (string, error) {
	var ids [2]string
	for i := range ids {
		key, err := nkeys.CreateAccount()
		if err != nil {
			return "", fmt.Errorf("keeper: %w", err)
		}
		if ids[i], err = key.PublicKey(); err != nil {
			return "", fmt.Errorf("keeper: %w", err)
		}
	}
	return natsauth.Accounts{Eyes: ids[0], Workers: ids[1]}.Text(), nil
}

// accountIn finds an account in the server's configuration.
func accountIn(config, id string) *jwt.AccountClaims {
	for word := range strings.FieldsSeq(config) {
		if claims, err := jwt.DecodeAccountClaims(strings.Trim(word, `"`)); err == nil && claims.Subject == id {
			return claims
		}
	}
	return nil
}

func curvePublic(seed string) (string, error) {
	errBad := errors.New("keeper: the api's curve key isn't one") // and nothing about what it is
	key, err := nkeys.FromCurveSeed([]byte(strings.TrimSpace(seed)))
	if err != nil {
		return "", errBad
	}
	public, err := key.PublicKey()
	if err != nil {
		return "", errBad
	}
	return public, nil
}

// keep writes a file that's made from another one, unless it's up to date.
func keep(dir, name, content string) error {
	path := filepath.Join(dir, name)
	if have, err := os.ReadFile(path); err == nil && string(have) == content { //nolint:gosec // the administrator chose the directory
		return nil
	}
	return writeFile(path, content, 0o600)
}

func createKeys(dir string) error {
	files := map[string]string{}
	for name, create := range map[string]func() (nkeys.KeyPair, error){
		"operator": nkeys.CreateOperator, "system": nkeys.CreateAccount, "central": nkeys.CreateAccount,
		"eye": nkeys.CreateAccount, "worker": nkeys.CreateAccount, "service": nkeys.CreateAccount,
		"curve": nkeys.CreateCurveKeys,
	} {
		key, err := create()
		if err != nil {
			return fmt.Errorf("keeper: %w", err)
		}
		value, err := key.Seed()
		if name == "central" {
			// Its seed is thrown away, because nothing is ever signed with it.
			var public string
			public, err = key.PublicKey()
			value = []byte(public)
		}
		if err != nil {
			return fmt.Errorf("keeper: %w", err)
		}
		files[name] = string(value) + "\n"
	}
	accounts, err := outerAccounts()
	if err != nil {
		return err
	}
	files["accounts"] = accounts
	// The operator's last. If this is cut short, the next start finds some keys and not
	// others, and says so.
	for _, name := range []string{"system", "central", "accounts", "eye", "worker", "service", "curve", "operator"} {
		if err := writeFile(filepath.Join(dir, keyFiles[name]), files[name], 0o600); err != nil {
			return err
		}
	}
	return nil
}

// writeFile replaces a file in one step, so that nobody ever reads half of it.
func writeFile(path, content string, mode fs.FileMode) (err error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // the files have their own modes
		return fmt.Errorf("keeper: %w", err)
	}
	f, err := os.CreateTemp(dir, ".new-*")
	if err != nil {
		return fmt.Errorf("keeper: %w", err)
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			err = fmt.Errorf("keeper: writing %s: %w", path, err)
		}
	}()
	if _, err := f.WriteString(content); err != nil {
		return err
	}
	if err := f.Chmod(mode); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
