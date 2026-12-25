package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/nats-io/nats.go"

	"github.com/melonsmasher/panoptes/internal/natsauth/keeper"
	"github.com/melonsmasher/panoptes/internal/roles"
)

// This role holds the operator's key, so it's meant for a process of its own that nothing
// else can reach. That process also writes the credentials the others start with.
//
// Its settings:
//
//	NATS_AUTH_DIR      a directory of its own, for the keys and what it writes for others
//	NATS_RESOLVER_DIR  where the NATS server keeps accounts, on the server's own data volume
//	                   (default /data/accounts)
//	NATS_PROCESSES     the processes that need credentials, and what each one runs, such as
//	                   "relay=relay,web=api+notifier" (default "panoptes", which runs all)
//	NATS_URL, NATS_CA  the server, as for the other roles
//
// The keys are created in the directory on the first start. To bring them from elsewhere,
// set all of these instead: NATS_OPERATOR_KEY, NATS_SYSTEM_KEY, NATS_CENTRAL_ACCOUNT, NATS_ACCOUNT
// (which has the accounts for eyes and for workers), NATS_EYE_KEYS, NATS_WORKER_KEYS and
// NATS_SERVICE_KEYS.
func init() {
	registry.Register(roles.Role{
		Name:    "nats-auth",
		Summary: "holds the NATS operator's key: issues the services' credentials and revokes identities",
		OptIn:   true,
		Setup:   setupNATSAuth,
	})
}

// natsKeySettings are the settings that keys can come from, by the names keeper has for them.
var natsKeySettings = map[string]string{
	"operator": "NATS_OPERATOR_KEY", "system": "NATS_SYSTEM_KEY", "central": "NATS_CENTRAL_ACCOUNT", "accounts": "NATS_ACCOUNT",
	"eye": "NATS_EYE_KEYS", "worker": "NATS_WORKER_KEYS", "service": "NATS_SERVICE_KEYS",
}

func setupNATSAuth(env *roles.Env) (roles.RunFunc, error) {
	s := env.Settings
	dir := s.Required("NATS_AUTH_DIR")
	url, ca := s.Required("NATS_URL"), s.String("NATS_CA", "")
	resolverDir := s.String("NATS_RESOLVER_DIR", "/data/accounts")
	processes, err := keeper.ParseProcesses(s.String("NATS_PROCESSES", "panoptes"))
	if err != nil {
		return nil, fmt.Errorf("%sNATS_PROCESSES: %w", roles.EnvPrefix, err)
	}
	pool, err := env.DB()
	if err != nil {
		return nil, err
	}
	if dir == "" || url == "" {
		return nil, errors.New("a required setting is missing")
	}

	keys, err := natsKeys(s, dir, func() { env.Log.Info("created the keys of the message bus; back them up", "dir", dir) })
	if err != nil {
		return nil, err
	}
	k, err := keeper.New(keeper.Config{
		Keys: keys, Dir: dir, ResolverDir: resolverDir, Processes: processes,
		Revoked: keeper.RevokedKeys(pool), Suspended: keeper.Suspended(pool), Suspend: keeper.Suspend(pool), Guarding: keeper.Guarding(pool), Log: env.Log,
	})
	if err != nil {
		return nil, err
	}
	opts, err := k.Options()
	if err != nil {
		return nil, err
	}
	if ca != "" {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(ca)) {
			return nil, errors.New(roles.EnvPrefix + "NATS_CA has no PEM certificate in it")
		}
		opts = append(opts, nats.Secure(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}))
	}
	system, err := nats.Connect(url, opts...)
	if err != nil {
		return nil, fmt.Errorf("connecting to NATS: %w", err)
	}
	return func(ctx context.Context) error {
		defer system.Close()
		return k.Run(ctx, system)
	}, nil
}

// natsKeys takes the keys from the settings if any of them is there, and from the directory
// otherwise.
func natsKeys(s *roles.Settings, dir string, created func()) (keeper.Keys, error) {
	for _, setting := range natsKeySettings {
		if s.Source(setting) != nil {
			return keeper.ReadKeys(func(name string) (string, error) { return s.Required(natsKeySettings[name]), nil })
		}
	}
	keys, isNew, err := keeper.OpenKeys(dir)
	if err == nil && isNew {
		created()
	}
	return keys, err
}
