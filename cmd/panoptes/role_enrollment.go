package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"strings"

	"github.com/nats-io/nkeys"

	"github.com/melonsmasher/panoptes/internal/blob"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/roles"
)

// This role is the endpoint that eyes enroll at and renew their JWTs from. It's on its own
// listener, away from the user interface. Hosts talk to it before they've proven who they are, so
// it should be a process of its own, and it gets little that's worth taking: no way to write a
// config, no key to secrets, no connection to the message bus, and a login for the database that
// can only do what enrolling and renewing take.
//
// Its settings:
//
//	ENROLL_ADDR      where to listen (default :8443)
//	ENROLL_TLS_CERT  the endpoint's certificate, in PEM, for every name that eyes use for it
//	ENROLL_TLS_KEY   its key
//	ENROLL_CA        the certificate of the authority that signed both this certificate and
//	                 the NATS server's. Eyes trust this one and no other.
//	EYE_NATS_URLS    where eyes find NATS, such as tls://192.0.2.10:4222
//	NATS_ACCOUNT     the application account's public key
//	NATS_EYE_KEYS    the keys that sign the eyes' JWTs
//	NATS_WORKER_KEYS the keys that sign the workers' JWTs. Without them no worker can enroll.
//	CURVE_KEY        the public half of the api's curve key, which eyes check their configs with.
//	                 The seed works too, but this process has no use for it.
//	UPLOAD_DIR       a directory for the screenshots that workers upload, until the role results
//	                 takes them away. Without it, there are none.
//	ENRICH_ROUTED_RATE  how many connections a second all workers of an address space start
//	                 together that go through routers (default 30). Each takes up an entry in a
//	                 router's table for minutes.
//	DB_URL           the database, as the login in the ENROLLMENT_DB_URL that migrate got
//
// The role nats-auth creates the last four keys, in issuer/ of its directory.
func init() {
	registry.Register(roles.Role{
		Name:    "enrollment",
		Summary: "lets eyes and workers enroll, and renews their access to the message bus",
		OptIn:   true, // until every installation has a certificate for it
		Setup:   setupEnrollment,
	})
	addCommand(command{
		name: server.AddWorkerCommand,
		summary: "Add a worker, which finds out what runs on devices, and show the command that\n" +
			"enrolls it. If there's one with that name, it gets a new token. Run it with the\n" +
			"settings of the web UI's process.\n" +
			"  --name <name>    what to call it (default worker)\n" +
			"  --space <name>   an address space that it's for; can be repeated (default all)",
		setup: func(flags *flag.FlagSet) func(context.Context, console) error {
			r := server.AddWorkerRequest{}
			flags.StringVar(&r.Name, "name", "worker", "what to call the worker")
			flags.Func("space", "an address space that it's for", func(s string) error { r.Spaces = append(r.Spaces, s); return nil })
			return func(ctx context.Context, c console) error { return server.AddWorker(ctx, c.settings, r, c.out) }
		},
	})
}

func setupEnrollment(env *roles.Env) (roles.RunFunc, error) {
	s := env.Settings
	addr := s.String("ENROLL_ADDR", ":8443")
	certPEM, keyPEM, caPEM := s.Required("ENROLL_TLS_CERT"), s.Required("ENROLL_TLS_KEY"), s.Required("ENROLL_CA")
	urls := s.List("EYE_NATS_URLS")
	if err := server.CheckNATSURLs(urls); err != nil {
		return nil, fmt.Errorf("%sEYE_NATS_URLS: %w", roles.EnvPrefix, err)
	}
	accounts, eyeKeys, curveKey := s.Required("NATS_ACCOUNT"), s.Required("NATS_EYE_KEYS"), strings.TrimSpace(s.Required("CURVE_KEY"))
	pool, err := env.DB()
	if err != nil {
		return nil, err
	}

	cert, _, err := server.Certificate(certPEM, keyPEM, caPEM)
	if err != nil {
		return nil, err
	}
	ring, err := natsauth.ParseKeyring(eyeKeys)
	if err != nil {
		return nil, fmt.Errorf("%sNATS_EYE_KEYS: %w", roles.EnvPrefix, err)
	}
	account, err := natsauth.ParseAccount(accounts, natsauth.Eyes)
	if err != nil {
		return nil, fmt.Errorf("%sNATS_ACCOUNT: %w", roles.EnvPrefix, err)
	}
	issuer, err := natsauth.NewIssuer(account, ring)
	if err != nil {
		return nil, err
	}
	var workerIssuer *natsauth.Issuer
	if keys := s.String("NATS_WORKER_KEYS", ""); keys != "" {
		ring, err := natsauth.ParseKeyring(keys)
		if err != nil {
			return nil, fmt.Errorf("%sNATS_WORKER_KEYS: %w", roles.EnvPrefix, err)
		}
		if account, err = natsauth.ParseAccount(accounts, natsauth.Workers); err != nil {
			return nil, fmt.Errorf("%sNATS_ACCOUNT: %w", roles.EnvPrefix, err)
		}
		if workerIssuer, err = natsauth.NewIssuer(account, ring); err != nil {
			return nil, err
		}
		workerIssuer.TTL = server.WorkerTTL
	}
	if !enroll.ValidCurveKey(curveKey) {
		pair, err := nkeys.FromCurveSeed([]byte(curveKey))
		if err != nil {
			return nil, errors.New(roles.EnvPrefix + "CURVE_KEY is neither a public curve key nor the seed of one")
		}
		if curveKey, err = pair.PublicKey(); err != nil {
			return nil, err
		}
		env.Log.Warn("this process has the seed that configs are sealed with, and only needs the public key", "setting", roles.EnvPrefix+"CURVE_KEY")
	}
	var inbox blob.Store
	if dir := s.String(blob.InboxSetting, ""); dir != "" {
		if inbox, err = blob.NewDisk(dir, 0); err != nil {
			return nil, err
		}
	}
	endpoint, err := server.New(server.Config{
		Pool: pool, Issuer: issuer, WorkerIssuer: workerIssuer, APICurveKey: curveKey, NATSURLs: urls,
		Inbox:       inbox,
		NonceSecret: []byte(eyeKeys), // every instance has them, and nobody else but nats-auth
		Routed:      s.Int("ENRICH_ROUTED_RATE", 0),
		Log:         env.Log,
	})
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, "tcp", addr)
		if err != nil {
			return err
		}
		env.Log.InfoContext(ctx, "the enrollment endpoint is listening", "addr", ln.Addr().String())
		return endpoint.Serve(ctx, ln, cert)
	}, nil
}
