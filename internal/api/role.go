package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/nats-io/nkeys"
	"golang.org/x/sync/errgroup"

	"github.com/melonsmasher/panoptes/internal/api/signon"
	"github.com/melonsmasher/panoptes/internal/blob"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/nps"
	"github.com/melonsmasher/panoptes/internal/ingest/wifi"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
	storedqueries "github.com/melonsmasher/panoptes/internal/query/stored"
	"github.com/melonsmasher/panoptes/internal/roles"
)

// Role is the api as a central service. It reads the settings that opensearch.FromSettings
// lists, and
//
//	PANOPTES_API_ADDR            where to listen (default :8080)
//	PANOPTES_API_TLS_CERT        the certificate to answer with, in PEM
//	PANOPTES_API_TLS_KEY         its key. Without the two, it speaks plain HTTP, for a proxy in
//	                             front of it that has a certificate. Browsers only keep people
//	                             signed in over HTTPS, except on localhost.
//	PANOPTES_API_PROXIES         the networks of the proxies in front of it, separated by commas, such as
//	                             192.0.2.0/24. Only for their connections, X-Forwarded-For says who it is.
//	                             Without it, that header is ignored.
//	PANOPTES_WEB_DIR             the web UI's files. Without it, there's only the API.
//	PANOPTES_SETUP_CODE          what it takes to set up a new installation. Without it, the
//	                             log has one that's new with every start.
//	PANOPTES_SEARCH_WINDOW_DAYS  searches leave out devices that nobody has seen for this long,
//	                             unless they ask for them (default 30)
//	PANOPTES_EXPORT_DEVICES      how many devices an export has at most (default 50000)
//	PANOPTES_TRENDS_KEPT_DAYS    the same as the role trends has (default 732)
//	PANOPTES_WAITING_AFTER       how long an address behind a router waits for that router to say who
//	                             it is before it's listed as waiting (default 15m)
//	PANOPTES_LOOKUP_LOG_DAYS     how long to remember what was looked up (default 90)
//	PANOPTES_CURVE_KEY           the key that the eyes' configs are sealed with, the same as the
//	                             role enrollment's. Without it, ranges and exclusions of eyes
//	                             that have enrolled can't be changed.
//	PANOPTES_ENROLL_CA           the certificate of the authority that eyes trust, in PEM, the
//	                             same as the role enrollment's. Without it, there are no tokens
//	                             for new eyes.
//	PANOPTES_ENROLL_URL          where eyes enroll, such as https://panoptes.example:8444, to
//	                             show to whoever sets one up
//	PANOPTES_EYE_NATS_URLS       where eyes and workers find NATS, separated by commas, the same as the role
//	                             enrollment's. For a worker's firewall guard, to show to whoever sets it up
//	PANOPTES_SECRETS_KEY         the key for the secrets of notification channels and for the SNMP
//	                             credentials of switches, the same as the role notifier's. Without
//	                             it, channels can't have any, and no switch can be read.
//	PANOPTES_BLOB_DIR            where the role results keeps screenshots. Without it, there are none.
//	PANOPTES_LOGOS_DIR           a folder with logos for makers and systems, which are shown in place of Panoptes'
//	                             own symbols. It's read once. Without it, there are none.
//
// With these, people can also sign in through a provider of single sign-on, with OpenID Connect. The first
// three go together:
//
//	PANOPTES_OIDC_ISSUER         the provider's address, exactly as it says it itself, such as
//	                             https://login.example.com/realms/acme
//	PANOPTES_OIDC_CLIENT_ID      what Panoptes is called there
//	PANOPTES_OIDC_CLIENT_SECRET  and its secret
//	PANOPTES_OIDC_NAME           what people call the provider, for the button (default: its host)
//	PANOPTES_OIDC_HOSTS          other hosts that it has addresses on, separated by commas. The log says
//	                             which one is missing.
//	PANOPTES_PUBLIC_URL          where people open the web UI. They come back to /api/v1/sign-on/return
//	                             there, which the provider has to know.
//
// The connections go through the notifier's guard, so its settings PANOPTES_NOTIFIER_DENY,
// PANOPTES_NOTIFIER_ALLOW and PANOPTES_NOTIFIER_CA apply too.
//
// It also needs NATS, to hear from the eyes and to send them commands.
//
// People who are signed in can see which version it is, and administrators its commit, if that's known.
func Role(version, revision string) roles.Role {
	return roles.Role{
		Name:    "api",
		Summary: "serves the web UI, its API and the lookup API",
		Setup:   func(env *roles.Env) (roles.RunFunc, error) { return setup(env, version, revision) },
	}
}

func setup(env *roles.Env, version, revision string) (roles.RunFunc, error) {
	s := env.Settings
	addr := s.String("API_ADDR", ":8080")
	certPEM, keyPEM := s.String("API_TLS_CERT", ""), s.String("API_TLS_KEY", "")
	web := s.String("WEB_DIR", "")
	cfg := Config{ReadsGear: s.On("GEAR_READS_ITSELF"), FirstLooks: s.Int("GEAR_FIRST_LOOKS", defaultFirstLooks), Version: version, Revision: revision, SetupCode: s.String("SETUP_CODE", ""), WindowDays: s.Int("SEARCH_WINDOW_DAYS", 30), ExportLimit: s.Int("EXPORT_DEVICES", defaultExportLimit), TrendsKeptDays: s.Int("TRENDS_KEPT_DAYS", defaultTrendsKept), VNCPictures: s.On("VNC_PICTURES"), CameraPictures: s.On("CAMERA_PICTURES"), Log: env.Log}
	caPEM := s.String("ENROLL_CA", "")
	cfg.EnrollURL = s.String("ENROLL_URL", "")
	cfg.EyeNATSURLs = strings.FieldsFunc(s.String("EYE_NATS_URLS", ""), func(r rune) bool { return r == ',' || r == ' ' })
	cfg.WaitingAfter = s.Duration("WAITING_AFTER", defaultWaitingAfter)
	keep := time.Duration(s.Int("LOOKUP_LOG_DAYS", 90)) * 24 * time.Hour

	var problems []error
	var err error
	if cfg.Pool, err = env.DB(); err != nil {
		problems = append(problems, err)
	}
	if cfg.NATS, err = env.NATS(); err != nil {
		problems = append(problems, err)
	}
	if cfg.Configs, err = configsFromSettings(s); err != nil {
		problems = append(problems, err)
	}
	if cfg.Proxies, err = proxiesFromSettings(s); err != nil {
		problems = append(problems, err)
	}
	if caPEM != "" {
		if cfg.CA, err = parseCertificate(caPEM); err != nil {
			problems = append(problems, fmt.Errorf("%sENROLL_CA: %w", roles.EnvPrefix, err))
		}
	}
	if cfg.Secrets, err = secrets.FromSettings(s); err != nil {
		problems = append(problems, err)
	}
	if cfg.Search, err = opensearch.FromSettings(s); err != nil {
		problems = append(problems, err)
	}
	if cfg.Outbound, err = outbound.FromSettings(s); err != nil {
		problems = append(problems, err)
	}
	cfg.ReturnURL, _ = returnFromSettings(s) // whoever needs it says what's missing
	if cfg.SignOn, cfg.SignOnName, err = signOnFromSettings(s); err != nil {
		problems = append(problems, err)
	}
	if web != "" {
		cfg.Web = os.DirFS(web)
	}
	cfg.Deletions = s.String("DELETIONS_DIR", "")
	if dir := s.String(blob.Setting, ""); dir != "" {
		if cfg.Blobs, err = blob.NewDisk(dir, 0); err != nil {
			problems = append(problems, err)
		}
	}
	if dir := s.String("LOGOS_DIR", ""); dir != "" {
		if cfg.Logos, err = readLogos(dir, env.Log); err != nil {
			env.Log.Warn("the folder with the logos can't be read, so there are none", "error", err)
		} else if n := len(cfg.Logos.names); n > 0 {
			env.Log.Info("read the logos", "logos", n)
		}
	}
	var tlsConfig *tls.Config
	switch {
	case certPEM != "" && keyPEM != "":
		cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
		if err != nil {
			problems = append(problems, fmt.Errorf("%sAPI_TLS_CERT and API_TLS_KEY: %w", roles.EnvPrefix, err))
		}
		cfg.Certificate = cert.Leaf
		tlsConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}
	case certPEM != "" || keyPEM != "":
		problems = append(problems, errors.New(roles.EnvPrefix+"API_TLS_CERT and "+roles.EnvPrefix+"API_TLS_KEY go together"))
	}
	if keep < 7*24*time.Hour {
		problems = append(problems, errors.New(roles.EnvPrefix+"LOOKUP_LOG_DAYS must be at least 7"))
	}
	if len(problems) > 0 {
		return nil, errors.Join(problems...)
	}
	js, err := jetstream.New(cfg.NATS)
	if err != nil {
		return nil, err
	}
	cfg.Consumers = &server.Consumers{JS: js, Pool: cfg.Pool, Log: env.Log}
	srv, err := New(cfg)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, "tcp", addr)
		if err != nil {
			return err
		}
		env.Log.InfoContext(ctx, "the api is listening", "addr", ln.Addr().String(), "tls", tlsConfig != nil, "web", web != "", "search", cfg.Search != nil)
		if len(srv.cfg.Proxies) > 0 {
			env.Log.InfoContext(ctx, "these proxies say who their requests are from", "proxies", fmt.Sprint(srv.cfg.Proxies))
		}
		if p := srv.cfg.SignOn; p != nil {
			env.Log.InfoContext(ctx, "people can sign in through a provider", "issuer", p.Issuer(), "return_address", p.ReturnURL())
		}
		if tlsConfig != nil {
			ln = tls.NewListener(ln, tlsConfig)
		} else if !isLocal(ln.Addr()) {
			env.Log.WarnContext(ctx, "without a certificate, signing in only works through a proxy that has one")
		}
		group, ctx := errgroup.WithContext(ctx)
		group.Go(func() error { return srv.Serve(ctx, ln) })
		group.Go(func() error { srv.upkeep(ctx, keep); return nil })
		group.Go(func() error { srv.maintainNetworkSignIns(ctx); return nil })
		group.Go(func() error { srv.workOutWhose(ctx); return nil })
		group.Go(func() error { srv.watchSignIns(ctx); return nil })
		group.Go(func() error { srv.watchDirectories(ctx); return nil })
		group.Go(func() error { srv.watchDirectoryComputers(ctx); return nil })
		group.Go(func() error { srv.watchComputerPlaces(ctx); return nil })
		group.Go(func() error { srv.keepGivingSites(ctx); return nil })
		group.Go(func() error { return newHeartbeats(srv).run(ctx, cfg.NATS) })
		if configs := srv.cfg.Configs; configs != nil {
			// The role enrollment can't give an eye a whole config, so this does, once the eye has
			// enrolled. It also makes what the eye reads its configs through.
			finisher := &server.Finisher{Configs: *configs, Pool: cfg.Pool, Log: env.Log, Consumers: cfg.Consumers}
			group.Go(func() error { finisher.Run(ctx); return nil })
			group.Go(func() error { srv.keepTending(ctx); return nil })
			group.Go(func() error { srv.checkSilentGear(ctx); return nil })
			group.Go(func() error { return cfg.Consumers.Run(ctx) })
		}
		defer srv.unfinished.Wait()
		return group.Wait()
	}, nil
}

// signOnTimeout is how long the provider of single sign-on has for an answer.
const signOnTimeout = 10 * time.Second

// returnFromSettings returns where providers of single sign-on send people back to.
func returnFromSettings(s *roles.Settings) (string, error) {
	public, err := url.Parse(s.String("PUBLIC_URL", ""))
	if err != nil || public.Scheme != "https" || public.Host == "" || public.RawQuery != "" || public.Fragment != "" {
		return "", errors.New("single sign-on needs " + roles.EnvPrefix + "PUBLIC_URL, which has to be an address such as https://panoptes.example.com")
	}
	public.Path, public.RawPath = strings.TrimRight(public.Path, "/")+strings.TrimPrefix(signOnPattern, "GET "), ""
	return public.String(), nil
}

// signOnFromSettings returns the provider of single sign-on and what people call it, or nil if there's none.
// It doesn't look whether the provider answers: the api starts without it, and passwords work.
func signOnFromSettings(s *roles.Settings) (*signon.Provider, string, error) {
	c := signon.Config{Issuer: s.String("OIDC_ISSUER", ""), ClientID: s.String("OIDC_CLIENT_ID", ""), ClientSecret: strings.TrimSpace(s.String("OIDC_CLIENT_SECRET", "")), Hosts: s.List("OIDC_HOSTS")}
	name := strings.TrimSpace(s.String("OIDC_NAME", ""))
	if c.Issuer == "" && c.ClientID == "" && c.ClientSecret == "" {
		return nil, "", nil
	}
	if c.Issuer == "" || c.ClientID == "" || c.ClientSecret == "" {
		return nil, "", errors.New(roles.EnvPrefix + "OIDC_ISSUER, " + roles.EnvPrefix + "OIDC_CLIENT_ID and " + roles.EnvPrefix + "OIDC_CLIENT_SECRET go together")
	}
	if name != "" && !printable(name, 40) {
		return nil, "", errors.New(roles.EnvPrefix + "OIDC_NAME can have up to 40 characters")
	}
	var err error
	if c.ReturnURL, err = returnFromSettings(s); err != nil {
		return nil, "", err
	}
	guard, err := outbound.FromSettings(s)
	if err != nil {
		return nil, "", err
	}
	c.Client = guard.Client(signOnTimeout, false)
	p, err := signon.New(c)
	if err != nil {
		return nil, "", fmt.Errorf("%sOIDC_ISSUER and those that go with it: %w", roles.EnvPrefix, err)
	}
	return p, name, nil
}

// configsFromSettings returns what writes the eyes' configs, or nil if there's no key for that.
func configsFromSettings(s *roles.Settings) (*server.Configs, error) {
	seed := strings.TrimSpace(s.String("CURVE_KEY", ""))
	if seed == "" {
		return nil, nil //nolint:nilnil // see above
	}
	key, err := nkeys.FromCurveSeed([]byte(seed))
	if err != nil {
		return nil, errors.New(roles.EnvPrefix + "CURVE_KEY isn't the seed of a curve key")
	}
	return &server.Configs{Key: key}, nil
}

// parseCertificate reads the first certificate of a PEM file.
func parseCertificate(text string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(text))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("there's no PEM certificate in it")
	}
	return x509.ParseCertificate(block.Bytes)
}

func isLocal(addr net.Addr) bool {
	a, ok := addr.(*net.TCPAddr)
	return ok && a.IP.IsLoopback()
}

// upkeep does what has to be done now and then.
func (s *Server) upkeep(ctx context.Context, keepLookups time.Duration) {
	s.reseal(ctx)
	announced := false
	for {
		pause := 24 * time.Hour
		if !announced {
			err := s.AnnounceSetup(ctx)
			if announced = err == nil; !announced && ctx.Err() == nil {
				s.log.WarnContext(ctx, "couldn't tell whether the installation needs to be set up", "error", err)
				pause = time.Minute
			}
		}
		// The migrations have done that. This is for what an older version stored while it was still running.
		if n, err := storedqueries.Update(ctx, s.pool); err != nil && ctx.Err() == nil {
			s.log.WarnContext(ctx, "couldn't write stored queries in today's words", "error", err)
			pause = time.Minute
		} else if n > 0 {
			s.log.InfoContext(ctx, "wrote stored queries in today's words", "queries", n)
		}
		if err := s.addSearches(ctx); err != nil && ctx.Err() == nil {
			s.log.WarnContext(ctx, "couldn't add the first saved searches", "error", err)
			pause = time.Minute
		}
		// It works days ahead, and a row without a partition of its own still has a place.
		if err := inventory.MaintainPartitionsOf(ctx, s.pool, "lookup_log", keepLookups); err != nil && ctx.Err() == nil {
			s.log.WarnContext(ctx, "couldn't look after the log of lookups", "error", err)
			pause = min(pause, time.Hour)
		}
		if err := inventory.MaintainPartitionsOf(ctx, s.pool, "script_log", keepScripts); err != nil && ctx.Err() == nil {
			s.log.WarnContext(ctx, "couldn't look after the log of what scripts ask", "error", err)
			pause = min(pause, time.Hour)
		}
		if err := s.forgetTrips(ctx); err != nil && ctx.Err() == nil {
			s.log.WarnContext(ctx, "couldn't remove what's left of single sign-on", "error", err)
			pause = min(pause, time.Hour)
		}
		if err := inventory.MaintainPartitionsOf(ctx, s.pool, "audit_log", "2 years"); err != nil && ctx.Err() == nil {
			s.log.WarnContext(ctx, "couldn't look after the log of changes", "error", err)
			pause = min(pause, time.Hour)
		}
		t := time.NewTimer(pause)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// A server may be offline while its records wait for the inventory to catch up. What sign-ins and switches say together about the
// Wi-Fi of a VLAN is worked out right after that.
func (s *Server) maintainNetworkSignIns(ctx context.Context) {
	for {
		if err := nps.Maintain(ctx, s.pool, s.now()); err != nil && ctx.Err() == nil {
			s.log.WarnContext(ctx, "couldn’t update network sign-ins", "error", err)
		}
		if err := s.learnWifi(ctx); err != nil && ctx.Err() == nil {
			s.log.WarnContext(ctx, "couldn't work out which Wi-Fi is in which VLAN", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-s.wifi:
		case <-time.After(10 * time.Minute):
		}
	}
}

// wifiSoon has the devices indexed again right away that have another name of a Wi-Fi now, instead of within 10 minutes.
func (s *Server) wifiSoon() {
	select {
	case s.wifi <- struct{}{}:
	default: // it's about to happen already
	}
}

func (s *Server) learnWifi(ctx context.Context) error {
	rows, _ := s.pool.Query(ctx, `SELECT org_id FROM organizations ORDER BY org_id`)
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[identity.OrgID])
	if err != nil {
		return err
	}
	var errs []error
	for _, org := range orgs {
		c, err := wifi.Run(ctx, s.pool, org, s.now())
		if err != nil { // the others have theirs all the same
			errs = append(errs, fmt.Errorf("%s: %w", org, err))
		}
		if c.VLANs > 0 {
			s.log.InfoContext(ctx, "the Wi-Fi of some VLANs is called something else now", "org", org, "vlans", c.VLANs)
		}
	}
	return errors.Join(errs...)
}
