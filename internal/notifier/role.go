package notifier

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/notifier/autotags"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
	"github.com/melonsmasher/panoptes/internal/notifier/matrix"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
	"github.com/melonsmasher/panoptes/internal/notifier/rules"
	"github.com/melonsmasher/panoptes/internal/roles"
)

// Role is the notifier as a central service. It reads the settings for the database and NATS,
// and
//
//	PANOPTES_SECRETS_KEY              the key for the channels' secrets (see internal/db/secrets).
//	                                  Without it, channels can't have any.
//	PANOPTES_PUBLIC_URL               where people find the web UI, such as
//	                                  https://panoptes.example.com, for links in alerts
//	PANOPTES_NOTIFIER_ALLOW           addresses that alerts may go to although they're this host's
//	                                  or one of Panoptes's own services: 192.0.2.10:443, 192.0.2.10
//	                                  or 192.0.2.0/24, separated by commas
//	PANOPTES_NOTIFIER_DENY            more names and addresses of Panoptes's own services. It
//	                                  knows the database, NATS and OpenSearch from their settings.
//	PANOPTES_NOTIFIER_CA              certificates to trust along with the usual ones, in PEM
//	PANOPTES_NOTIFIER_DIGEST_EVERY    how often there's a digest about devices with random MAC
//	                                  addresses (default 24h)
//	PANOPTES_NOTIFIER_BASELINE_QUIET  how long it has to be quiet on a new network before its
//	                                  digest goes out (default 45m)
//	PANOPTES_NOTIFIER_EYE_OFFLINE     how long an eye may be quiet before there's an alert (default
//	                                  10m, at least 2m)
//	PANOPTES_NOTIFIER_STORM_ALERTS    how many alerts of one kind a channel gets within a few
//	                                  minutes before the others are summed up (default 10)
//	PANOPTES_NOTIFIER_STORM_URGENT    the same for address conflicts, unknown DHCP servers, eyes
//	                                  that go offline and SSH host keys that change (default 20)
//	PANOPTES_NOTIFIER_STORM_WINDOW    how long those few minutes are (default 5m)
//	PANOPTES_ALERT_RULES_EVERY        how often the alert rules' searches run (default 2m). They
//	                                  need OpenSearch: opensearch.FromSettings has its settings.
//	PANOPTES_MATRIX_HOMESERVER        the homeserver of the bot that sends to Matrix, such as
//	                                  https://matrix.example.com. Without it, there's no Matrix.
//	PANOPTES_MATRIX_ACCESS_TOKEN      the bot's access token, from signing in with its password.
//	                                  Nobody else may use the device that it belongs to. It's read
//	                                  again whenever the bot connects.
//	PANOPTES_ALERTS_KEPT_DAYS         how long to keep alerts, and what became of them (default 90)
func Role() roles.Role {
	return roles.Role{
		Name:    "notifier",
		Summary: "sends alerts by webhook and e-mail, and to Matrix, Slack and Teams",
		Setup:   setup,
	}
}

func setup(env *roles.Env) (roles.RunFunc, error) {
	s := env.Settings
	cfg := Config{
		PublicURL:     s.String("PUBLIC_URL", ""),
		DigestEvery:   s.Duration("NOTIFIER_DIGEST_EVERY", 0),
		BaselineQuiet: s.Duration("NOTIFIER_BASELINE_QUIET", 0),
		EyeOffline:    s.Duration("NOTIFIER_EYE_OFFLINE", 0),
		StormAlerts:   s.Int("NOTIFIER_STORM_ALERTS", 0),
		StormUrgent:   s.Int("NOTIFIER_STORM_URGENT", 0),
		StormWindow:   s.Duration("NOTIFIER_STORM_WINDOW", 0),
		Kept:          time.Duration(s.Int("ALERTS_KEPT_DAYS", 90)) * 24 * time.Hour,
	}
	var problems []error
	var err error
	if u, err := url.Parse(cfg.PublicURL); cfg.PublicURL != "" && (err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" || u.RawQuery != "" || u.Fragment != "" || u.User != nil) {
		problems = append(problems, errors.New(roles.EnvPrefix+"PUBLIC_URL has to be a URL such as https://panoptes.example.com"))
	}
	if cfg.EyeOffline != 0 && cfg.EyeOffline < MinEyeOffline {
		problems = append(problems, fmt.Errorf("%sNOTIFIER_EYE_OFFLINE has to be at least %s", roles.EnvPrefix, MinEyeOffline))
	}
	if cfg.Keys, err = secrets.FromSettings(s); err != nil {
		problems = append(problems, err)
	}
	guard, err := outbound.FromSettings(s)
	if err != nil {
		problems = append(problems, err)
	}
	every := s.Duration("ALERT_RULES_EVERY", rules.DefaultEvery)
	if every < rules.MinEvery {
		problems = append(problems, fmt.Errorf("%sALERT_RULES_EVERY has to be at least %s", roles.EnvPrefix, rules.MinEvery))
	}
	index, err := opensearch.FromSettings(s) // nil if there's none
	if err != nil {
		problems = append(problems, err)
	}
	pool, err := env.DB()
	problems = append(problems, err)
	nc, err := env.NATS()
	if err := errors.Join(append(problems, err)...); err != nil {
		return nil, err
	}
	if cfg.Keys == nil {
		env.Log.Warn("channels can't have secrets, because " + secretsSetting + " isn't set")
	}
	if cfg.Matrix, err = matrixFrom(s, matrix.Config{
		Pool: pool, Keys: cfg.Keys, Channels: channel.NewStore(pool, cfg.Keys, nil), Guard: guard, Log: env.Log,
	}); err != nil {
		return nil, err
	}
	cfg.Rules = &rules.Runner{Pool: pool, Index: rules.Index{Client: index}, Log: env.Log, Every: every}
	cfg.Tags = &autotags.Runner{Pool: pool, Index: rules.Index{Client: index}, Log: env.Log}
	n, err := New(pool, nc, guard, cfg, env.Log)
	if err != nil {
		return nil, err
	}
	return n.Run, nil
}

// matrixFrom returns the bot that the settings describe, or nil if there's none.
func matrixFrom(s *roles.Settings, cfg matrix.Config) (*matrix.Client, error) {
	cfg.Homeserver, cfg.Token = s.String("MATRIX_HOMESERVER", ""), s.Source("MATRIX_ACCESS_TOKEN")
	switch {
	case cfg.Homeserver == "":
		return nil, nil //nolint:nilnil // see above
	case cfg.Token == nil:
		return nil, errors.New(roles.EnvPrefix + "MATRIX_HOMESERVER needs " + roles.EnvPrefix + "MATRIX_ACCESS_TOKEN to go with it")
	}
	return matrix.New(cfg)
}

// SetUpMatrix runs matrix.SetUp with the same settings that the notifier has.
func SetUpMatrix(ctx context.Context, s *roles.Settings, log *slog.Logger, create bool, in io.Reader, out io.Writer) error {
	dbURL := s.Required("DB_URL")
	cfg := matrix.Config{Homeserver: s.Required("MATRIX_HOMESERVER"), Token: s.Source("MATRIX_ACCESS_TOKEN"), Log: log}
	if cfg.Token == nil {
		s.Required("MATRIX_ACCESS_TOKEN") // this says that it's missing
	}
	keys, keysErr := secrets.FromSettings(s)
	guard, guardErr := outbound.FromSettings(s)
	if err := errors.Join(s.Err(), keysErr, guardErr); err != nil {
		return err
	}
	if err := matrix.CheckHomeserver(cfg.Homeserver); err != nil {
		return fmt.Errorf("%sMATRIX_HOMESERVER: %w", roles.EnvPrefix, err)
	}
	pool, err := db.Open(ctx, db.Config{URL: dbURL, MaxConns: 2, AppName: "panoptes " + matrix.SetUpCommand})
	if err != nil {
		return err
	}
	defer pool.Close()
	cfg.Pool, cfg.Keys, cfg.Guard = pool, keys, guard
	lines := bufio.NewReader(in)
	return matrix.SetUp(ctx, cfg, create, func(question string) (string, error) {
		if _, err := io.WriteString(out, question); err != nil {
			return "", err
		}
		line, err := lines.ReadString('\n')
		if line = strings.TrimSpace(line); line == "" {
			return "", errors.Join(errors.New("there was no answer"), err)
		}
		return line, nil
	}, out)
}
