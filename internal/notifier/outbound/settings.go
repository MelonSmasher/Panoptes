package outbound

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/roles"
)

// FromSettings returns the guard that the settings describe: NOTIFIER_DENY, NOTIFIER_ALLOW and NOTIFIER_CA,
// and the addresses of Panoptes's own services.
func FromSettings(s *roles.Settings) (*Guard, error) {
	cfg := Config{Own: s.List("NOTIFIER_DENY"), CA: s.String("NOTIFIER_CA", "")}
	for _, item := range s.List("NOTIFIER_ALLOW") {
		d, err := ParseDestination(item)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", AllowSetting, err)
		}
		cfg.Allow = append(cfg.Allow, d)
	}
	// None of these errors matters here: whoever uses the setting reports it.
	if c, err := pgx.ParseConfig(s.String("DB_URL", "")); err == nil {
		hosts := []string{c.Host}
		for _, f := range c.Fallbacks {
			hosts = append(hosts, f.Host)
		}
		for _, host := range hosts {
			if !strings.HasPrefix(host, "/") && !slices.Contains(cfg.Own, host) { // a socket has no address
				cfg.Own = append(cfg.Own, host)
			}
		}
	}
	for _, name := range []string{"NATS_URL", "OPENSEARCH_URL"} {
		for _, item := range s.List(name) {
			if u, err := url.Parse(item); err == nil && u.Hostname() != "" {
				cfg.Own = append(cfg.Own, u.Hostname())
			}
		}
	}
	return New(cfg)
}
