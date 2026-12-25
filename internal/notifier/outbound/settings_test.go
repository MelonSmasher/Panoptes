package outbound

import (
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/roles"
)

func settings(env map[string]string) *roles.Settings {
	return roles.NewSettings(func(name string) (string, bool) { v, ok := env[name]; return v, ok })
}

func TestGuardFromSettings(t *testing.T) {
	t.Parallel()
	g, err := FromSettings(settings(map[string]string{
		"PANOPTES_DB_URL":         "postgres://panoptes:hunter2@198.51.100.2:5432/panoptes?sslmode=prefer",
		"PANOPTES_NATS_URL":       "tls://198.51.100.3:4222,tls://198.51.100.4:4222",
		"PANOPTES_OPENSEARCH_URL": "http://[2001:db8::5]:9200",
		"PANOPTES_NOTIFIER_DENY":  "198.51.100.6, 198.51.100.7",
		"PANOPTES_NOTIFIER_ALLOW": "198.51.100.7:443, 192.0.2.0/24",
	}))
	if err != nil {
		t.Fatal(err)
	}
	for _, blocked := range []string{"198.51.100.2:443", "198.51.100.3:443", "198.51.100.4:443", "[2001:db8::5]:443", "198.51.100.6:443", "198.51.100.7:25"} {
		if conn, err := g.DialContext(t.Context(), "tcp", blocked); err == nil || !strings.Contains(err.Error(), "blocked") {
			if err == nil {
				_ = conn.Close()
			}
			t.Errorf("%s isn't blocked: %v", blocked, err)
		}
	}
	for _, bad := range []map[string]string{{"PANOPTES_NOTIFIER_ALLOW": "mail.example.com"}, {"PANOPTES_NOTIFIER_CA": "nothing"}} {
		if _, err := FromSettings(settings(bad)); err == nil {
			t.Errorf("%v is accepted", bad)
		}
	}
}
