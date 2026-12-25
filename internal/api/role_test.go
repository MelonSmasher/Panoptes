package api

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/api/signon"
	"github.com/melonsmasher/panoptes/internal/roles"
)

func TestSignOnFromSettings(t *testing.T) {
	t.Parallel()
	good := map[string]string{
		"PANOPTES_OIDC_ISSUER": "https://login.example.com/realms/acme", "PANOPTES_OIDC_CLIENT_ID": "panoptes", "PANOPTES_OIDC_CLIENT_SECRET": "hunter2\n", "PANOPTES_PUBLIC_URL": "https://panoptes.example.com:8443/",
	}
	from := func(change map[string]string) (*signon.Provider, string, error) {
		return signOnFromSettings(roles.NewSettings(func(name string) (string, bool) {
			if v, ok := change[name]; ok {
				return v, true
			}
			v, ok := good[name]
			return v, ok
		}))
	}
	p, name, err := from(map[string]string{"PANOPTES_OIDC_NAME": "Example Login", "PANOPTES_OIDC_HOSTS": "accounts.example.com, keys.example.com"})
	if err != nil || name != "Example Login" || p.Issuer() != good["PANOPTES_OIDC_ISSUER"] || p.ReturnURL() != "https://panoptes.example.com:8443/api/v1/sign-on/return" {
		t.Errorf("%+v is called %q, %v", p, name, err)
	}
	if p, _, err := from(map[string]string{"PANOPTES_OIDC_ISSUER": "", "PANOPTES_OIDC_CLIENT_ID": "", "PANOPTES_OIDC_CLIENT_SECRET": "", "PANOPTES_PUBLIC_URL": ""}); p != nil || err != nil {
		t.Errorf("without any settings: %v, %v", p, err)
	}
	for what, tt := range map[string]struct {
		change map[string]string
		says   string
	}{
		"no public address":        {map[string]string{"PANOPTES_PUBLIC_URL": ""}, "PANOPTES_PUBLIC_URL"},
		"one that isn't encrypted": {map[string]string{"PANOPTES_PUBLIC_URL": "http://panoptes.example.com"}, "PANOPTES_PUBLIC_URL"},
		"an issuer that isn't":     {map[string]string{"PANOPTES_OIDC_ISSUER": "http://login.example.com"}, "PANOPTES_OIDC_ISSUER"},
		"a bad host":               {map[string]string{"PANOPTES_OIDC_HOSTS": "https://x"}, "name of a host"},
		"a long name":              {map[string]string{"PANOPTES_OIDC_NAME": strings.Repeat("x", 41)}, "PANOPTES_OIDC_NAME"},
		"a bad authority":          {map[string]string{"PANOPTES_NOTIFIER_CA": "x"}, "CA"},
	} {
		if _, _, err := from(tt.change); err == nil || !strings.Contains(err.Error(), tt.says) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestRoleSettings(t *testing.T) {
	t.Parallel()
	good := map[string]string{"PANOPTES_DB_URL": "postgres://127.0.0.1:9/x", "PANOPTES_HEALTH_ADDR": "127.0.0.1:0", "PANOPTES_NATS_URL": "nats://127.0.0.1:9"}
	for what, tt := range map[string]struct {
		env  map[string]string
		says string
	}{
		"no database":            {map[string]string{"PANOPTES_DB_URL": ""}, "PANOPTES_DB_URL"},
		"no message bus":         {map[string]string{"PANOPTES_NATS_URL": ""}, "PANOPTES_NATS_URL"},
		"a bad curve key":        {map[string]string{"PANOPTES_CURVE_KEY": "hunter2"}, "PANOPTES_CURVE_KEY"},
		"a bad secrets key":      {map[string]string{"PANOPTES_SECRETS_KEY": "hunter2"}, "PANOPTES_SECRETS_KEY"},
		"a bad authority":        {map[string]string{"PANOPTES_ENROLL_CA": "hunter2"}, "PANOPTES_ENROLL_CA"},
		"half a certificate":     {map[string]string{"PANOPTES_API_TLS_CERT": "x"}, "PANOPTES_API_TLS_KEY"},
		"a bad certificate":      {map[string]string{"PANOPTES_API_TLS_CERT": "x", "PANOPTES_API_TLS_KEY": "hunter2"}, "PANOPTES_API_TLS_CERT"},
		"a proxy that isn't one": {map[string]string{"PANOPTES_API_PROXIES": "proxy.example.com"}, "PANOPTES_API_PROXIES"},
		"everybody as a proxy":   {map[string]string{"PANOPTES_API_PROXIES": "0.0.0.0/0"}, "PANOPTES_API_PROXIES"},
		"a guessable code":       {map[string]string{"PANOPTES_SETUP_CODE": "hunter2"}, "setup code"},
		"no files for the UI":    {map[string]string{"PANOPTES_WEB_DIR": "/nowhere"}, "web UI"},
		"a bad search address":   {map[string]string{"PANOPTES_OPENSEARCH_URL": "x"}, "opensearch"},
		"a log that's too short": {map[string]string{"PANOPTES_LOOKUP_LOG_DAYS": "1"}, "PANOPTES_LOOKUP_LOG_DAYS"},
		"half a provider":        {map[string]string{"PANOPTES_OIDC_ISSUER": "https://login.example.com", "PANOPTES_OIDC_CLIENT_SECRET": "hunter2"}, "PANOPTES_OIDC_CLIENT_ID"},
		"only a secret":          {map[string]string{"PANOPTES_OIDC_CLIENT_SECRET": "hunter2"}, "PANOPTES_OIDC_ISSUER"},
	} {
		settings := roles.NewSettings(func(name string) (string, bool) {
			if v, ok := tt.env[name]; ok {
				return v, true
			}
			v, ok := good[name]
			return v, ok
		})
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		err := roles.Serve(ctx, []roles.Role{Role("v1.4.0", "")}, settings, slog.New(slog.DiscardHandler))
		cancel()
		if err == nil || !strings.Contains(err.Error(), tt.says) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", what, err)
		}
	}
}
