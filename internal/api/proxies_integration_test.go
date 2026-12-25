//go:build integration

package api

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// namingProxy is a proxy that says whom its requests are for.
type namingProxy struct {
	http.RoundTripper
	client string
}

func (p *namingProxy) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Forwarded-For", p.client)
	return p.RoundTripper.RoundTrip(r)
}

// behindAProxy is an API whose connections all come from 127.0.0.1. It only believes that one if known says so.
func behindAProxy(t *testing.T, known bool) (*fixture, *namingProxy) {
	t.Helper()
	f := newFixture(t, func(c *Config) {
		if known {
			c.Proxies = proxies{netip.MustParsePrefix("127.0.0.0/8")}
		}
	})
	p := &namingProxy{RoundTripper: f.web.Client().Transport}
	f.web.Client().Transport = p
	return f, p
}

// Two people are behind the proxy, and one of them has used up the wrong passwords of an address. The other one still gets in. If
// nobody has said that it's a proxy, the header changes nothing, or anybody could get around that limit.
func TestIntegrationWrongPasswordsBehindAProxy(t *testing.T) {
	t.Parallel()
	for name, known := range map[string]bool{"a proxy": true, "somebody who only claims to be one": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, p := behindAProxy(t, known)
			f.organizations()
			p.client = "198.51.100.1, 203.0.113.7"
			for i := range 30 {
				_, err := f.browser().signIn(fmt.Sprintf("nobody-%d", i), "wrong")
				wantCode(t, err, connect.CodeUnauthenticated, "a wrong password")
				p.client = fmt.Sprintf("198.51.100.%d, 203.0.113.7", i+2) // what's on the left doesn't make somebody else of them
			}
			_, err := f.browser().signIn("acme-member", password)
			wantCode(t, err, connect.CodeResourceExhausted, "after 30 of them")
			p.client = "203.0.113.8"
			_, err = f.browser().signIn("acme-member", password)
			if known && err != nil {
				t.Errorf("somebody else behind the proxy can't sign in: %v", err)
			} else if !known {
				wantCode(t, err, connect.CodeResourceExhausted, "with another header")
			}
		})
	}
}

// Whatever a call is, its log has the address of whoever is behind the proxy.
func TestIntegrationLogsBehindAProxy(t *testing.T) {
	t.Parallel()
	f, p := behindAProxy(t, true)
	p.client = "203.0.113.7"
	f.networks()
	f.device("acme", "dev", "active")
	f.bind("acme", "dev", "lab", "192.0.2.1", noon.Add(-time.Hour), "", time.Time{})
	_, lookups := f.key("acme", 0, "lan", "lab")
	_, scripts := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{})

	p.client = "203.0.113.8"
	f.ask(lookups, "/192.0.2.1", "", nil)
	f.script(scripts, "devices/dev", nil)
	for what, path := range map[string]string{"an import with a wrong key": strings.TrimPrefix(networkPostPattern, "POST ")} {
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.web.URL+path, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := f.web.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(f.log.String(), "from=203.0.113.8") {
			t.Errorf("%s: %d, and the log doesn't say from where:\n%s", what, resp.StatusCode, f.log)
		}
	}
	for what, q := range map[string][2]string{
		"the log of changes":       {`SELECT coalesce(string_agg(DISTINCT client, ' '), '') FROM audit_log WHERE action = 'script_key.created'`, "203.0.113.7"},
		"the log of lookups":       {`SELECT coalesce(string_agg(DISTINCT client, ' '), '') FROM lookup_log`, "203.0.113.8"},
		"where a script's key was": {`SELECT coalesce(string_agg(last_used_from, ' '), '') FROM lookup_keys WHERE name = 'report'`, "203.0.113.8"},
	} {
		var got string
		if err := f.pool.QueryRow(t.Context(), q[0]).Scan(&got); err != nil || got != q[1] {
			t.Errorf("%s has %q, %v, want %q", what, got, err, q[1])
		}
	}
}
