//go:build integration

package api

import (
	"io"
	"net/http"
	"testing"
)

// The scripts are for whoever may add a server that sends sign-ins or leases.
func TestIntegrationSetupZip(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	for folder, scripts := range setups {
		t.Run(folder, func(t *testing.T) {
			for _, c := range []struct {
				name   string
				who    *browser
				status int
			}{
				{"an administrator", f.as("acme-admin"), http.StatusOK},
				{"a member", f.as("acme-member"), http.StatusForbidden},
				{"a stranger", f.browser(), http.StatusUnauthorized},
			} {
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.web.URL+"/api/v1/setup/"+f.srv.setupName(folder), nil)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := c.who.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
				if resp.StatusCode != c.status {
					t.Errorf("%s: %d, %.200s", c.name, resp.StatusCode, body)
					continue
				}
				if c.status != http.StatusOK {
					if resp.Header.Get("Content-Disposition") != "" {
						t.Errorf("%s got a file", c.name)
					}
					continue
				}
				if got, want := unzip(t, body)[folder+"/address.txt"], "https://"+req.URL.Host+scripts.path+"\r\n"; got != want {
					t.Errorf("the address is %q instead of %q", got, want)
				}
			}
		})
	}
}
