package about

import (
	"slices"
	"strings"
	"testing"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

func told(rule, version string) *enrichv1.About {
	return &enrichv1.About{Subject: enrichv1.AboutSubject_ABOUT_SUBJECT_APPLICATION, Rule: rule, Revision: 1, Name: "x", Version: version}
}

// The names are the NVD's own, from CVE-2025-57540, CVE-2026-14199, CVE-2026-97208, CVE-2023-49948, CVE-2026-45810, CVE-2026-119563
// and CVE-2026-23892. Forgejo was made from Gitea, and counts by itself.
func TestNamesOfApplications(t *testing.T) {
	t.Parallel()
	for rule, want := range map[string]string{
		"proxmox-ve": "proxmox:virtual_environment", "grafana": "grafana:grafana", "gitea": "gitea:gitea", "forgejo": "forgejo:forgejo",
		"nextcloud": "nextcloud:nextcloud_server", "phpmyadmin": "phpmyadmin:phpmyadmin", "octoprint": "octoprint:octoprint",
	} {
		got := Default().Names([]*enrichv1.About{told(rule, "1.2.3")})
		if !slices.Equal(got, []string{"cpe:2.3:a:" + want + ":1.2.3:*:*:*:*:*:*:*"}) {
			t.Errorf("%s is called %q, want %s", rule, got, want)
		}
	}
	if got := Default().Names([]*enrichv1.About{told("grafana", ""), told("traefik", "3.1.0"), told("nobody-knows-it", "1.0.0")}); len(got) != 0 {
		t.Errorf("without a version, a CPE or a rule, there are the names %q", got)
	}
	got := Default().Names([]*enrichv1.About{told("grafana", "12.0.2+Security-01"), told("grafana", "12.0.2+security-01")})
	if len(got) != 1 {
		t.Fatalf("the names are %q, want one", got)
	}
	if n, err := cpe.Parse(got[0]); err != nil || n.Version != "12.0.2+security-01" {
		t.Errorf("%q is read as %+v (%v)", got[0], n, err)
	}
}

// Grafana answers by itself. If nginx does, it passes on what Grafana says. Nextcloud runs within the web server.
func TestApplicationsBehindAServer(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		product, rule string
		passedOn      bool
	}{
		{"", "grafana", false}, {"nginx", "grafana", true}, {"Apache httpd", "gitea", true}, {"nginx", "nextcloud", false},
		{"Tornado httpd", "octoprint", false}, {"nginx", "octoprint", true},
	} {
		s := &enrichv1.Service{Protocol: "http", Product: tt.product, About: []*enrichv1.About{told(tt.rule, "1.2.3")}}
		names := append([]string{"cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"}, Default().Names(s.GetAbout())...)
		want := names[1:]
		if !tt.passedOn {
			want = nil
		}
		if got := Default().PassedOn(s, names); !slices.Equal(got, want) {
			t.Errorf("%s with %q: %q is passed on, want %q", tt.rule, tt.product, got, want)
		}
	}
}

func TestNamesInRulesAreChecked(t *testing.T) {
	t.Parallel()
	rule := func(more string) string {
		return "format: 2\nrules:\n  - id: thing\n    revision: 1\n    name: Thing\n    about: application\n    source: here\n    signs: [{html: 'thing-app'}]\n" +
			"    version: [{html: 'thing-app (\\d+\\.\\d+)'}]\n    yes: [{html: thing-app 1.2, version: '1.2'}]\n    no: [{html: things}]\n" + more
	}
	for more, fine := range map[string]bool{
		"": true, "    cpe: example:thing\n": true, "    cpe: example:thing\n    server: itself\n": true,
		"    cpe: thing\n": false, "    cpe: 'example:thing:1.2'\n": false, "    cpe: 'Example:Thing'\n": false, "    server: itself\n": false,
	} {
		if _, err := Load(strings.NewReader(rule(more))); (err == nil) != fine {
			t.Errorf("with %q: %v", more, err)
		}
	}
	if _, err := Load(strings.NewReader(strings.Replace(rule("    cpe: example:thing\n"), "about: application", "about: device", 1))); err == nil {
		t.Error("a device's page gives its software a name")
	}
}
