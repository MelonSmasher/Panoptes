package match_test

import (
	"slices"
	"testing"

	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

// What applications say on their pages, compared with "before some version", as the NVD has it for each of them.
func TestApplicationsByTheirPages(t *testing.T) {
	t.Parallel()
	name := func(product, version string) string { return "cpe:2.3:a:" + product + ":" + version + ":*:*:*:*:*:*:*" }
	ssh := func(banner, os, version, update string) match.Service {
		return match.Service{CPEs: []string{"cpe:2.3:a:openbsd:openssh:" + version + ":" + update + ":*:*:*:*:*:*"}, OS: os, Banner: banner}
	}
	debian := ssh("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", "Debian", "9.2", "p1")
	redHat := ssh("SSH-2.0-OpenSSH_8.7", "", "8.7", "*")
	fedora := match.Service{CPEs: []string{name("apache:http_server", "2.4.62")}, OS: "Fedora", Banner: "Server: Apache/2.4.62 (Fedora Linux)"}
	const nginx = "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"
	for what, tt := range map[string]struct {
		product, version, before string
		beside                   []match.Service
		os                       string
		server                   string // another name on the same port
		passedOn                 bool
		want                     string
		caveat                   match.Caveat
	}{
		"Grafana":                                {product: "grafana:grafana", version: "12.0.2", before: "12.0.3", want: "likely"},
		"a newer one":                            {product: "grafana:grafana", version: "12.0.3", before: "12.0.3"},
		"with a repair in between":               {product: "grafana:grafana", version: `12.0.2\+security-01`, before: "12.0.3", want: "possible", caveat: match.Update},
		"on Debian, which doesn't have it":       {product: "grafana:grafana", version: "12.0.2", before: "12.0.3", beside: []match.Service{debian}, want: "likely"},
		"on Red Hat, which does":                 {product: "grafana:grafana", version: "10.2.6", before: "12.0.3", beside: []match.Service{redHat}, want: "possible", caveat: match.Packaged},
		"behind nginx":                           {product: "grafana:grafana", version: "12.0.2", before: "12.0.3", server: nginx, passedOn: true, want: "possible", caveat: match.PassedOn},
		"Gitea, a build in between":              {product: "gitea:gitea", version: `1.23.0\+dev-12-g0a1b2c`, before: "1.23.2", want: "possible", caveat: match.Update},
		"Gitea on Fedora, which doesn't have":    {product: "gitea:gitea", version: "1.22.6", before: "1.23.2", beside: []match.Service{fedora}, want: "likely"},
		"Forgejo on Fedora":                      {product: "forgejo:forgejo", version: "13.0.3", before: "15.0.15", beside: []match.Service{fedora}, want: "possible", caveat: match.Packaged},
		"Forgejo on Debian":                      {product: "forgejo:forgejo", version: "13.0.3", before: "15.0.15", beside: []match.Service{debian}, want: "likely"},
		"Nextcloud in Debian's Apache":           {product: "nextcloud:nextcloud_server", version: "32.0.2", before: "32.0.3", os: "Debian", server: name("apache:http_server", "2.4.62"), want: "likely"},
		"phpMyAdmin in Debian's Apache":          {product: "phpmyadmin:phpmyadmin", version: "5.2.2", before: "5.2.4", os: "Debian", server: name("apache:http_server", "2.4.62"), want: "likely"},
		"phpMyAdmin from Debian":                 {product: "phpmyadmin:phpmyadmin", version: "5.2.1deb1", before: "5.2.4", want: "possible", caveat: match.Packaged},
		"phpMyAdmin from Debian, and repaired":   {product: "phpmyadmin:phpmyadmin", version: "5.2.4deb1", before: "5.2.4"},
		"phpMyAdmin that says only 5.2":          {product: "phpmyadmin:phpmyadmin", version: "5.2", before: "5.2.4", want: "possible", caveat: match.PartOfVersion},
		"OctoPrint":                              {product: "octoprint:octoprint", version: "1.11.5", before: "1.11.6", beside: []match.Service{debian}, want: "likely"},
		"Proxmox VE, which has Debian's OpenSSH": {product: "proxmox:virtual_environment", version: "8.2.4", before: "8.4", beside: []match.Service{debian}, want: "likely"},
	} {
		s := match.Service{CPEs: []string{name(tt.product, tt.version)}, OS: tt.os}
		if tt.server != "" {
			s.CPEs = []string{tt.server, s.CPEs[0]}
		}
		if tt.passedOn {
			s.PassedOn = s.CPEs[len(s.CPEs)-1:]
		}
		nvd := []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{{Vulnerable: true, Criteria: name(tt.product, "*"), EndExcluding: tt.before}}}}}}
		m, ok := match.New(s, tt.beside...).Weigh(nvd, nil)
		if !ok && tt.want == "" {
			continue
		}
		if string(m.Confidence) != tt.want || tt.caveat != "" && !slices.Contains(m.Caveats, tt.caveat) {
			t.Errorf("%s: it's %q with %q, want %q with %q", what, m.Confidence, m.Caveats, tt.want, tt.caveat)
		}
	}
}

// Gitea never comes from a distribution. That says nothing about the nginx in front of it, or about the rest of the device.
func TestWhatIsPassedOnSaysNothingAboutTheServer(t *testing.T) {
	t.Parallel()
	const nginx, gitea, apache = "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*", "cpe:2.3:a:gitea:gitea:1.22.6:*:*:*:*:*:*:*", "cpe:2.3:a:apache:http_server:2.4.41:*:*:*:*:*:*:*"
	before := func(product, version string) []match.Configuration {
		return []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{{Vulnerable: true, Criteria: "cpe:2.3:a:" + product + ":*:*:*:*:*:*:*:*", EndExcluding: version}}}}}}
	}
	front := match.Service{CPEs: []string{nginx, gitea}, PassedOn: []string{gitea}, OS: "Ubuntu", Banner: "Server: nginx/1.18.0 (Ubuntu)"}
	other := match.Service{CPEs: []string{apache}, Banner: "Server: Apache/2.4.41"}
	all := match.Device([]match.Service{front, other}, false)
	for i, nvd := range [][]match.Configuration{before("f5:nginx", "1.20.1"), before("apache:http_server", "2.4.50")} {
		if m, ok := all[i].Weigh(nvd, nil); !ok || m.Confidence != match.Possible || !slices.Contains(m.Caveats, match.Packaged) {
			t.Errorf("service %d: it's %q with %q (%t), want it to be Ubuntu's", i+1, m.Confidence, m.Caveats, ok)
		}
	}
}
