package vulns

import (
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/roles"
)

func TestAlarm(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]float32{"": 0.5, "0.2": 0.2, "1": 1, "0": 0, "1.1": 0, "-1": 0, "much": 0, "NaN": 0} {
		got, err := alarmOf(roles.NewSettings(func(name string) (string, bool) {
			if name != "PANOPTES_VULNDATA_ALARM" {
				return "", false
			}
			return text, true
		}))
		if got != want || (err != nil) != (want == 0) {
			t.Errorf("an alarm at %q is %v, %v; want %v", text, got, err, want)
		}
	}
}

func TestRoleIsOptIn(t *testing.T) {
	t.Parallel()
	if !Role().OptIn {
		t.Error("the role would fetch gigabytes from the internet in every installation and every test")
	}
}

func TestEvidence(t *testing.T) {
	t.Parallel()
	banner := "HTTP/1.1 200 OK\nServer: Apache/2.4.49 (Unix) OpenSSL/1.1.1k\nX-Powered-By: PHP/8.1.10"
	for _, test := range []struct{ product, version, data, cpe, want string }{
		{"Apache httpd", "2.4.49", banner, "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*", "Server: Apache/2.4.49 (Unix) OpenSSL/1.1.1k"},
		{"Apache httpd", "2.4.49", banner, "cpe:2.3:a:php:php:8.1.10:*:*:*:*:*:*:*", "X-Powered-By: PHP/8.1.10"},
		{"OpenSSH", "8.9p1", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3", "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3"},
		{"MySQL", "8.0.1", "", "cpe:2.3:a:oracle:mysql:8.0.1:*:*:*:*:*:*:*", "MySQL 8.0.1"},
		{"Example", "1.0", strings.Repeat("é", 500) + " 1.0", "cpe:2.3:a:example:example:1.0:*:*:*:*:*:*:*", strings.Repeat("é", 199) + "…"},
	} {
		if got := Evidence(test.product, test.version, test.data, test.cpe); got != test.want {
			t.Errorf("the evidence for %s is %q, want %q", test.cpe, got, test.want)
		}
	}
}

func TestLastKnownHasItsOwnTurn(t *testing.T) {
	t.Parallel()
	live := service{place: place{space: "lan", ip: "192.0.2.1", transport: "tcp", port: 22}}
	saved := service{place: live.place, fromSnapshot: true}
	if had(saved.turnKey(), "", live.turnKey()) || !had(saved.turnKey(), live.turnKey(), "last:"+live.String()) {
		t.Fatal("the saved service must wait for its own turn after the live one")
	}
}
