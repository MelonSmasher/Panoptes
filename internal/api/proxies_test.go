package api

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/roles"
)

func TestWhoIsBehindAProxy(t *testing.T) {
	t.Parallel()
	const proxy, visitor = "192.0.2.10:4711", "203.0.113.7:0"
	for name, tt := range map[string]struct {
		proxies   string
		remote    string
		forwarded []string
		want      string
	}{
		"nothing is set":                         {"", proxy, []string{"203.0.113.7"}, proxy},
		"one proxy":                              {"192.0.2.0/24", proxy, []string{"203.0.113.7"}, visitor},
		"a made-up header of somebody else":      {"192.0.2.0/24", "198.51.100.9:4711", []string{"203.0.113.7"}, "198.51.100.9:4711"},
		"made-up entries on the left":            {"192.0.2.0/24", proxy, []string{"198.51.100.1, 192.0.2.10, 203.0.113.7"}, visitor},
		"a made-up header before the proxy's":    {"192.0.2.0/24", proxy, []string{"198.51.100.1", "203.0.113.7"}, visitor},
		"two proxies in a row":                   {"192.0.2.0/24, 10.1.0.0/16", proxy, []string{"198.51.100.1, 203.0.113.7, 10.1.2.3"}, visitor},
		"two proxies, each with its own header":  {"192.0.2.0/24, 10.1.0.0/16", proxy, []string{"203.0.113.7", "10.1.2.3"}, visitor},
		"the second one isn't known":             {"192.0.2.0/24", proxy, []string{"203.0.113.7, 10.1.2.3"}, "10.1.2.3:0"},
		"only proxies":                           {"192.0.2.0/24, 10.1.0.0/16", proxy, []string{"10.1.2.4, 10.1.2.3"}, "10.1.2.4:0"},
		"the proxy says nothing":                 {"192.0.2.0/24", proxy, nil, "192.0.2.10:0"},
		"an empty header":                        {"192.0.2.0/24", proxy, []string{""}, "192.0.2.10:0"},
		"no address on the right":                {"192.0.2.0/24", proxy, []string{"198.51.100.1, unknown"}, "192.0.2.10:0"},
		"no address behind the second proxy":     {"192.0.2.0/24, 10.1.0.0/16", proxy, []string{"198.51.100.1, _hidden, 10.1.2.3"}, "10.1.2.3:0"},
		"something is missing in between":        {"192.0.2.0/24, 10.1.0.0/16", proxy, []string{"198.51.100.1,, 10.1.2.3"}, "10.1.2.3:0"},
		"a port":                                 {"192.0.2.0/24", proxy, []string{"203.0.113.7:55000"}, visitor},
		"IPv6":                                   {"192.0.2.0/24", proxy, []string{"2001:db8::7"}, "[2001:db8::7]:0"},
		"IPv6 in brackets":                       {"192.0.2.0/24", proxy, []string{"[2001:db8::7]"}, "[2001:db8::7]:0"},
		"IPv6 with a port":                       {"192.0.2.0/24", proxy, []string{"[2001:db8::7]:55000"}, "[2001:db8::7]:0"},
		"IPv6 with a zone":                       {"192.0.2.0/24", proxy, []string{"fe80::7%eth0"}, "[fe80::7]:0"},
		"IPv4 as IPv6":                           {"192.0.2.0/24", proxy, []string{"::ffff:203.0.113.7"}, visitor},
		"IPv4 in brackets isn't an address":      {"192.0.2.0/24", proxy, []string{"[203.0.113.7]"}, "192.0.2.10:0"},
		"a proxy over IPv6":                      {"2001:db8:1::/48", "[2001:db8:1::5]:4711", []string{"203.0.113.7"}, visitor},
		"a proxy that comes as IPv4 in IPv6":     {"192.0.2.0/24", "[::ffff:192.0.2.10]:4711", []string{"203.0.113.7"}, visitor},
		"a proxy with a zone":                    {"fe80::/10", "[fe80::5%eth0]:4711", []string{"203.0.113.7"}, visitor},
		"a connection that has no address":       {"192.0.2.0/24", "pipe", []string{"203.0.113.7"}, "pipe"},
		"a second proxy that comes as IPv4 in 6": {"192.0.2.0/24, 10.1.0.0/16", proxy, []string{"203.0.113.7, ::ffff:10.1.2.3"}, visitor},
	} {
		p, err := proxiesFromSettings(proxySetting(tt.proxies))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got := ""
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		r.RemoteAddr, r.Header["X-Forwarded-For"] = tt.remote, tt.forwarded
		p.before(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.RemoteAddr })).ServeHTTP(httptest.NewRecorder(), r)
		if got != tt.want {
			t.Errorf("%s: it's %s, want %s", name, got, tt.want)
		}
		if r.RemoteAddr != tt.remote {
			t.Errorf("%s: the server's own request has changed", name)
		}
	}
}

func proxySetting(value string) *roles.Settings {
	return roles.NewSettings(func(name string) (string, bool) {
		if name != "PANOPTES_API_PROXIES" {
			return "", false
		}
		return value, true
	})
}

func TestProxiesFromSettings(t *testing.T) {
	t.Parallel()
	got, err := proxiesFromSettings(proxySetting(" 192.0.2.0/24 ,2001:db8::/32,, 203.0.113.7/32"))
	if want := []string{"192.0.2.0/24", "2001:db8::/32", "203.0.113.7/32"}; err != nil || len(got) != len(want) || got[0] != netip.MustParsePrefix(want[0]) || got[1] != netip.MustParsePrefix(want[1]) || got[2] != netip.MustParsePrefix(want[2]) {
		t.Errorf("%v, %v, want %v", got, err, want)
	}
	if got, err := proxiesFromSettings(proxySetting("")); got != nil || err != nil {
		t.Errorf("without the setting: %v, %v", got, err)
	}
	for value, says := range map[string]string{
		"proxy.example.com": "isn't a network", "192.0.2.7": "192.0.2.7/32 for a single address", "192.0.2.0/33": "isn't a network", "::ffff:192.0.2.0/120": "isn't a network",
		"192.0.2.0/24 10.0.0.0/8": "isn't a network", "0.0.0.0/0": "everybody", "::/0": "everybody", "192.0.2.0/24,192.0.2.7/0": "everybody", "192.0.2.7/24": "Enter 192.0.2.0/24",
	} {
		if got, err := proxiesFromSettings(proxySetting(value)); err == nil || got != nil || !strings.Contains(err.Error(), says) || !strings.Contains(err.Error(), "PANOPTES_API_PROXIES") {
			t.Errorf("%s: %v, %v, want an error with %q", value, got, err, says)
		}
	}
}
