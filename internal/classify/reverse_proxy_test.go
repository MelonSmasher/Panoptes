package classify

import (
	"fmt"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/classify/proxies"
)

func TestReverseProxies(t *testing.T) {
	t.Parallel()
	at := func(signs ...string) (list []Proxy) {
		for i, s := range signs {
			list = append(list, Proxy{Sign: s, Port: fmt.Sprintf("%d/tcp", 443+i), Origin: Origin{Clue: s}})
		}
		return list
	}
	for name, tc := range map[string]struct {
		e    Evidence
		want string
	}{
		"nothing":                       {Evidence{}, ""},
		"Traefik":                       {Evidence{Proxies: at("traefik-certificate")}, "traefik from traefik-certificate"},
		"a tidy Traefik":                {Evidence{Proxies: at(proxies.TidyTraefik)}, "traefik? from traefik-by-two-ports"},
		"two signs of one":              {Evidence{Proxies: at(proxies.TidyTraefik, "traefik-dashboard")}, "traefik from traefik-dashboard"},
		"two of them":                   {Evidence{Proxies: at("varnish-header", "haproxy-statistics")}, "haproxy+varnish from varnish-header"},
		"one, and probably another one": {Evidence{Proxies: at(proxies.TidyTraefik, "caddy-via")}, "caddy from caddy-via"},
		"Envoy, which products have":    {Evidence{Proxies: at("envoy-header")}, ""},
		"a sign from a newer version":   {Evidence{Proxies: at("something-new")}, ""},
		"none, says somebody":           {Evidence{Proxies: at("caddy-via"), Chosen: map[string]string{ReverseProxy: NoProxy}}, "no from user"},
		"one, says somebody":            {Evidence{Chosen: map[string]string{ReverseProxy: OtherProxy}}, "other from user"},
	} {
		d := Default().Classify(tc.e)
		got := ""
		if f := d.Fact(ReverseProxy); f != nil {
			got = f.Value + strings.Join(f.Several, "+")
			if f.Probably {
				got += "?"
			}
			got += " from " + f.Clue
			if signs := len(tc.e.Proxies); len(f.Reasons) != signs {
				t.Errorf("%s: %d reasons for %d signs", name, len(f.Reasons), signs)
			}
		}
		if got != tc.want {
			t.Errorf("%s is %q, want %q", name, got, tc.want)
		}
		if d.Type != Unknown {
			t.Errorf("%s has the type %q because of what it does", name, d.Type)
		}
	}
	for _, typ := range []string{"firewall", "router", "load balancer", ""} {
		e := Evidence{Gateway: typ == "", Proxies: at("traefik-certificate")}
		got, _ := facts(newMatcher(e, nil), nil, typ)
		if f := (&Decision{Facts: got}).Fact(ReverseProxy); f == nil || !f.Probably {
			t.Errorf("a forwarding device %q has %+v", typ, f)
		}
	}
	for _, v := range append(proxies.Keys(), OtherProxy, NoProxy) {
		if got, ok := ParseChoice(ReverseProxy, v); !ok || got != v {
			t.Errorf("nobody can say that it's %s", v)
		}
	}
	for _, v := range []string{"", "yes", "envoy", "Traefik"} {
		if _, ok := ParseChoice(ReverseProxy, v); ok {
			t.Errorf("somebody can say that it's %q", v)
		}
	}
}
