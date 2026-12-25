package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/melonsmasher/panoptes/internal/roles"
)

// proxies are the networks of the reverse proxies in front of Panoptes. To a server behind one, every connection comes from the
// proxy, so it has to say whom it's for. Nobody else is believed: anybody can send that header.
type proxies []netip.Prefix

// proxiesFromSettings reads PANOPTES_API_PROXIES.
func proxiesFromSettings(s *roles.Settings) (proxies, error) {
	var out proxies
	for _, item := range s.List("API_PROXIES") {
		p, err := netip.ParsePrefix(item)
		switch {
		case err != nil || p.Addr().Is4In6():
			return nil, fmt.Errorf("%sAPI_PROXIES has %q, which isn't a network such as 192.0.2.0/24, or 192.0.2.7/32 for a single address", roles.EnvPrefix, item)
		case p.Bits() == 0:
			return nil, errors.New(roles.EnvPrefix + "API_PROXIES can't have " + item + ": that's everybody, so anybody could claim to be somebody else. Enter only the network of the proxy")
		case p != p.Masked():
			return nil, fmt.Errorf("%sAPI_PROXIES has %s, which is an address in a network. Enter %s for the whole network, or %s for the address alone",
				roles.EnvPrefix, item, p.Masked(), netip.PrefixFrom(p.Addr(), p.Addr().BitLen()))
		}
		out = append(out, p)
	}
	return out, nil
}

// before puts the address of whoever is behind the proxies into each request. This goes around everything else, so that the limits,
// the logs and Peer() of connect all have the same one, and none of them has to think of it.
func (p proxies) before(next http.Handler) http.Handler {
	if len(p) == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if client, ok := p.client(r.RemoteAddr, r.Header.Values("X-Forwarded-For")); ok {
			c := *r
			c.RemoteAddr = netip.AddrPortFrom(client, 0).String() // nobody says which port it was
			r = &c
		}
		next.ServeHTTP(w, r)
	})
}

// client returns whom a connection is for, or false if it isn't one of a proxy. Each proxy adds whom it was asked by on the right, and
// whatever is on the left of that can be made up. So it goes from the right to the first address that isn't a proxy's. If there's
// something else before that, it's the last address until then: a proxy has said that one.
func (p proxies) client(remote string, forwarded []string) (netip.Addr, bool) {
	at, ok := addressIn(remote)
	if !ok || !p.has(at) {
		return netip.Addr{}, false
	}
	for _, entry := range slices.Backward(strings.Split(strings.Join(forwarded, ","), ",")) {
		next, ok := addressIn(strings.TrimSpace(entry))
		if !ok {
			break
		}
		if at = next; !p.has(at) {
			break
		}
	}
	return at, true
}

func (p proxies) has(a netip.Addr) bool {
	return slices.ContainsFunc(p, func(n netip.Prefix) bool { return n.Contains(a) })
}

// addressIn reads an address with or without a port. An IPv6 address can be in brackets.
func addressIn(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		if ap, portErr := netip.ParseAddrPort(s); portErr == nil {
			a, err = ap.Addr(), nil
		} else if inner, ok := strings.CutPrefix(s, "["); ok {
			if inner, ok = strings.CutSuffix(inner, "]"); ok {
				if a, err = netip.ParseAddr(inner); err == nil && !a.Is6() {
					return netip.Addr{}, false
				}
			}
		}
	}
	return a.Unmap().WithZone(""), err == nil
}
