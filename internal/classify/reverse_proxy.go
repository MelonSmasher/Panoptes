package classify

import (
	"cmp"
	"slices"

	"github.com/melonsmasher/panoptes/internal/classify/proxies"
)

// ReverseProxy is the fact that a device answers for others, and with which software. It's something that it does, and no type: a
// server stays a server. Its value is one of proxies.Keys, OtherProxy, or NoProxy if a user says so.
const ReverseProxy = "reverse_proxy"

const (
	// OtherProxy is for one that nobody knows. Only a user says that.
	OtherProxy = "other"
	// NoProxy is what only a user says.
	NoProxy = "no"
)

// Proxy is a sign that a device answers for others.
type Proxy struct {
	Tentative bool   // Only an earlier reply in a redirect chain showed this sign.
	Sign      string // as in package proxies
	Port      string // where it is, such as "443/tcp"
	Origin
}

func canBeProxy(v string) bool { return proxies.Name(v) != "" || v == OtherProxy || v == NoProxy }

// reverseProxy says whether the device answers for others. One sign is enough. If there are certain ones of several programs, it has
// several: one on each port, or one behind the other.
func reverseProxy(found []Proxy, forwards bool) *Fact {
	found = slices.DeleteFunc(slices.Clone(found), func(p Proxy) bool { return proxies.Name(proxies.Known(p.Sign).Key) == "" })
	if len(found) == 0 {
		return nil
	}
	strength := func(p Proxy) float64 {
		if !forwards && !p.Tentative && proxies.Known(p.Sign).Level == proxies.Surely {
			return strengths["certain"]
		}
		return strengths["likely"]
	}
	slices.SortStableFunc(found, func(a, b Proxy) int { return cmp.Compare(strength(b), strength(a)) })
	sure := strength(found[0])
	f := &Fact{Fact: ReverseProxy, Confidence: sure, Probably: sure < Certainly, Clue: found[0].Clue, Rule: found[0].Sign}
	for _, p := range found {
		key := proxies.Known(p.Sign).Key
		because := trail{proxies.Seen(p.Sign)}
		if p.Sign != proxies.TidyTraefik && p.Sign != proxies.NamelessCaddy {
			because.add("port", p.Port)
		}
		f.Reasons = append(f.Reasons, FactReason{Rule: p.Sign, Says: proxies.Name(key), Strength: strength(p), Because: because})
		if strength(p) == sure && !slices.Contains(f.Several, key) {
			f.Several = append(f.Several, key)
		}
	}
	if len(f.Several) == 1 {
		f.Value, f.Several = f.Several[0], nil
	}
	slices.Sort(f.Several)
	return f
}
