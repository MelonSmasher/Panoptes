package devices

import (
	"fmt"
	"slices"

	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/classify/proxies"
)

// halves are the ports of a device's addresses that only say something together with another one.
type halves map[[2]string][proxies.Halves]string // where, and the clue for each proxies.Half

// addProxy takes in whether a port says that the device answers for others. Many ports can say the same, and the first is enough.
func addProxy(e *classify.Evidence, seen halves, signs []proxies.Proxy, half proxies.Half, c clue, from classify.Origin) {
	add := func(p proxies.Proxy) {
		sign := classify.Proxy{Sign: p.Sign, Tentative: p.Level == proxies.Probably, Port: fmt.Sprintf("%d/%s", c.Port, c.Transport), Origin: from}
		if i := slices.IndexFunc(e.Proxies, func(a classify.Proxy) bool { return a.Sign == p.Sign }); i < 0 {
			e.Proxies = append(e.Proxies, sign)
		} else if e.Proxies[i].Tentative && !sign.Tentative {
			e.Proxies[i] = sign
		}
	}
	for _, p := range signs {
		add(p)
	}
	if half != proxies.Neither && c.Transport == "tcp" {
		at := [2]string{c.Space, c.IP}
		both := seen[at]
		both[half] = c.String()
		seen[at] = both
		for other, there := range both {
			if sign := proxies.Whole(half, proxies.Half(other)); there != "" && sign != "" {
				add(proxies.Known(sign))
			}
		}
	}
}
