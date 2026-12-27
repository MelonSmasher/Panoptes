package looksfree

import "net/netip"

// History holds rows in their original order within each IPv4 /24.
// A nil index uses the full history. In particular, a wider network could
// contribute to several blocks, interleaved with more specific entries.
type History[T any] map[netip.Prefix][]T

func ByBlock[T any](rows []T, network func(*T) netip.Prefix) History[T] {
	counts := make(map[netip.Prefix]int)
	for i := range rows {
		p := network(&rows[i])
		if !p.Addr().Is4() || p.Bits() < 24 {
			return nil
		}
		counts[netip.PrefixFrom(p.Addr(), 24).Masked()]++
	}
	if len(counts) < 2 {
		return nil
	}
	blocks := make(History[T], len(counts))
	for p, n := range counts {
		blocks[p] = make([]T, 0, n)
	}
	for i := range rows {
		p := netip.PrefixFrom(network(&rows[i]).Addr(), 24).Masked()
		blocks[p] = append(blocks[p], rows[i])
	}
	return blocks
}

// At selects candidates only. The caller still checks the exact prefix and exclusions.
func (h History[T]) At(ip netip.Addr, all []T) []T {
	if h == nil {
		return all
	}
	return h[netip.PrefixFrom(ip, 24).Masked()]
}

// IndexSweeps groups a completed history for repeated lookups in one request.
func (e *Eye) IndexSweeps() {
	e.history = ByBlock(e.Sweeps, func(s *Swept) netip.Prefix { return s.Net })
}
