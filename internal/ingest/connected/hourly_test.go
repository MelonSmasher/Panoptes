package connected

import "slices"

// hourly does what Run does for one address.
func (d *days) hourly(stored []Time, now float64, tidied map[string]float64) []Time {
	k := d.known(now, tidied, false)
	i, _ := slices.BinarySearchFunc(stored, k.since(at(now)), byFrom)
	i = max(i-1, 0)
	k.Written = stored[i:]
	return append(slices.Clone(stored[:i]), k.times(at(now))...)
}
