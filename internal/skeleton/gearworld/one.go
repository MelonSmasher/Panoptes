package gearworld

import "net/netip"

// OneOfMany is a network of some size in which a single switch, core, has been found and is read.
func OneOfMany(sys System, n netip.Prefix, ip string) *World {
	w := NewWorld(sys, 1)
	w.addEye("eye-1", home, n, "192.0.2.250")
	w.do(LetIn{"eye-1", home}, true)
	w.do(NameNetwork{"a", home, n, []Login{loginV3}, []string{"eye-1"}, true}, true)
	core := w.add("core", 48, []Place{at(home, ip)}, loginV3.ID)
	w.Hours(2)
	w.do(PressNetwork{ID: "a", Ticked: []Shown{{At: core.at[0], MAC: core.mac}}}, true)
	w.Hours(4)
	return w
}
