package cpe

import (
	"strings"
	"testing"
)

// The platforms as Juniper has written them in its records.
func TestJunipers(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"SRX Series": "srx_series", "SRX": "srx_series", "EX and QFX Series": "ex_series qfx_series", "QFX/EX Series": "qfx_series ex_series",
		"EX4300": "ex4300", "EX4300 Series": "ex4300_series", "EX2300/EX3400 Series": "ex2300 ex3400_series", "QFX5k Series": "qfx5000_series", "QFX10K": "qfx10000_series",
		"SRX 5000 Series with SPC2": "srx5000_series", "SRX5k Series with\u00a0SPC3": "srx5000_series", "MX Series with SPC3 and MS-MPC": "mx_series",
		"MX with MPC10/11/LC9600": "mx_series", "EX4300-MP Series, EX4600Series, QFX5K Series": "ex4300-mp_series ex4600_series qfx5000_series",
		"EX2200/VC, EX3200, EX8200/VC (XRE), QFX3500": "ex2200 ex3200 ex8200 qfx3500", "vSRX Series": "vsrx_series", "SRX1500, vSRX, NFX150": "srx1500 vsrx_series nfx150",
		"PTX10001-36MR": "ptx10001-36mr", "NFX 150, NFX 250": "nfx150 nfx250", "MX5": "mx5",
		// A hyphen can also stand between two of them, and a number can stand alone.
		"EX-QFX Series": "ex_series qfx_series", "EX-and-QFX": "ex_series qfx_series", "EX4300-QFX5100": "ex4300 qfx5100", "SRX5000-Series": "srx5000_series", "EX4100-F Series": "ex4100-f_series",
		"EX4300-MP-Series": "ex4300-mp_series", "EX2200-VC": "ex2200", "EX2300, 3400, 4300": "ex2300 ex3400 ex4300", "SRX300/320 and 4k Series": "srx300 srx320 srx4000_series", "vSRX 3.0, cSRX": "vsrx_series",
		"MX240 using MPC10E": "mx240", "PTX10008/16 with LC110x": "ptx10008", "EX9200 with EX9200-15C": "ex9200 ex9200-15c",
		"EX4300-except": "?", "EX-except-QFX": "?", "EX4300-VMhost": "?", "EX4300-48MP/48T": "?",
		// About all of them, and what nobody can read.
		"all products and platforms": "", "Junos Evolved": "", "": "",
		"QFabric System": "?", "MPC1 through MPC9": "?", "Paragon Active Assurance Test Agent": "?", "cRPD": "?", "all but SRX Series": "?", "SRX Series except SRX300": "?",
	} {
		names, ok := Junipers(text)
		got := strings.Join(names, " ")
		if !ok {
			got = "?"
		}
		if got != want {
			t.Errorf("%q is read as %q, want %q", text, got, want)
		}
	}
}

func TestJuniperIs(t *testing.T) {
	t.Parallel()
	for pair, want := range map[string]string{
		"EX3400-48P is ex_series": "yes", "EX3400-48P is ex3400": "yes", "EX3400-48P is ex3400-48p": "yes", "EX3400-48P is ex3400-24t": "?", "EX3400-48P is ex2300": "?",
		"EX3400-48P is srx_series": "no", "EX3400-48P is srx300": "no", "EX3400-48P is mx_series": "no", "EX3400-48P is qfx5000_series": "no",
		"SRX5400 is srx5000_series": "yes", "SRX345 is srx300_series": "yes", "SRX1500 is srx300_series": "?", "SRX4600 is srx5000_series": "?", "EX4650-48Y is ex4600_series": "yes",
		"QFX10002-36Q is qfx10000_series": "yes", "QFX10002-36Q is qfx5000_series": "?", "EX4300-48T is ex4000": "?", "EX4000-48T is ex4000": "yes",
		"EX4300-48MP is ex4300-mp_series": "?", "vSRX is srx_series": "?", "vSRX is vsrx_series": "yes", "SRX300 is vsrx_series": "?", "MX204 is mx240": "?",
		"J-EX4200-24T is ex_series": "yes", "JNP204 [MX204] is mx204": "yes", "SRX240H2 is srx240h2": "yes", "SRX240H2 is srx240": "yes", "SRX240 is srx240h2": "?", "SRX550M is srx550_hm": "yes",
		"EX4300-48T is ex4000_series": "yes", "EX4000-48P is ex4000_series": "yes", "SRX5400 is srx5000-series": "yes", "SRX4600 is srx4000_series": "yes", "vSRX3 is vsrx": "yes",
	} {
		a, b, _ := strings.Cut(pair, " is ")
		is, ok1 := ReadJuniper(a)
		of, ok2 := ReadJuniper(b)
		if !ok1 || !ok2 {
			t.Errorf("%s can't be read: %t, %t", pair, ok1, ok2)
			continue
		}
		got := "?"
		if yes, known := is.Is(of); known && yes {
			got = "yes"
		} else if known {
			got = "no"
		}
		if got != want {
			t.Errorf("%s: %s, want %s", pair, got, want)
		}
	}
	for _, name := range []string{"", "junos", "router", "jnp10001", "lc9600", "index", "apex 3400"} {
		if j, ok := ReadJuniper(name); ok {
			t.Errorf("%q is read as %+v", name, j)
		}
	}
}
