package identity

import (
	"encoding/json"
	"testing"
)

func TestParseMACNotations(t *testing.T) {
	t.Parallel()
	want := MAC{0x00, 0x00, 0x5e, 0x00, 0x53, 0x0a}
	for _, s := range []string{
		"00:00:5e:00:53:0a", "00-00-5E-00-53-0A", "0:0:5e:0:53:a", "0000.5e00.530a", "00005e00530a", "00005E00530A",
	} {
		got, err := ParseMAC(s)
		if err != nil || got != want {
			t.Errorf("ParseMAC(%q) = %v, %v; want %v", s, got, err, want)
		}
	}
	for _, s := range []string{
		"", "00", "00:00:5e:00:53", "00:00:5e:00:53:0a:0b", "00:00:5e:00:53:", "00:00:5e:00:53:0g", "00:00:5e:00:53:+a",
		"00:00:5e-00:53:0a", "0000.5e00.53", "00.005e00.530a", "00005e00530", "00005e00530a0", "000:0:5e:0:53:a",
		"00:00:5e:ff:fe:00:53:0a",
	} {
		if got, err := ParseMAC(s); err == nil {
			t.Errorf("ParseMAC(%q) = %v, want an error", s, got)
		}
	}
}

func FuzzParseMAC(f *testing.F) {
	for _, s := range []string{"00:00:5e:00:53:01", "0000.5e00.5301", "0-0-5e-0-53-1", "", "::::::", "...", "zz"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		m, err := ParseMAC(s)
		if err != nil {
			if !m.IsZero() {
				t.Fatalf("ParseMAC(%q) failed but returned %v", s, m)
			}
			return
		}
		if m.IsZero() {
			return // prints as "", which means no MAC
		}
		back, err := ParseMAC(m.String())
		if err != nil || back != m {
			t.Fatalf("ParseMAC(%q) = %v, but its own string gives %v, %v", s, m, back, err)
		}
	})
}

func TestMACText(t *testing.T) {
	t.Parallel()
	type row struct{ MAC MAC }
	for _, tc := range []struct {
		row  row
		json string
	}{
		{row{MustParseMAC("00:00:5e:00:53:01")}, `{"MAC":"00:00:5e:00:53:01"}`},
		{row{}, `{"MAC":""}`},
	} {
		b, err := json.Marshal(tc.row)
		if err != nil || string(b) != tc.json {
			t.Errorf("Marshal(%v) = %s, %v; want %s", tc.row, b, err, tc.json)
		}
		got := row{MAC: MAC{1}}
		if err := json.Unmarshal(b, &got); err != nil || got != tc.row {
			t.Errorf("Unmarshal(%s) = %v, %v; want %v", b, got, err, tc.row)
		}
	}
	var r row
	if err := json.Unmarshal([]byte(`{"MAC":"nope"}`), &r); err == nil {
		t.Error("a malformed MAC unmarshalled without an error")
	}
}

func TestMACPrefix(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		prefix, mac string
		want        bool
	}{
		{"52:54:00", "52:54:00:12:34:56", true},
		{"52:54:00", "52:54:01:12:34:56", false},
		{"02-42", "02:42:c0:00:02:01", true},
		{"02", "02:ff:ff:ff:ff:ff", true},
		{"00:00:0c:9f:f0:00/36", "00:00:0c:9f:f0:01", true},
		{"00:00:0c:9f:f0:00/36", "00:00:0c:9f:ff:ff", true},
		{"00:00:0c:9f:f0:00/36", "00:00:0c:9f:ef:ff", false},
		{"00:00:0c:9f:ff:ff/36", "00:00:0c:9f:f0:00", true}, // host bits are ignored
		{"00:00:5e:00:53:01", "00:00:5e:00:53:01", true},
		{"00:00:5e:00:53:01", "00:00:5e:00:53:02", false},
	} {
		p, err := ParseMACPrefix(tc.prefix)
		if err != nil {
			t.Errorf("ParseMACPrefix(%q): %v", tc.prefix, err)
			continue
		}
		if got := p.Contains(MustParseMAC(tc.mac)); got != tc.want {
			t.Errorf("%q contains %s = %v, want %v", tc.prefix, tc.mac, got, tc.want)
		}
		if back, err := ParseMACPrefix(p.String()); err != nil || back != p {
			t.Errorf("%q prints as %q, which parses to %v, %v", tc.prefix, p.String(), back, err)
		}
	}
	for _, s := range []string{"", "xx", "1:2:3:4:5:6:7", "02:42/16", "00:00:0c:9f:f0:00/0", "00:00:0c:9f:f0:00/49", "00:00:0c:9f:f0:00/x"} {
		if p, err := ParseMACPrefix(s); err == nil {
			t.Errorf("ParseMACPrefix(%q) = %v, want an error", s, p)
		}
	}
	if (MACPrefix{}).Contains(MAC{}) {
		t.Error("the zero prefix matched an address")
	}
}

func TestMACPrefixCovers(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		wide, narrow string
		want         bool
	}{
		{"02:42", "02:42:ac", true}, {"02:42", "02:42", true}, {"02:42:ac", "02:42", false}, {"02:42", "02:43:ac", false},
		{"02:00:5e:10:00:00/28", "02:00:5e:1f", true}, {"02:00:5e:10:00:00/28", "02:00:5e:20", false},
	} {
		wide, narrow := mustPrefix(tc.wide), mustPrefix(tc.narrow)
		if got := wide.Covers(narrow); got != tc.want {
			t.Errorf("%s covers %s: %t", wide, narrow, got)
		}
	}
	for prefix, want := range map[string]bool{"02:42": true, "fe:00:00": true, "00:00:5e": false, "03:bf": false, "01:00:5e": false, "02:00:00:00:00:00/7": false} {
		if got := mustPrefix(prefix).Local(); got != want {
			t.Errorf("%s is local: %t", prefix, got)
		}
	}
	if (MACPrefix{}).Covers(mustPrefix("02:42")) || (MACPrefix{}).Local() {
		t.Error("the zero prefix is something")
	}
}
