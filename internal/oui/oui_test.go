package oui

import (
	"bytes"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func mustParse(t *testing.T, text string) *Registry {
	t.Helper()
	r, err := parse(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestLookup(t *testing.T) {
	t.Parallel()
	r := mustParse(t, `# a comment
00000C	Example Systems, Inc
0055DA	IEEE Registration Authority
0055DA5	EXAMPLE LIGHTING LTD
0055DAF	Private
00AA00	Example Holding
00AA001	Example Subsidiary LLC
00AA00123	Example Garage
00BBBB	private
020000	Example Old Registrations
010000	Example Multicast
000000	Example Zero
000496	Extreme Networks, Inc.
40882F	Extreme Networks, Inc.
`)
	example := Vendor{Name: "Example Systems", Registered: "Example Systems, Inc"}
	for _, test := range []struct {
		name string
		mac  [6]byte
		want Vendor
	}{
		{"the first of a block", [6]byte{0x00, 0x00, 0x0c, 0, 0, 0}, example},
		{"the last of a block", [6]byte{0x00, 0x00, 0x0c, 0xff, 0xff, 0xff}, example},
		{"just after a block", [6]byte{0x00, 0x00, 0x0d, 0, 0, 0}, Vendor{Unknown: Unassigned}},
		{"a part of a divided block", [6]byte{0x00, 0x55, 0xda, 0x5f, 1, 2}, Vendor{Name: "Example Lighting", Registered: "EXAMPLE LIGHTING LTD"}},
		{"a free part of a divided block", [6]byte{0x00, 0x55, 0xda, 0x60, 1, 2}, Vendor{Unknown: Unassigned}},
		{"a private part of a divided block", [6]byte{0x00, 0x55, 0xda, 0xf0, 1, 2}, Vendor{Unknown: Private}},
		{"a private block", [6]byte{0x00, 0xbb, 0xbb, 1, 2, 3}, Vendor{Unknown: Private}},
		{"24 bits", [6]byte{0x00, 0xaa, 0x00, 0x20, 0, 0}, Vendor{Name: "Example Holding", Registered: "Example Holding"}},
		{"28 bits beat 24", [6]byte{0x00, 0xaa, 0x00, 0x12, 0x40, 0}, Vendor{Name: "Example Subsidiary", Registered: "Example Subsidiary LLC"}},
		{"36 bits beat 28", [6]byte{0x00, 0xaa, 0x00, 0x12, 0x3f, 0xff}, Vendor{Name: "Example Garage", Registered: "Example Garage"}},
		{"a random address", [6]byte{0x02, 0x00, 0x00, 1, 2, 3}, Vendor{Unknown: Local}},
		{"a virtual machine", [6]byte{0x52, 0x54, 0x00, 1, 2, 3}, Vendor{Unknown: Local}},
		{"a stack of Extreme's", [6]byte{0x02, 0x04, 0x96, 1, 2, 3}, Vendor{Name: "Extreme Networks", Registered: "Extreme Networks, Inc."}},
		{"a stack with another block of Extreme's", [6]byte{0x42, 0x88, 0x2f, 1, 2, 3}, Vendor{Name: "Extreme Networks", Registered: "Extreme Networks, Inc."}},
		{"nearly a stack's", [6]byte{0x06, 0x04, 0x96, 1, 2, 3}, Vendor{Unknown: Local}},
		{"just after a stack's", [6]byte{0x02, 0x04, 0x97, 0, 0, 0}, Vendor{Unknown: Local}},
		{"another maker's block with the bit set", [6]byte{0x02, 0x00, 0x0c, 1, 2, 3}, Vendor{Unknown: Local}},
		{"multicast like a stack's", [6]byte{0x03, 0x04, 0x96, 1, 2, 3}, Vendor{Unknown: Group}},
		{"multicast", [6]byte{0x01, 0x00, 0x00, 1, 2, 3}, Vendor{Unknown: Group}},
		{"IPv6 multicast, which has both bits", [6]byte{0x33, 0x33, 0, 0, 0, 1}, Vendor{Unknown: Group}},
		{"broadcast", [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, Vendor{Unknown: Group}},
		{"no address", [6]byte{}, Vendor{Unknown: Unassigned}},
		{"next to no address", [6]byte{5: 1}, Vendor{Name: "Example Zero", Registered: "Example Zero"}},
	} {
		if got := r.Lookup(test.mac); got != test.want {
			t.Errorf("%s: %x is %+v, want %+v", test.name, test.mac, got, test.want)
		}
	}
}

func TestVendorString(t *testing.T) {
	t.Parallel()
	for want, v := range map[string]Vendor{
		"Example":           {Name: "Example", Registered: "Example Ltd"},
		"unknown (private)": {Unknown: Private},
		"unknown (local)":   {Unknown: Local},
	} {
		if got := v.String(); got != want {
			t.Errorf("%+v is written %q, want %q", v, got, want)
		}
	}
}

// Some blocks of real lists, which stay with who they were given to.
func TestEmbedded(t *testing.T) {
	t.Parallel()
	r := Embedded()
	if r.Len() < 59_000 {
		t.Errorf("there are %d blocks, want about 60,000", r.Len())
	}
	for name, mac := range map[string][6]byte{
		"Apple":                {0x00, 0x03, 0x93, 1, 2, 3},
		"Cisco Systems":        {0x00, 0x00, 0x0c, 1, 2, 3},
		"Nanoleaf":             {0x00, 0x55, 0xda, 0x51, 2, 3},    // MA-M
		"Datakinetics":         {0x00, 0x50, 0xc2, 0x00, 0x91, 3}, // IAB
		"Mecco":                {0x8c, 0x1f, 0x64, 0xd0, 0xf1, 3}, // MA-S
		"unknown (private)":    {0x00, 0x55, 0xda, 0xf1, 2, 3},
		"unknown (local)":      {0x02, 0x42, 1, 2, 3, 4},
		"unknown (group)":      {0x01, 0x00, 0x5e, 0, 0, 0xfb},
		"unknown (unassigned)": {0xfc, 0xff, 0xff, 1, 2, 3},
	} {
		if got := r.Lookup(mac).String(); got != name {
			t.Errorf("%x belongs to %q, want %q", mac, got, name)
		}
	}
	for b, name := range r.names {
		if strings.EqualFold(name, "IEEE Registration Authority") && b.bits == 24 {
			mac := [6]byte{byte(b.prefix >> 16), byte(b.prefix >> 8), byte(b.prefix), 0, 0, 1}
			if v := r.Lookup(mac); v.Name == "IEEE Registration Authority" {
				t.Errorf("%x belongs to the authority itself", mac)
			}
		}
	}
}

func TestWriteToAndParse(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	n, err := Embedded().WriteTo(&out)
	if err != nil || n != int64(out.Len()) {
		t.Fatalf("WriteTo returns %d and %v after writing %d bytes", n, err, out.Len())
	}
	again := mustParse(t, out.String())
	if len(again.names) != Embedded().Len() {
		t.Fatalf("%d blocks come back as %d", Embedded().Len(), len(again.names))
	}
	for b, name := range Embedded().names {
		if again.names[b] != name {
			t.Errorf("block %x/%d comes back as %q, want %q", b.prefix, b.bits, again.names[b], name)
		}
	}
	// It's what's built in, below the comments: nobody edited the file.
	lines := strings.SplitAfterN(registry, "\n", 4)
	if len(lines) != 4 || strings.HasPrefix(lines[3], "#") || lines[3] != out.String() {
		t.Error("registry.txt isn't what update writes; run go generate ./internal/oui")
	}
}

func TestParseRefusesBadLines(t *testing.T) {
	t.Parallel()
	for _, text := range []string{
		"00000C", "00000C\t", "00000C\t \u200b", "\tExample", "\n", "00000\tExample", "0000000000\tExample", "00000G\tExample",
		"+0000C\tExample", "0x000C\tExample", "00_00C\tExample", strings.Repeat("0", 64) + "\tExample", strings.Repeat("0", 70) + "\tExample",
	} {
		if r, err := parse(strings.NewReader(text)); err == nil {
			t.Errorf("parse(%q) finds %v, want an error", text, r.names)
		}
	}
}

func TestBlocksGivenOutTwice(t *testing.T) {
	t.Parallel()
	a := mustParse(t, "080030\tExample A\n080030\tExample B\n")
	b := mustParse(t, "080030\tExample B\n080030\tExample A\n")
	if diff := cmp.Diff(a.names[block{24, 0x080030}], b.names[block{24, 0x080030}]); diff != "" {
		t.Errorf("the order of the lines matters:\n%s", diff)
	}
}

// Lookup agrees with the plainest way to find the longest prefix.
func TestLookupRandomRegistries(t *testing.T) {
	t.Parallel()
	const digits = "0123456789ABCDEF"
	eachSeed(t, 2_000, func(t *testing.T, rnd *rand.Rand) {
		// Few distinct digits, so that the blocks overlap.
		alphabet := digits[:2+rnd.IntN(3)]
		if rnd.IntN(4) == 0 {
			alphabet = digits
		}
		random := func(n int) string {
			b := []byte{'0', "048C"[rnd.IntN(4)]}
			for len(b) < n {
				b = append(b, alphabet[rnd.IntN(len(alphabet))])
			}
			return string(b)
		}
		r, names := &Registry{names: map[block]string{}}, map[string]string{}
		for i := range 40 {
			prefix, name := random([]int{6, 7, 9}[rnd.IntN(3)]), "Name x"+strings.Repeat("x", i)
			if _, ok := names[prefix]; ok {
				continue
			}
			names[prefix] = name
			if err := r.add(prefix, name); err != nil {
				t.Fatal(err)
			}
		}
		for range 50 {
			hex := random(12)
			var mac [6]byte
			for i := range hex {
				mac[i/2] = mac[i/2]<<4 | byte(strings.IndexByte(digits, hex[i]))
			}
			want := ""
			for prefix, name := range names {
				if strings.HasPrefix(hex, prefix) && (want == "" || len(prefix) > len(longest(names, want))) {
					want = name
				}
			}
			if mac == [6]byte{} {
				want = ""
			}
			if got := r.Lookup(mac); got.Registered != want || (got.Unknown == Unassigned) != (want == "") {
				t.Errorf("%s belongs to %+v, want %q", hex, got, want)
			}
		}
	})
}

// longest returns the prefix that has this name.
func longest(names map[string]string, name string) string {
	for prefix, n := range names {
		if n == name {
			return prefix
		}
	}
	return ""
}
