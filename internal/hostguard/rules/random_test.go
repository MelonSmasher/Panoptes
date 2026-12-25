package rules_test

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/hostguard/rules"
)

// The property tests run a fixed set of seeds by default, so that a train's result never
// depends on luck. To explore others:
//
//	PANOPTES_SEED_OFFSET=1000000 PANOPTES_SEED_ROUNDS=50000 \
//	  go test -tags netns -run 'TestProperty|TestNetnsEvery' ./internal/hostguard/rules
//
// A failure prints its seed.
func forSeeds(t *testing.T, rounds uint64, f func(seed uint64, r *rand.Rand)) {
	t.Helper()
	first := uint64(0)
	for name, value := range map[string]*uint64{"PANOPTES_SEED_OFFSET": &first, "PANOPTES_SEED_ROUNDS": &rounds} {
		if s := os.Getenv(name); s != "" {
			n, err := strconv.ParseUint(s, 10, 64)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			*value = n
		}
	}
	for i := range rounds {
		f(first+i, rand.New(rand.NewPCG(first+i, 0)))
	}
}

// some returns up to most values made by f, without repeats.
func some[T comparable](r *rand.Rand, least, most int, f func() T) []T {
	var out []T
	seen := map[T]bool{}
	for want := least + r.IntN(most-least+1); len(out) < want; {
		if v := f(); !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func randomAddr(r *rand.Rand) netip.Addr {
	if r.IntN(2) == 0 {
		return netip.AddrFrom4([4]byte{198, 51, 100, byte(r.Uint32())})
	}
	b := addr("2001:db8::").As16()
	for i := 4; i < 16; i++ {
		b[i] = byte(r.Uint32())
	}
	return netip.AddrFrom16(b)
}

// randomHost returns a host that has to be valid, with names as odd as they're allowed
// to be.
func randomHost(r *rand.Rand) rules.Host {
	const first, rest = "abcXYZ019", "abcXYZ019_.-"
	names := some(r, 8, 16, func() string {
		b := []byte{first[r.IntN(len(first))]}
		for range r.IntN(15) {
			b = append(b, rest[r.IntN(len(rest))])
		}
		return string(b)
	})
	take := func(n int) []string {
		out := names[:n:n]
		names = names[n:]
		return out
	}
	bridge := take(1)[0]
	h := rules.Host{Management: take(1 + r.IntN(3))}
	h.VLANs = take(r.IntN(len(names) + 1))
	if r.IntN(5) == 0 {
		return h
	}
	endpoint := func() netip.AddrPort {
		return netip.AddrPortFrom(randomAddr(r), uint16(1+r.IntN(65535)))
	}
	h.Worker = &rules.Worker{
		Bridge:    bridge,
		NATS:      some(r, 1, 3, endpoint),
		Agent:     some(r, 1, 3, endpoint),
		Resolvers: some(r, 0, 3, func() netip.Addr { return randomAddr(r) }),
		Central:   some(r, 0, 4, func() netip.Addr { return randomAddr(r) }),
		VLANs:     h.VLANs[:r.IntN(len(h.VLANs)+1)],
		Routed: some(r, 0, 6, func() rules.Route {
			a := randomAddr(r)
			p, err := a.Prefix(8 + r.IntN(a.BitLen()-7))
			if err != nil {
				panic(err)
			}
			return rules.Route{To: p, Interface: h.Management[r.IntN(len(h.Management))]}
		}),
	}
	return h
}

// TestPropertyInterfaceNamesStayNames: whatever an interface is called, either the
// configuration is refused, or the table has the name in quotes and nowhere else.
func TestPropertyInterfaceNamesStayNames(t *testing.T) {
	t.Parallel()
	inQuotes := regexp.MustCompile(`"[^"\n]*"`)
	base := rules.Host{Management: []string{"eno1"}, VLANs: []string{"X"}}
	shape := func(vlan string) (string, []string, error) {
		h := base
		h.VLANs = []string{vlan}
		table, err := rules.Table(h)
		return inQuotes.ReplaceAllString(table, `""`), inQuotes.FindAllString(table, -1), err
	}
	want, _, err := shape("X")
	if err != nil {
		t.Fatal(err)
	}
	const alphabet = "ab1._-\"'*{}#;\\/$@ \n\t\x00\xff:,"
	accepted := 0
	forSeeds(t, 20000, func(seed uint64, r *rand.Rand) {
		b := make([]byte, r.IntN(18))
		for i := range b {
			// Mostly ordinary characters, so that some names are accepted.
			b[i] = alphabet[r.IntN(6)]
			if r.IntN(12) == 0 {
				b[i] = alphabet[r.IntN(len(alphabet))]
			}
		}
		got, names, err := shape(string(b))
		if err != nil {
			return
		}
		accepted++
		if got != want {
			t.Fatalf("seed %d: the name %q changed the table:\n%s", seed, b, got)
		}
		for _, name := range names {
			if name != fmt.Sprintf("%q", b) || strings.ContainsAny(name, "*\\") {
				t.Fatalf("seed %d: the name %q became %s", seed, b, name)
			}
		}
	})
	if accepted == 0 {
		t.Error("no name was accepted, so nothing was tested")
	}
}

// TestPropertyRandomHostsAreValid keeps randomHost honest for the tests that rely on it.
func TestPropertyRandomHostsAreValid(t *testing.T) {
	t.Parallel()
	forSeeds(t, 2000, func(seed uint64, r *rand.Rand) {
		if err := randomHost(r).Validate(); err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
	})
}
