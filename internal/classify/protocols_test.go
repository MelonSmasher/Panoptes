package classify

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

var (
	// inProbes is where package probe says what a service speaks: in the service, or in its list of those that speak first.
	inProbes = regexp.MustCompile(`(?m)Protocol(?::| =)\s*"([a-z0-9-]+)"|^\t\{"([a-z0-9-]+)", re\(`)
	// byConstant is where it does so with a constant, and constants are those that could be one.
	byConstant = regexp.MustCompile(`Protocol(?::| =)\s*([a-zA-Z0-9]+)\s*[,}\n]`)
	constants  = regexp.MustCompile(`(?m)^(?:const|\t)\s*([a-zA-Z0-9]+)\s*=\s*"([a-z0-9-]+)"$`)
)

// Whoever teaches the scanner another protocol has to add it here, or nobody could search for it.
func TestProtocols(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("../enrich/probe/*.go")
	if err != nil {
		t.Fatal(err)
	}
	known, values, used := map[string]bool{}, map[string]string{}, map[string]bool{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file) //nolint:gosec // it's one of ours
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range inProbes.FindAllStringSubmatch(string(source), -1) {
			known[m[1]+m[2]] = true
		}
		for _, m := range constants.FindAllStringSubmatch(string(source), -1) {
			values[m[1]] = m[2]
		}
		for _, m := range byConstant.FindAllStringSubmatch(string(source), -1) {
			used[m[1]] = true
		}
	}
	for name := range used {
		if values[name] == "" {
			t.Errorf("a probe says that a service speaks %s, and this test can't tell what that is", name)
		}
		known[values[name]] = true
	}
	// What eyes hear is in there too, because workers ask for it as well.
	for _, p := range []string{"mdns", "netbios", "upnp"} {
		if !known[p] {
			t.Errorf("no worker asks for %s any more, but eyes hear it", p)
		}
	}
	if diff := cmp.Diff(slices.Sorted(maps.Keys(known)), Protocols()); diff != "" {
		t.Errorf("what can be searched for isn't what scans find (-scans +search):\n%s", diff)
	}
	for _, p := range Protocols() {
		if len(ProtocolSpellings(p)) == 0 {
			t.Errorf("the pages have no word for %s", p)
		}
	}
	for _, p := range ProtocolsOverTLS() {
		if plain, ok := strings.CutSuffix(p, OverTLS); !ok || protocols[plain] == nil || len(ProtocolSpellings(p)) < 2 {
			t.Errorf("%s isn't one of them over TLS", p)
		}
	}
}
