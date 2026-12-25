//go:build netns

package rules_test

import (
	"fmt"
	"math/rand/v2"
	"os/exec"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/melonsmasher/panoptes/internal/hostguard/rules"
	"github.com/melonsmasher/panoptes/internal/netnstest"
)

func nft(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "nft", args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("nft %s: %v\n%s\n%s", strings.Join(args, " "), err, out, stdin)
	}
	return string(out)
}

// TestNetnsEveryHostLoads: nft takes the table for any valid host, in place of the table
// for any other. Swapping only the rules inside the chains ends in the same table as
// starting over, which is what lets the guard replace a table without a gap.
func TestNetnsEveryHostLoads(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	const start = "add table inet " + rules.TableName + "\n"
	check := func(what string, h rules.Host) {
		t.Helper()
		table, err := rules.Table(h)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		list := func() string { return nft(t, "", "--stateless", "list", "table", "inet", rules.TableName) }
		nft(t, start+"flush table inet "+rules.TableName+"\n"+table, "-f", "-")
		swapped := list()
		nft(t, start+"delete table inet "+rules.TableName+"\n"+table, "-f", "-")
		if diff := cmp.Diff(list(), swapped); diff != "" {
			t.Fatalf("%s: swapping the rules left something behind (-new table +swapped):\n%s", what, diff)
		}
	}
	for _, ex := range examples {
		check(ex.file, ex.host)
	}
	forSeeds(t, 100, func(seed uint64, r *rand.Rand) {
		check(fmt.Sprintf("seed %d", seed), randomHost(r))
	})
}
