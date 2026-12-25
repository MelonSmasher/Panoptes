//go:build netns

package hostguard

import (
	"errors"
	"log/slog"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/hostguard/status"
	"github.com/melonsmasher/panoptes/internal/netnstest"
)

// The tests here are about keeping a table in place, whatever is in it, so this one is
// small. Its interfaces don't exist: /proc/sys is read-only in the test containers, so
// the guard couldn't set anything on real ones. The VM tests cover that.
var testTable = Table{Name: "panoptes_test", Text: `
table inet panoptes_test {
	# A comment, which nft doesn't print.
	chain forward {
		type filter hook forward priority filter - 10; policy accept;
		iifname { "test20", "test10" } counter drop
		iifname "testbr" goto other
	}
	chain other {
		ip daddr 192.0.2.1/32 accept
		counter drop
	}
}
`}

func TestNetnsGuardPutsTheTableBack(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	g := &Guard{Table: testTable, VLANs: []string{"test10", "test20"}, Management: []string{"mgmt0"}}
	startGuard(t, g)
	want := mustNFT(t, "--stateless", "list", "table", "inet", testTable.Name)
	if !strings.Contains(want, `iifname "testbr" goto other`) {
		t.Fatalf("the table isn't in place:\n%s", want)
	}
	s, err := status.Read(g.StatusDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.RuleSet) != 64 || !s.Guards("test10") || !s.Guards("test20") {
		t.Errorf("status lacks the rule set's hash or an interface: %+v", s)
	}
	if len(s.Management) != 1 || s.Management[0] != "mgmt0" {
		t.Errorf("status has the management interfaces %v", s.Management)
	}

	table := testTable.Name
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"everything flushed", []string{"flush", "ruleset"}},
		{"table deleted", []string{"delete", "table", "inet", table}},
		{"rules flushed", []string{"flush", "table", "inet", table}},
		{"rule put first", []string{"insert", "rule", "inet", table, "forward", "accept"}},
		{"rule added", []string{"add", "rule", "inet", table, "other", "accept"}},
		{"chain added", []string{"add", "chain", "inet", table, "extra"}},
		{"set added", []string{"add", "set", "inet", table, "extra", "{ type ipv4_addr; }"}},
		{"policy changed", []string{"chain", "inet", table, "forward", "{ policy drop; }"}},
		{"table switched off", []string{"add", "table", "inet", table, "{ flags dormant; }"}},
	} {
		mustNFT(t, tc.args...)
		eventually(t, tc.name+": the table to be back", func() bool {
			got, err := testTable.listing(t.Context())
			return err == nil && got == want
		})
		eventually(t, tc.name+": a good status", func() bool {
			_, err := status.Read(g.StatusDir)
			return err == nil
		})
	}
}

// TestNetnsGuardLeavesOtherTablesAlone: Docker's and the administrator's rules aren't the
// guard's business.
func TestNetnsGuardLeavesOtherTablesAlone(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	mustNFT(t, "add", "table", "ip", "other")
	mustNFT(t, "add", "chain", "ip", "other", "forward", "{ type filter hook forward priority 0; policy drop; }")
	mustNFT(t, "add", "rule", "ip", "other", "forward", "ip", "daddr", "198.51.100.1", "accept")
	want := mustNFT(t, "list", "table", "ip", "other")
	g := &Guard{Table: testTable}
	startGuard(t, g)
	mustNFT(t, "delete", "table", "inet", testTable.Name)
	eventually(t, "the table to be back", func() bool {
		_, err := testTable.listing(t.Context())
		return err == nil
	})
	if got := mustNFT(t, "list", "table", "ip", "other"); got != want {
		t.Errorf("another table changed from:\n%s\nto:\n%s", want, got)
	}
}

// TestNetnsGuardFailuresShow: whatever goes wrong, the eye sees it.
func TestNetnsGuardFailuresShow(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	g := &Guard{Table: testTable}
	stop := startGuard(t, g)

	// nft is gone, so the guard can't tell whether the table is in place. A new interface
	// makes it look.
	ip, err := exec.LookPath("ip")
	if err != nil {
		t.Fatal(err)
	}
	t.Run("without nft", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		netnstest.Run(t, ip, "link", "add", "trigger", "type", "dummy")
		eventually(t, "a failed status", func() bool {
			_, err := status.Read(g.StatusDir)
			return errors.Is(err, status.ErrFailed)
		})
	})
	eventually(t, "a good status, once nft is back", func() bool {
		_, err := status.Read(g.StatusDir)
		return err == nil
	})

	if err := stop(); err != nil {
		t.Errorf("Run = %v after a normal stop, want nil", err)
	}
	if _, err := status.Read(g.StatusDir); !errors.Is(err, status.ErrFailed) {
		t.Errorf("status after stopping: %v, want ErrFailed", err)
	}
	if _, err := testTable.listing(t.Context()); err != nil {
		t.Errorf("the table went away with the guard: %v", err)
	}
}

func TestNetnsGuardRefusesATableThatDoesntLoad(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	g := &Guard{
		Table:     Table{Name: "panoptes_test", Text: "table inet panoptes_test { chain forward { nonsense } }"},
		StatusDir: t.TempDir(),
		Log:       slog.New(slog.NewTextHandler(t.Output(), nil)),
		Ready:     func() { t.Error("ready, with a table that doesn't load") },
	}
	if err := g.Table.Check(t.Context()); err == nil {
		t.Error("Check accepted it")
	}
	if err := g.Run(t.Context()); err == nil {
		t.Error("Run returned no error")
	}
	if _, err := status.Read(g.StatusDir); !errors.Is(err, status.ErrFailed) {
		t.Errorf("status: %v, want ErrFailed", err)
	}
	if out := mustNFT(t, "list", "ruleset"); out != "" {
		t.Errorf("something was loaded:\n%s", out)
	}
}

// TestNetnsCheckHasNoEffect: checking a table never touches the rules in use.
func TestNetnsCheckHasNoEffect(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	if err := testTable.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	if out := mustNFT(t, "list", "ruleset"); out != "" {
		t.Errorf("Check loaded something:\n%s", out)
	}
}

// TestNetnsWatchSeesInterfaces: a VLAN interface that appears needs its ARP settings
// right away, not at the next tick.
func TestNetnsWatchSeesInterfaces(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	changed, broken, err := watch(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	netnstest.Run(t, "ip", "link", "add", "test10", "type", "dummy")
	select {
	case <-changed:
	case err := <-broken:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Error("no signal for a new interface")
	}
}
