//go:build vm

package vmtest

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
)

const (
	// The tools the test drives, resolved through the guest's PATH.
	ip  = "ip"
	nft = "nft"

	vethA       = "pnvm-smoke-a"
	vethB       = "pnvm-smoke-b"
	nftTable    = "panoptes_vm_smoke"
	ruleComment = "panoptes-vm-smoke"
)

// TestVMSmoke qualifies the VM harness: it runs as root inside the VM and can
// drive the guest kernel's networking with the ip and nft binaries.
//
// PANOPTES_VM_SMOKE_FAIL=1 makes it fail on purpose after everything else
// passed, to show that a failing test makes run-test.sh exit 1.
func TestVMSmoke(t *testing.T) {
	RequireGuest(t)
	if uid := os.Geteuid(); uid != 0 {
		t.Fatalf("euid = %d, want 0: VM tests run as root in the guest", uid)
	}
	for _, tool := range []string{ip, nft} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("%s is not installed in the VM image (deploy/vm/Dockerfile): %v", tool, err)
		}
	}

	// A veth pair, both ends up.
	run(t, nil, ip, "link", "add", vethA, "type", "veth", "peer", "name", vethB)
	t.Cleanup(func() { _ = command(context.Background(), ip, "link", "del", vethA).Run() })
	run(t, nil, ip, "link", "set", vethA, "up")
	run(t, nil, ip, "link", "set", vethB, "up")
	for _, name := range []string{vethA, vethB} {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			t.Fatalf("interface %s after creating the pair: %v", name, err)
		}
		if iface.Flags&net.FlagUp == 0 {
			t.Errorf("interface %s is not up: %v", name, iface.Flags)
		}
	}
	if out := run(t, nil, ip, "-details", "-oneline", "link", "show", "dev", vethA); !strings.Contains(out, " veth ") {
		t.Errorf("ip link show %s does not report a veth:\n%s", vethA, out)
	}

	// An nftables table with one rule on that veth, read back as JSON.
	ruleset := `table inet ` + nftTable + ` {
	chain input {
		type filter hook input priority filter; policy accept;
		iifname "` + vethA + `" tcp dport 9 counter drop comment "` + ruleComment + `"
	}
}
`
	run(t, strings.NewReader(ruleset), nft, "-f", "-")
	t.Cleanup(func() { _ = command(context.Background(), nft, "delete", "table", "inet", nftTable).Run() })

	rules := nftRules(t, run(t, nil, nft, "-json", "list", "table", "inet", nftTable))
	if len(rules) != 1 {
		t.Fatalf("table inet %s has %d rules, want 1: %+v", nftTable, len(rules), rules)
	}
	r := rules[0]
	if r.Family != "inet" || r.Table != nftTable || r.Chain != "input" || r.Comment != ruleComment {
		t.Errorf("rule = family %q table %q chain %q comment %q, want inet %s input %s",
			r.Family, r.Table, r.Chain, r.Comment, nftTable, ruleComment)
	}
	expr := string(r.Expr)
	for _, want := range []string{`"` + vethA + `"`, `"drop"`, `"counter"`} {
		if !strings.Contains(expr, want) {
			t.Errorf("rule expressions lack %s: %s", want, expr)
		}
	}

	// Clean up explicitly and check both are gone. The t.Cleanup calls above
	// only matter if the test stopped early.
	run(t, nil, nft, "delete", "table", "inet", nftTable)
	if err := command(t.Context(), nft, "list", "table", "inet", nftTable).Run(); err == nil {
		t.Errorf("table inet %s still exists after deleting it", nftTable)
	}
	run(t, nil, ip, "link", "del", vethA)
	for _, name := range []string{vethA, vethB} {
		if _, err := net.InterfaceByName(name); err == nil {
			t.Errorf("interface %s still exists after deleting the pair", name)
		}
	}

	if os.Getenv("PANOPTES_VM_SMOKE_FAIL") == "1" {
		t.Error("PANOPTES_VM_SMOKE_FAIL=1: failing on purpose to qualify the harness")
	}
}

// command builds a command for one of the tools the test drives.
func command(ctx context.Context, tool string, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, tool, args...) //nolint:gosec // G204: tool is the ip or nft constant; args are test constants.
}

// run executes tool with args, feeding it stdin, and returns its stdout. It
// fails the test, with stderr, if the command fails.
func run(t *testing.T, stdin io.Reader, tool string, args ...string) string {
	t.Helper()
	cmd := command(t.Context(), tool, args...)
	cmd.Stdin = stdin
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s %s: %v\n%s", tool, strings.Join(args, " "), err, stderr.Bytes())
	}
	return stdout.String()
}

type nftRule struct {
	Family  string          `json:"family"`
	Table   string          `json:"table"`
	Chain   string          `json:"chain"`
	Comment string          `json:"comment"`
	Expr    json.RawMessage `json:"expr"`
}

// nftRules returns the rules in `nft --json list ...` output.
func nftRules(t *testing.T, listing string) []nftRule {
	t.Helper()
	var doc struct {
		Nftables []struct {
			Rule *nftRule `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(listing), &doc); err != nil {
		t.Fatalf("parsing nft JSON: %v\n%s", err, listing)
	}
	var rules []nftRule
	for _, obj := range doc.Nftables {
		if obj.Rule != nil {
			rules = append(rules, *obj.Rule)
		}
	}
	return rules
}
