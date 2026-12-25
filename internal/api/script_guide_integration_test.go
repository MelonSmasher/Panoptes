//go:build integration

package api

import (
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/indexer"
)

// People copy what's in the guide, so it's run here as it stands.
func TestIntegrationTheGuideForScripts(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.organizations()
	var want []string
	for n := range 12 {
		ip := fmt.Sprintf("192.0.2.%d", n)
		x.store(searchable("acme", fmt.Sprintf("d%02d", n), time.Duration(n)*time.Hour, func(d *indexer.Device) {
			d.Bindings = []indexer.Binding{has(indexer.Ref{ID: "main", Name: "main"}, ip, true)}
		}))
		want = append(want, ip)
	}
	_, secret := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{})
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".panoptes-key"), []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(home, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.web.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../docs/scripts.md")
	if err != nil {
		t.Fatal(err)
	}
	run := func(program, code string) string {
		t.Helper()
		code = strings.NewReplacer("https://panoptes.example.com", f.web.URL, "port:22", "", `"limit": 100`, `"limit": 5`).Replace(code)
		cmd := exec.CommandContext(t.Context(), program, "-c", code) //nolint:gosec // it's from the guide
		cmd.Dir, cmd.Env = home, append(os.Environ(), "HOME="+home, "SSL_CERT_FILE="+ca, "CURL_CA_BUNDLE="+ca)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Errorf("%v from %s\n%s", err, code, out)
		}
		return string(out)
	}
	blocks := regexp.MustCompile("(?s)```(sh|python)\n(.*?)```").FindAllStringSubmatch(string(raw), -1)
	if len(blocks) != 4 {
		t.Fatalf("the guide has %d examples; look at what this test does with them", len(blocks))
	}
	for _, b := range blocks {
		code := b[2]
		switch {
		case b[1] == "python":
			var got []string
			for line := range strings.Lines(run("python3", code)) {
				got = append(got, strings.TrimSpace(line)) // they have no names
			}
			if strings.Join(got, " ") != strings.Join(want, " ") {
				t.Errorf("going through all pages finds %v", got)
			}
		case strings.Contains(code, "/export"):
			run("sh", code)
			file, _ := os.ReadFile(filepath.Join(home, "devices.csv"))
			if lines := strings.Split(strings.TrimSpace(string(file)), "\n"); len(lines) != 14 || !strings.HasPrefix(lines[13], "end,12,12,") {
				t.Errorf("the file is\n%s", file)
			}
		default:
			if got := run("sh", code); !strings.Contains(got, `"found":12`) {
				t.Errorf("%s says %s", code, got)
			}
		}
	}
}
