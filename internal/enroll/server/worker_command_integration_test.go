//go:build integration

package server_test

import (
	"errors"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/roles"
)

// Someone adds a worker on the command line, and runs what that prints.
func TestIntegrationAddWorker(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	env := map[string]string{"PANOPTES_DB_URL": i.DB.AppURL, "PANOPTES_ENROLL_CA": i.CA.PEM, "PANOPTES_ENROLL_URL": i.URL}
	add := func(r server.AddWorkerRequest) (string, error) {
		var out strings.Builder
		err := server.AddWorker(t.Context(), roles.NewSettings(func(name string) (string, bool) { v, ok := env[name]; return v, ok }), r, &out)
		return out.String(), err
	}
	printed := regexp.MustCompile(`panoptes-worker enroll --server (\S+) --token (\S+)`)
	dir := filepath.Join(t.TempDir(), "worker")
	enroll := func(output string) client.Identity {
		t.Helper()
		m := printed.FindStringSubmatch(output)
		if m == nil {
			t.Fatalf("there's no command in\n%s", output)
		}
		id, err := client.EnrollWorker(t.Context(), client.WorkerRequest{Dir: dir, Server: m[1], Token: m[2], Replace: true})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	out, err := add(server.AddWorkerRequest{Name: "Scanner"})
	if err != nil {
		t.Fatal(err)
	}
	first := enroll(out)
	if !strings.Contains(out, "DMZ, Home") || !slices.Equal(first.AddressSpaceIDs, []string{"dmz", "home"}) {
		t.Errorf("a new worker is for %v, and it says\n%s", first.AddressSpaceIDs, out)
	}
	if out, err = add(server.AddWorkerRequest{Name: " Scanner ", Spaces: []string{"home"}}); err != nil {
		t.Fatal(err)
	}
	if again := enroll(out); again.WorkerID != first.WorkerID || !slices.Equal(again.AddressSpaceIDs, []string{"home"}) {
		t.Errorf("the second time it's %s for %v, want %s for home", again.WorkerID, again.AddressSpaceIDs, first.WorkerID)
	}
	if out, err = add(server.AddWorkerRequest{Name: "Scanner"}); err != nil || !strings.Contains(out, "address spaces Home.") {
		t.Errorf("a new token alone changes what it's for: %v\n%s", err, out)
	}
	if _, err := add(server.AddWorkerRequest{Name: "Scanner", Spaces: []string{"nowhere"}}); !errors.Is(err, server.ErrNoAddressSpace) {
		t.Errorf("an address space that isn't there: %v", err)
	}
	if _, err := add(server.AddWorkerRequest{Name: ""}); !errors.Is(err, server.ErrBadWorkerName) {
		t.Errorf("without a name: %v", err)
	}
	delete(env, "PANOPTES_ENROLL_URL")
	if _, err := add(server.AddWorkerRequest{Name: "Scanner"}); err == nil || !strings.Contains(err.Error(), "ENROLL_URL") {
		t.Errorf("without a setting: %v", err)
	}
}
