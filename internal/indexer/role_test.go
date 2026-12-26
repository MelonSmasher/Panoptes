package indexer

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/roles"
	"github.com/melonsmasher/panoptes/internal/roles/startup/startuptest"
)

// serve runs the role for a moment with these settings, and returns what it said.
func serve(t *testing.T, env map[string]string) (log string, err error) {
	t.Helper()
	settings := roles.NewSettings(func(name string) (string, bool) {
		if name == "PANOPTES_HEALTH_ADDR" {
			return "127.0.0.1:0", true
		}
		v, ok := env[name]
		return v, ok
	})
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	var b strings.Builder // Serve has returned before it's read
	err = roles.Serve(ctx, []roles.Role{Role()}, settings, slog.New(slog.NewTextHandler(&b, nil)))
	return b.String(), err
}

// An installation without OpenSearch still runs, and says what it's missing.
func TestRoleWithoutOpenSearch(t *testing.T) {
	t.Parallel()
	log, err := serve(t, nil)
	if err != nil {
		t.Errorf("it doesn't run: %v", err)
	}
	if !strings.Contains(log, "PANOPTES_OPENSEARCH_URL isn't set") {
		t.Errorf("it doesn't say that there's no search:\n%s", log)
	}
}

// The bus comes up a moment later than whoever reads from it.
func TestNoBusIsNoWarningAtFirst(t *testing.T) {
	t.Parallel()
	nc := startuptest.NoBus(t)
	startuptest.QuietAtFirst(t, "indexing is held up; triggers wait in NATS", func(t *testing.T, log *slog.Logger) func(context.Context) {
		x, err := New(newMemory(), nil, nil, nc, Config{}, log)
		if err != nil {
			t.Fatal(err)
		}
		return x.consume
	})
}

func TestRoleSettings(t *testing.T) {
	t.Parallel()
	_, err := serve(t, map[string]string{"PANOPTES_OPENSEARCH_URL": "http://127.0.0.1:9", "PANOPTES_SEARCH_SHARDS": "none"})
	if err == nil {
		t.Fatal("it runs with bad settings")
	}
	for _, name := range []string{"PANOPTES_DB_URL", "PANOPTES_NATS_URL", "PANOPTES_SEARCH_SHARDS"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("the error doesn't mention %s: %v", name, err)
		}
	}
}
