package trends

import (
	"context"
	"log/slog"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/roles"
)

func TestRoleSettings(t *testing.T) {
	t.Parallel()
	good := map[string]string{"PANOPTES_DB_URL": "postgres://127.0.0.1:9/x", "PANOPTES_HEALTH_ADDR": "127.0.0.1:0"}
	for says, env := range map[string]map[string]string{
		"PANOPTES_DB_URL":           {"PANOPTES_DB_URL": ""},
		"PANOPTES_TRENDS_EVERY":     {"PANOPTES_TRENDS_EVERY": "1s"},
		"PANOPTES_TRENDS_KEPT_DAYS": {"PANOPTES_TRENDS_KEPT_DAYS": "0"},
		"opensearch":                {"PANOPTES_OPENSEARCH_URL": "x"},
	} {
		all := maps.Clone(good)
		maps.Copy(all, env)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		err := roles.Serve(ctx, []roles.Role{Role()}, roles.NewSettings(func(name string) (string, bool) { v, ok := all[name]; return v, ok }), slog.New(slog.DiscardHandler))
		cancel()
		if err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("with %v: %v, want it to name %s", env, err, says)
		}
	}
}
