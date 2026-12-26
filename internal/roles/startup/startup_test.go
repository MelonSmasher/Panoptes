package startup_test

import (
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"github.com/melonsmasher/panoptes/internal/roles/startup"
)

func TestItsOnlyQuietAtFirst(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p := startup.Begin()
		for _, want := range []slog.Level{slog.LevelInfo, slog.LevelInfo, slog.LevelWarn} {
			if got := p.Level(); got != want {
				t.Errorf("it's %v, want %v", got, want)
			}
			time.Sleep(29 * time.Second)
		}
	})
	if got := (startup.Phase{}).Level(); got != slog.LevelWarn {
		t.Errorf("without a beginning, it's %v", got)
	}
}
