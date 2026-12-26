// Package startup says how loud to be about something that isn't there yet.
//
// Everything starts at once, and the message bus has its streams a moment after whoever reads them asks for the first time. That's
// nothing to warn anybody about, unless it lasts.
package startup

import (
	"log/slog"
	"time"
)

// grace is how long the others may take. A first start has taken a few seconds.
const grace = 30 * time.Second

// Phase is the first while after something has started.
type Phase struct{ until time.Time }

// Begin is for whoever starts now.
func Begin() Phase { return Phase{time.Now().Add(grace)} }

// Level is how to log that something else isn't there: as information at first, and as a warning once it should have been.
func (p Phase) Level() slog.Level {
	if time.Now().Before(p.until) {
		return slog.LevelInfo
	}
	return slog.LevelWarn
}
