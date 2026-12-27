package api

import (
	"context"
	"time"
)

// TendGearAt is TendGear at a time that somebody else's clock says. It's for
// tests of other packages, which tell a story of many days. From then on, that's the time for the whole server.
func (s *Server) TendGearAt(ctx context.Context, at time.Time) error {
	s.now = func() time.Time { return at }
	return s.TendGear(ctx)
}
