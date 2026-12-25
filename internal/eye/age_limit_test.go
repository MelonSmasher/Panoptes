package eye

import (
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestOutboxAgeLimit(t *testing.T) {
	var log strings.Builder
	o := Options{Log: slog.New(slog.NewTextHandler(&log, nil)), OutboxAge: 9 * 24 * time.Hour}
	o.limitAge()
	if o.OutboxAge != 7*24*time.Hour || o.ageNotice == "" || !strings.Contains(log.String(), o.ageNotice) {
		t.Fatalf("age %s, state %q, log %s", o.OutboxAge, o.ageNotice, log.String())
	}
}
