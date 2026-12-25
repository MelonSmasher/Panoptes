package hostindex

import (
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/query"
)

func TestReadingClock(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	for _, s := range []string{"toner:<15", "ink:<15", "power:battery", "runtime:<10", "volume:>=90", "snmp:stale"} {
		q := query.Parse(s, query.Options{Phase: 7, WindowDays: 30})
		if q.Err() != nil {
			t.Error(q.Err())
			continue
		}
		c, err := Compile(q, Options{Now: now})
		if err != nil || strings.Contains(string(JSON(c.Query)), "_until") || !strings.Contains(string(JSON(c.Query)), "reading.") || strings.Contains(q.Normalized, "last_seen") {
			t.Error(s, q.Normalized, c, err)
		}
	}
	if query.Default().Lookup("memory") != nil {
		t.Fatal("memory is not searchable")
	}
}
