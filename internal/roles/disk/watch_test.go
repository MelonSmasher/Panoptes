package disk

import (
	"bytes"
	"log/slog"
	"math"
	"strings"
	"testing"
)

// The first look at a disk can't tell how soon it's full, and the log mustn't have an error in place of that.
func TestLogOfADiskThatFillsUp(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		days float64
		want string
	}{"nobody can tell": {math.Inf(1), ""}, "it's known": {3.7, `"days_left":3`}} {
		var out bytes.Buffer
		slog.New(slog.NewJSONHandler(&out, nil)).Warn("a disk is filling up", filling(Sample{Holds: []string{Database}}, Forecast{Days: c.days})...)
		if got := out.String(); strings.Contains(got, "ERROR") || strings.Contains(got, "days_left") != (c.want != "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: the log says %s", name, got)
		}
	}
}
