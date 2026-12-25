package hostindex

import (
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/query"
)

func TestSupportWindow(t *testing.T) {
	now := time.Date(2027, 8, 31, 23, 59, 59, 0, time.UTC)
	for _, v := range []string{"ending", "ended", "paid"} {
		q := query.Parse("support:"+v, query.Options{Phase: 6, WindowDays: 30})
		search, err := Compile(q, Options{Now: now})
		if err != nil {
			t.Fatal(err)
		}
		got := string(JSON(search.Query))
		if !strings.Contains(got, "2027-08-31") || strings.Contains(got, "2028-02-29") != (v == "ending") || strings.Contains(got, "support_regular") != (v != "ended") || strings.Contains(got, "last_seen") || strings.Contains(got, "support_end") != (v != "ending") {
			t.Error(got)
		}
	}
}
