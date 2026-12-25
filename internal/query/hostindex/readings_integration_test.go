//go:build integration

package hostindex

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/query"
)

func TestIntegrationReadingClock(t *testing.T) {
	x := newIndex(t, 7)
	x.store(map[string]json.RawMessage{
		"meter": json.RawMessage(`{"reading":{"toner":[14.999,60],"power":"battery","runtime":[9],"volume":[90],"ink":[12]}}`),
		"old":   json.RawMessage(`{"reading":{"snmp":"stale"}}`),
	})
	for _, text := range []string{"power:battery", "runtime:<10", "ink:<15", "toner:<15", "volume:>=90", "snmp:stale"} {
		q := query.Parse(text, query.Options{Phase: 7})
		s, err := Compile(q, Options{Now: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		ids, err := x.find(s.Query)
		want := "meter"
		if text == "snmp:stale" {
			want = "old"
		}
		if err != nil || len(ids) != 1 || ids[0] != want {
			t.Errorf("%s found %v, want %s: %v", text, ids, want, err)
		}
	}
}
