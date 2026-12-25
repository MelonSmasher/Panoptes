//go:build integration

package dbtest_test

import (
	"testing"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

func TestIntegrationWork(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	d.Analyze(t)
	const series = `generate_series(1, $1::integer)`
	few := dbtest.Work(t, d.App, `SELECT count(*) FROM `+series+` a JOIN `+series+` b ON a = b`, 300)
	// Nothing but comparing each with each can answer this.
	many := dbtest.Work(t, d.App, `SELECT count(*) FROM `+series+` a JOIN `+series+` b ON a + b = 7 OR a * b = 12`, 300)
	if few < 600 || few > 3000 || many < 300*300 {
		t.Errorf("it's %d rows for a join by value, and %d for comparing 300 with 300", few, many)
	}
}
