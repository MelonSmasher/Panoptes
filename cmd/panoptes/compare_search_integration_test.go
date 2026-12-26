//go:build integration

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// The command leaves a request for the role indexer, whether there has been a comparison or not.
func TestIntegrationCompareSearchCommand(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	env := func(k string) (string, bool) {
		v, ok := map[string]string{"PANOPTES_DB_URL": d.AppURL}[k]
		return v, ok
	}
	for _, what := range []string{"the first time", "another time"} {
		var out, errs bytes.Buffer
		code := run(t.Context(), []string{"compare-search"}, env, strings.NewReader(""), &out, &errs)
		if said := out.String() + errs.String(); code != 0 || !strings.Contains(said, "begins within a minute") {
			t.Errorf("%s, it ends with %d and says %q", what, code, said)
		}
		var asked int
		if err := d.App.QueryRow(t.Context(), `SELECT count(*) FROM search_comparison WHERE requested_at > now() - interval '1 minute'`).Scan(&asked); err != nil || asked != 1 {
			t.Errorf("%s, there are %d requests, %v", what, asked, err)
		}
		if _, err := d.App.Exec(t.Context(), `UPDATE search_comparison SET requested_at = NULL, finished_at = now()`); err != nil {
			t.Fatal(err)
		}
	}
}
