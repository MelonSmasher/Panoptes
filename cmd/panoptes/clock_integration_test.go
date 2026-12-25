//go:build integration

package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// The command says whether there's doubt about the date, and only today's ends it.
func TestIntegrationClockCommand(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	today := time.Now().UTC()
	const doubt = "Somebody has to say that the date in UTC is right"
	if _, err := d.Owner(t).Exec(t.Context(), `UPDATE clock_state SET trusted = '2020-01-05', last = '2020-01-05'`); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what      string
		args      []string
		code      int
		says, not string
	}{
		{"after a jump of years", nil, 0, "the last day without doubt was 2020-01-05", ""},
		{"with last week's date", []string{"--today", today.AddDate(0, 0, -7).Format(time.DateOnly)}, 0, "Nothing was confirmed", ""},
		{"with no date", []string{"--today", "tomorrow"}, 1, "isn't a date such as 2026-12-24", ""},
		{"after both", nil, 0, doubt, ""},
		{"with today's date", []string{"--today", today.Format(time.DateOnly)}, 0, "what's old is judged by", doubt},
	} {
		var out, errs bytes.Buffer
		env := func(k string) (string, bool) {
			v, ok := map[string]string{"PANOPTES_DB_URL": d.AppURL}[k]
			return v, ok
		}
		code := run(t.Context(), append([]string{"clock"}, c.args...), env, strings.NewReader(""), &out, &errs)
		if said := out.String() + errs.String(); code != c.code || !strings.Contains(said, c.says) || c.not != "" && strings.Contains(said, c.not) {
			t.Errorf("%s, it ends with %d and says %q, want %d and %q", c.what, code, said, c.code, c.says)
		}
	}
}
