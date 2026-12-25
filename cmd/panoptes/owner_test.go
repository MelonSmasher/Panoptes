package main

import (
	"strings"
	"testing"
)

func TestOwnerPassword(t *testing.T) {
	t.Parallel()
	if code, _, errs := panoptes(t, nil, "owner-password"); code != 1 || !strings.Contains(errs, "PANOPTES_DB_URL") {
		t.Errorf("without settings, it exits with %d:\n%s", code, errs)
	}
	code, out, errs := panoptes(t, map[string]string{"PANOPTES_DB_URL": "postgres://nobody@127.0.0.1:1/none"}, "owner-password", "--user", "sam")
	if code != 1 || errs != "" || !strings.Contains(out, "Nothing has changed: looking for the owner") {
		t.Errorf("without a database, it exits with %d and says\n%s\n%s", code, out, errs)
	}
}
