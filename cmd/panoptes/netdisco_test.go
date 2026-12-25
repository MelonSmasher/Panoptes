package main

import (
	"strings"
	"testing"
)

// What becomes of the files is tested in internal/netdisco. This is about what's around that.
func TestNetdiscoImport(t *testing.T) {
	t.Parallel()
	if code, _, errs := panoptes(t, nil, "netdisco-import"); code != 1 || !strings.Contains(errs, "PANOPTES_DB_URL") {
		t.Errorf("without settings, it exits with %d:\n%s", code, errs)
	}
	// It looks at what it's given before it needs the database.
	code, out, errs := panoptes(t, map[string]string{"PANOPTES_DB_URL": "postgres://nobody@127.0.0.1:1/none"}, "netdisco-import", "--eye", "East", "--apply", "CODE")
	if code != 1 || errs != "" || !strings.Contains(out, "Nothing has changed: there's nothing to read") {
		t.Errorf("without files, it exits with %d and says\n%s\n%s", code, out, errs)
	}
}
