package main

import (
	"strings"
	"testing"
)

func TestCommandLine(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		args        []string
		level, says string
	}{{nil, "", "usage"}, {[]string{"x"}, "", "usage"}, {[]string{"tesseract"}, "", "usage"}, {[]string{"run", "x"}, "", "usage"}, {[]string{"run"}, "loud", "PANOPTES_LOG_LEVEL"}} {
		var out strings.Builder
		if code := run(t.Context(), tt.args, func(string) string { return tt.level }, &out); code != 2 || !strings.Contains(out.String(), tt.says) {
			t.Errorf("%q: %d, %s", tt.args, code, out.String())
		}
	}
}
