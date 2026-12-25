package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// lists answers like the IEEE's server, with n blocks in each of the four lists.
func lists(n int) *http.Client {
	kinds := map[string]struct {
		name   string
		digits int
	}{
		"/oui/oui.csv": {"MA-L", 6}, "/oui28/mam.csv": {"MA-M", 7}, "/oui36/oui36.csv": {"MA-S", 9}, "/iab/iab.csv": {"IAB", 9},
	}
	return &http.Client{Transport: roundTripper(func(req *http.Request) (*http.Response, error) {
		kind := kinds[req.URL.Path]
		var body strings.Builder
		body.WriteString("Registry,Assignment,Organization Name,Organization Address\n")
		first := 0
		if kind.name == "IAB" { // or they'd be the MA-S blocks again
			first = 1 << 20
		}
		for i := range n {
			fmt.Fprintf(&body, "%s,%0*X,Example %d,1 Example Street\n", kind.name, kind.digits, first+i, i)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body.String())), Request: req}, nil
	})}
}

func TestUpdate(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "registry.txt")
	if err := update(t.Context(), lists(20_000), path); err != nil {
		t.Fatal(err)
	}
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(written), "\n"), "\n")
	if len(lines) != 3+80_000 || !strings.HasPrefix(lines[2], "# ") || lines[3] != "000000\tExample 0" {
		t.Errorf("it writes %d lines, starting with %q", len(lines), lines[:min(4, len(lines))])
	}
	if strings.Contains(string(written), "Street") {
		t.Error("it writes the companies' addresses, which nothing needs")
	}

	if err := update(t.Context(), lists(100), path); err == nil {
		t.Error("it accepts lists that have lost most of their blocks")
	}
	if after, err := os.ReadFile(path); err != nil || string(after) != string(written) {
		t.Errorf("a failed update changes the file (%v)", err)
	}
}
