package query

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/melonsmasher/panoptes/internal/query/internal/corpus"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func queryFiles(t testing.TB) []corpus.File {
	t.Helper()
	files, err := corpus.Read("testdata/queries")
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// TestGoldenParse records what every query in testdata/queries means.
func TestGoldenParse(t *testing.T) {
	for _, file := range queryFiles(t) {
		t.Run(file.Name, func(t *testing.T) {
			var b strings.Builder
			for _, cq := range file.Queries {
				if cq.Heading != "" {
					fmt.Fprintf(&b, "%s\n\n", cq.Heading)
				}
				describe(&b, Parse(cq.Text, Options{Phase: cq.Phase, WindowDays: cq.Window}))
				b.WriteByte('\n')
			}
			golden(t, filepath.Join("testdata/parsed", file.Name), b.String())
		})
	}
}

// describe writes a query and its meaning for people to review.
func describe(b *strings.Builder, q *Query) {
	fmt.Fprintf(b, "> %s\n", q.Text)
	for _, is := range q.Errors {
		fmt.Fprintf(b, "  error %s\n", is)
	}
	for _, is := range q.Warnings {
		fmt.Fprintf(b, "  warning %s\n", is)
	}
	if q.Err() != nil {
		return
	}
	fmt.Fprintf(b, "  = %s\n", q.Normalized)
	if q.Address.IsValid() {
		fmt.Fprintf(b, "  the device at %s, if there's only one\n", q.Address)
	}
	for _, a := range q.Alternatives {
		fmt.Fprintf(b, "  %s\n", outline(a))
	}
}

// outline writes an alternative on one line, such as
// "device[vendor:acme] service[port:443 no vulnerability[vuln:CVE-1]] no service[port:22]".
// Defaults are marked with a star.
func outline(a Alternative) string {
	var parts []string
	if len(a.Device) > 0 {
		parts = append(parts, "device["+strings.Join(outlineTerms(a.Device), " ")+"]")
	}
	parts = append(parts, outlineObjects(a.Present, a.Absent)...)
	if len(parts) == 0 {
		return "any device"
	}
	return strings.Join(parts, " ")
}

func outlineTerms(terms []Term) []string {
	var out []string
	for _, t := range terms {
		s := t.String()
		if t.Default {
			s += "*"
		}
		out = append(out, s)
	}
	return out
}

func outlineObjects(present, absent []*Object) []string {
	var out []string
	for i, o := range slices.Concat(present, absent) {
		no := ""
		if i >= len(present) {
			no = "no "
		}
		inside := append(outlineTerms(o.Terms), outlineObjects(o.Present, o.Absent)...)
		out = append(out, no+o.Group.Name+"["+strings.Join(inside, " ")+"]")
	}
	return out
}

func golden(t *testing.T, path, got string) {
	t.Helper()
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(want), got); diff != "" {
		t.Errorf("%s changed (-want +got). If that's right, run: ws golden\n%s", path, diff)
	}
}
