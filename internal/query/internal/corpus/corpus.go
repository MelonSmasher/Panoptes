// Package corpus reads the files of example queries that several packages test against.
package corpus

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// A Query is one line of a file. "# text" lines are headings. "@phase N" and "@window N"
// lines set the options for the lines after them. An empty line is an empty query only when
// it follows a heading.
type Query struct {
	// Heading is set on the first query after one.
	Heading string
	Phase   int
	Window  int
	Text    string
}

// A File is a named list of queries.
type File struct {
	Name    string
	Queries []Query
}

// Read reads every file in a directory.
func Read(dir string) ([]File, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.txt"))
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("no query files in %s", dir)
	}
	var out []File
	for _, p := range paths {
		raw, err := os.ReadFile(p) //nolint:gosec // only tests call this, with their own testdata
		if err != nil {
			return nil, err
		}
		qs, err := parse(string(raw))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		out = append(out, File{filepath.Base(p), qs})
	}
	return out, nil
}

func parse(text string) ([]Query, error) {
	var out []Query
	next := Query{Phase: 3}
	for line := range strings.Lines(text) {
		line = strings.TrimSuffix(line, "\n")
		switch {
		case strings.HasPrefix(line, "# "):
			next.Heading = line
		case strings.HasPrefix(line, "@"):
			name, value, _ := strings.Cut(line, " ")
			n, err := strconv.Atoi(value)
			switch {
			case err == nil && name == "@phase":
				next.Phase = n
			case err == nil && name == "@window":
				next.Window = n
			default:
				return nil, fmt.Errorf("bad directive %q", line)
			}
		case line == "" && next.Heading == "":
		default:
			next.Text = line
			out = append(out, next)
			next.Heading = ""
		}
	}
	return out, nil
}
