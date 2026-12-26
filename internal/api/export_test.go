package api

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/melonsmasher/panoptes/internal/indexer"
)

func TestHarmless(t *testing.T) {
	t.Parallel()
	for cell, want := range map[string]string{
		"":                     "",
		"nas":                  "nas",
		"192.0.2.7":            "192.0.2.7",
		"a=1+1":                "a=1+1",
		"=1+1":                 "'=1+1",
		`=HYPERLINK("x","y")`:  `'=HYPERLINK("x","y")`,
		"+1":                   "'+1",
		"-1":                   "'-1",
		"@SUM(A1)":             "'@SUM(A1)",
		"\t=1+1":               "'\t'=1+1",
		"\r\n=1+1":             "'\r\n'=1+1",
		"a;=1+1":               "a;'=1+1", // where a comma is a decimal point, this begins a cell
		`a";"=1+1`:             `a";"'=1+1`,
		"a\t@SUM(A1)\n＋1":      "a\t'@SUM(A1)\n'＋1",
		";;-1; -1;x-1;'=1":     ";;'-1; -1;x-1;'=1",
		"\xff;=\xff":           "\xff;'=\xff",
		"＝1+1":                 "'＝1+1",
		"'=1+1":                "'=1+1",
		"\xff=1":               "\xff=1",
		"2026-12-22T12:00:00Z": "2026-12-22T12:00:00Z",
	} {
		if got := harmless(cell); got != want {
			t.Errorf("%q becomes %q, want %q", cell, got, want)
		}
	}
}

// randomDocument is a device that says whatever it likes.
func randomDocument(r *rand.Rand) indexer.Document {
	text := func() string {
		var b strings.Builder
		for range r.IntN(5) {
			b.WriteString(pick(r, []string{"=", "+", "-", "@", "\t", "\r", "\n", `"`, `""`, ",", ";", "'", " ", "a", "é", "🦀", "＝", "\x00", "\xff", "</script>", "\u2028", `\`}))
		}
		return b.String()
	}
	texts := func() (all []string) {
		for range r.IntN(3) {
			all = append(all, text())
		}
		return all
	}
	times := func() time.Time {
		if r.IntN(3) == 0 {
			return time.Time{}
		}
		return time.Unix(r.Int64N(4e9), 0).UTC()
	}
	d := indexer.Document{
		DeviceID: text(), Status: "active", Hostnames: texts(), MACs: texts(), Vendors: texts(), Tags: texts(), FirstSeen: times(), LastSeen: times(),
	}
	if r.IntN(2) == 0 {
		d.Site = &indexer.Ref{ID: "s", Name: text()}
	}
	for i := range r.IntN(4) {
		d.Bindings = append(d.Bindings, indexer.DocumentBinding{IP: fmt.Sprintf("192.0.2.%d", i%2)})
		s := indexer.Service{
			Port: r.IntN(65536), Transport: "tcp", Protocol: text(), Source: pick(r, []string{"active", "passive"}), Data: text(), Product: text(), Version: text(), LastSeen: times(),
		}
		if r.IntN(2) == 0 {
			s.HTTP = &indexer.HTTP{Status: r.Uint32N(600), Title: text()}
			s.SSL = &indexer.SSL{}
		}
		if r.IntN(2) == 0 {
			s.IP = "192.0.2.1"
			s.SSL = &indexer.SSL{Cert: &indexer.Certificate{Subject: indexer.Subject{Names: texts()}, Expires: times()}}
		}
		d.Services = append(d.Services, s)
	}
	return d
}

// Whatever devices say, every row of a CSV file has the right cells in it, and none is a formula. A
// JSON file has the same devices in it as the index.
func TestPropertyExports(t *testing.T) {
	t.Parallel()
	s, err := New(Config{argon2: cheap})
	if err != nil {
		t.Fatal(err)
	}
	property(t, 500, func(t *testing.T, r *rand.Rand) {
		var docs []indexer.Document
		for range r.IntN(5) {
			docs = append(docs, randomDocument(r))
		}
		for _, per := range []string{"device", "service"} {
			write := func(format string) *bytes.Buffer {
				e, err := s.newExport(calledBy(t, "admin"), "", format, per)
				if err != nil {
					t.Fatal(err)
				}
				var file bytes.Buffer
				err = e.format.begin(&file, e, false)
				for _, d := range docs {
					if err == nil {
						err = e.write(foundHit{Source: d, name: hostname(d) + "!"})
					}
				}
				if err == nil {
					err = e.format.end(&file, e)
				}
				if err != nil {
					t.Fatal(err)
				}
				return &file
			}

			want := [][]string{slices.Clone(deviceColumns)}
			objects := []any{}
			if per == "service" {
				want[0] = slices.Clone(serviceColumns)
			}
			for _, d := range docs {
				if per == "device" {
					want, objects = append(want, deviceRow(foundHit{Source: d, name: hostname(d) + "!"}, s.minute(), false)), append(objects, exportedDevice{d, hostname(d) + "!", d.IsNew(s.minute())})
					continue
				}
				for _, sv := range d.Services {
					want, objects = append(want, serviceRow(foundHit{Source: d, name: hostname(d) + "!"}, sv, false)), append(objects, exportedService{d.DeviceID, hostname(d) + "!", d.Site, addressesOf(d), sv, false})
				}
			}

			text := write("csv")
			// A program that splits it at other characters finds none either, whatever it does with quotes.
			for _, part := range strings.FieldsFunc(text.String(), func(r rune) bool { return strings.ContainsRune(";\t\r\n", r) }) {
				if first, _ := utf8.DecodeRuneInString(strings.TrimLeft(part, `"`)); strings.ContainsRune("=+-@＝＋－＠", first) {
					t.Errorf("split at other characters, there's the formula %q", part)
				}
			}
			file := csv.NewReader(text)
			file.FieldsPerRecord = len(want[0])
			rows, err := file.ReadAll()
			if err != nil || len(rows) != len(want) {
				t.Errorf("the file has %d rows, want %d: %v", len(rows), len(want), err)
				return
			}
			for i, row := range rows {
				for j, cell := range row {
					if first, _ := utf8.DecodeRuneInString(cell); cell != "" && strings.ContainsRune("=+-@\t\r\n＝＋－＠", first) {
						t.Errorf("%s has the formula %q", rows[0][j], cell)
					}
					// Reading a file makes one character of the two that end a line.
					was := strings.ReplaceAll(want[i][j], "\r\n", "\n")
					if bare := strings.NewReplacer("'", ""); bare.Replace(cell) != bare.Replace(was) || strings.Count(cell, "'") < strings.Count(was, "'") {
						t.Errorf("%s is %q, want %q", rows[0][j], cell, was)
					}
				}
			}

			raw, err := json.Marshal(map[string]any{"query": "last_seen:<30d", "more": false, per + "s": objects})
			if err != nil {
				t.Fatal(err)
			}
			if got, want := decoded(t, write("json")), decoded(t, bytes.NewReader(raw)); got != want {
				t.Errorf("the JSON file has\n%s\nwant\n%s", got, want)
			}
		}
	})
}

// decoded reads one JSON value, and writes it the way that all of them are written.
func decoded(t *testing.T, r io.Reader) string {
	t.Helper()
	var v any
	d := json.NewDecoder(r)
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Token(); err != io.EOF { //nolint:errorlint // it's never wrapped
		t.Fatalf("there's more after the end: %v", err)
	}
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// calledBy is the context of a call by somebody with a role.
func calledBy(t *testing.T, role string) context.Context {
	t.Helper()
	return context.WithValue(t.Context(), progressKey{}, &inProgress{who: user{role: role}})
}

func TestNoSuchExport(t *testing.T) {
	t.Parallel()
	s, err := New(Config{argon2: cheap})
	if err != nil {
		t.Fatal(err)
	}
	ctx := calledBy(t, "viewer")
	for what, ask := range map[string][3]string{
		"no format":      {"", "", ""},
		"another format": {"", "xlsx", ""},
		"per site":       {"", "csv", "site"},
		"a mistake":      {"port:x", "csv", ""},
		"whose they are": {"ownership:company", "csv", ""},
	} {
		if _, err := s.newExport(ctx, ask[0], ask[1], ask[2]); err == nil {
			t.Errorf("%s is accepted", what)
		}
	}
}

func TestOpenPorts(t *testing.T) {
	t.Parallel()
	got := deviceRow(foundHit{Source: indexer.Document{Services: []indexer.Service{
		{Port: 443, Transport: "tcp", Source: "active", IP: "192.0.2.7"}, {Port: 53, Transport: "udp", Source: "active"}, {Port: 53, Transport: "tcp", Source: "active"},
		{Port: 5353, Transport: "udp", Source: "passive"}, {Port: 443, Transport: "tcp", Source: "active", IP: "192.0.2.8"},
	}}}, time.Time{}, false)[slices.Index(deviceColumns, "open_ports")]
	if got != "53/tcp, 53/udp, 443/tcp" {
		t.Errorf("the open ports are %s", got)
	}
}
