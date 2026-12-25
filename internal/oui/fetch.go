package oui

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
)

// Source is where the IEEE publishes the lists.
const Source = "https://standards-oui.ieee.org"

// lists are the files at Source, and the name each one has for its blocks. MA-L blocks have
// 2^24 addresses, MA-M blocks 2^20, and MA-S blocks 2^12. IAB is what MA-S replaced: none
// are given out any more, but there are devices with them.
var lists = []struct {
	path, kind string
	digits     int
}{
	{"/oui/oui.csv", "MA-L", 6},
	{"/oui28/mam.csv", "MA-M", 7},
	{"/oui36/oui36.csv", "MA-S", 9},
	{"/iab/iab.csv", "IAB", 9},
}

// maxList is the most that's read of one list. The largest has 4 MB.
const maxList = 64 << 20

// userAgent names the client. The server refuses Go's default, with status 418.
const userAgent = "oui-lists/1.0"

// Fetch downloads the current lists from the IEEE. client may be nil.
func Fetch(ctx context.Context, client *http.Client) (*Registry, error) {
	return fetch(ctx, client, Source)
}

func fetch(ctx context.Context, client *http.Client, source string) (*Registry, error) {
	if client == nil {
		client = http.DefaultClient
	}
	r := &Registry{names: map[block]string{}}
	for _, list := range lists {
		if err := r.download(ctx, client, source+list.path, list.kind, list.digits); err != nil {
			return nil, fmt.Errorf("oui: %s%s: %w", source, list.path, err)
		}
	}
	return r, nil
}

func (r *Registry) download(ctx context.Context, client *http.Client, url, kind string, digits int) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return errors.New(resp.Status)
	}
	// A list that's cut short has fewer rows, which Refresh notices, and its last row is
	// likely to be a bad one.
	return r.readCSV(io.LimitReader(resp.Body, maxList), kind, digits)
}

// readCSV adds the blocks of one list. The columns are the kind of block, its prefix, and
// the organization's name and address. People type these in, so it passes over a row it
// can't read. But if that's more than one in a hundred, the format must have changed.
func (r *Registry) readCSV(rd io.Reader, kind string, digits int) error {
	rows := csv.NewReader(rd)
	rows.FieldsPerRecord = -1
	rows.LazyQuotes = true
	rows.ReuseRecord = true
	header, err := rows.Read()
	if err != nil {
		return err
	}
	if len(header) < 3 || header[1] != "Assignment" || header[2] != "Organization Name" {
		return fmt.Errorf("the columns are %q", header)
	}
	good, bad := 0, 0
	var first error
	for {
		row, err := rows.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		switch {
		case err != nil:
			var syntax *csv.ParseError
			if !errors.As(err, &syntax) {
				return err // reading failed, and would again
			}
		case len(row) < 3 || row[0] != kind || len(row[1]) != digits:
			err = fmt.Errorf("%q isn't a block of kind %s", row, kind)
		default:
			err = r.add(row[1], html.UnescapeString(row[2])) // a few have "&amp;" in them
		}
		if err == nil {
			good++
			continue
		}
		bad++
		if first == nil {
			first = err
		}
	}
	if good == 0 || bad*100 > good {
		return fmt.Errorf("%d of %d rows can't be read: %w", bad, good+bad, errors.Join(first, errFormat))
	}
	return nil
}

var errFormat = errors.New("this isn't the list it should be")
