package oui

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const header = "Registry,Assignment,Organization Name,Organization Address\n"

// small has one or two blocks in each list, in the form the IEEE publishes them.
var small = map[string]string{
	"/oui/oui.csv": header + `MA-L,00000C,"Example Systems, Inc","1 Example Street Springfield US 00000 "` + "\r\n" +
		"MA-L,0055DA,IEEE Registration Authority,445 Hoes Lane Piscataway NJ US 08554 \r\n",
	"/oui28/mam.csv":   header + "MA-M,0055DA5,Example Lighting,\"Two\r\nlines \"\r\n",
	"/oui36/oui36.csv": header + "MA-S,8C1F64D0F,Example Metering GmbH&amp;Co KG,\r\n",
	"/iab/iab.csv":     header + `IAB,0050C2009,"Example ""Quoted"" Ltd.",Somewhere` + "\r\n",
}

// with returns small with one list replaced.
func with(path, list string) map[string]string {
	files := maps.Clone(small)
	files[path] = list
	return files
}

func serve(t *testing.T, files map[string]string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		// What the real server does.
		if ua := req.UserAgent(); ua == "" || strings.HasPrefix(ua, "Go-http-client") {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		list, ok := files[req.URL.Path]
		if !ok {
			http.NotFound(w, req)
			return
		}
		_, _ = w.Write([]byte(list))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestFetch(t *testing.T) {
	t.Parallel()
	r, err := fetch(t.Context(), nil, serve(t, small))
	if err != nil {
		t.Fatal(err)
	}
	if r.Len() != 5 {
		t.Errorf("there are %d blocks, want 5", r.Len())
	}
	for want, mac := range map[string][6]byte{
		"Example Systems":      {0x00, 0x00, 0x0c, 1, 2, 3},
		"Example Lighting":     {0x00, 0x55, 0xda, 0x51, 2, 3},
		"unknown (unassigned)": {0x00, 0x55, 0xda, 0x61, 2, 3},
		"Example Metering":     {0x8c, 0x1f, 0x64, 0xd0, 0xf1, 3},
		`Example "Quoted"`:     {0x00, 0x50, 0xc2, 0x00, 0x91, 3},
	} {
		if got := r.Lookup(mac).String(); got != want {
			t.Errorf("%x belongs to %q, want %q", mac, got, want)
		}
	}
}

func TestFetchRefusesWhatIsntTheLists(t *testing.T) {
	t.Parallel()
	missing := maps.Clone(small)
	delete(missing, "/iab/iab.csv")
	for name, files := range map[string]map[string]string{
		"a list is missing":        missing,
		"a web page":               with("/oui/oui.csv", "<html><body>Request Rejected</body></html>"),
		"nothing":                  with("/oui28/mam.csv", ""),
		"only the header":          with("/oui28/mam.csv", header),
		"other columns":            with("/oui/oui.csv", "Registry,Organization Name,Assignment\nMA-L,Example,00000C\n"),
		"another list":             with("/oui28/mam.csv", small["/oui/oui.csv"]),
		"prefixes of other sizes":  with("/oui/oui.csv", header+"MA-L,00000C0,Example,\n"),
		"most rows can't be read":  with("/oui/oui.csv", header+"MA-L,00000C,Example,\nMA-L,XXXXXX,Example,\nMA-L,00000D,,\n"),
		"rows with too few fields": with("/oui/oui.csv", header+"MA-L,00000C\n"),
	} {
		if r, err := fetch(t.Context(), nil, serve(t, files)); err == nil {
			t.Errorf("%s: fetch returns %d blocks, want an error", name, r.Len())
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := fetch(ctx, nil, serve(t, small)); !errors.Is(err, context.Canceled) {
		t.Errorf("after a cancellation: %v", err)
	}
}

func TestFetchPassesOverAFewBadRows(t *testing.T) {
	t.Parallel()
	var list strings.Builder
	list.WriteString(header)
	for i := range 200 {
		fmt.Fprintf(&list, "MA-L,%06X,Example %d,\n", 0x100000+i, i)
	}
	list.WriteString("MA-L,XXXXXX,Example,\nMA-L,00000D,,\n")
	r, err := fetch(t.Context(), nil, serve(t, with("/oui/oui.csv", list.String())))
	if err != nil {
		t.Fatal(err)
	}
	if want := 200 + 3; r.Len() != want {
		t.Errorf("there are %d blocks, want %d", r.Len(), want)
	}
}

func TestRefresh(t *testing.T) {
	t.Parallel()
	source := serve(t, small)
	mac := [6]byte{0x00, 0x00, 0x0c, 1, 2, 3}

	var v Vendors
	if got := v.Lookup(mac).Name; got != "Cisco Systems" {
		t.Errorf("before a refresh, %x belongs to %q, want what's built in", mac, got)
	}
	if err := v.refresh(t.Context(), nil, source); !errors.Is(err, errShrunk) {
		t.Errorf("a refresh with 5 blocks: %v, want errShrunk", err)
	}
	if got := v.Lookup(mac).Name; got != "Cisco Systems" {
		t.Errorf("after a refresh that failed, %x belongs to %q, want no change", mac, got)
	}

	// Now with a small edition to start from, and lookups going on.
	v.fetched.Store(mustParse(t, "00000C\tExample Before\n00000D\tExample Gone\n00000E\tExample\n00000F\tExample\n000010\tExample\n"))
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 1000 {
				if got := v.Lookup(mac).Name; got != "Example Before" && got != "Example Systems" {
					t.Errorf("during a refresh, %x belongs to %q", mac, got)
					return
				}
			}
		})
	}
	if err := v.refresh(t.Context(), nil, source); err != nil {
		t.Error(err)
	}
	wg.Wait()
	if got := v.Lookup(mac).Name; got != "Example Systems" {
		t.Errorf("after a refresh, %x belongs to %q, want what was fetched", mac, got)
	}
}

func FuzzReadCSV(f *testing.F) {
	for _, list := range small {
		f.Add(list)
	}
	f.Add(header + "MA-L,\"0000")
	f.Fuzz(func(t *testing.T, list string) {
		r := &Registry{names: map[block]string{}}
		if err := r.readCSV(strings.NewReader(list), "MA-L", 6); err != nil {
			return
		}
		for b, name := range r.names {
			if b.bits != 24 || b.prefix >= 1<<24 || name == "" || tidy(name) != name {
				t.Errorf("block %x/%d is %q", b.prefix, b.bits, name)
			}
		}
	})
}
