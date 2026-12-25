//go:build integration

package api

import (
	"encoding/csv"
	"fmt"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/indexer"
)

// A bare word finds what's called so, and what says so. Whole names come first, and a result says where the word is if that
// isn't plain to see.
func TestIntegrationBareWords(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.organizations()
	named := func(id string, ago time.Duration, edit func(*indexer.Device), names ...string) indexer.Device {
		return searchable("acme", id, ago, func(d *indexer.Device) {
			for _, n := range names {
				d.Names = append(d.Names, indexer.Name{Name: n, Source: "dhcp", LastSeen: noon})
			}
			if edit != nil {
				edit(d)
			}
		})
	}
	x.store(
		named("inside", 0, nil, "dynastar"), named("begins", time.Minute, nil, "star-2.example.com"), named("whole", time.Hour, nil, "star"), named("older", 2*time.Hour, nil, "star.lan"),
		named("says", 0, func(d *indexer.Device) {
			d.Services = []indexer.Service{{Port: 80, Transport: "tcp", Source: "active", Data: "a star is born"}, {Port: 81, Transport: "tcp", Source: "active", Data: "hello"}}
		}, "tv"),
		named("noted", time.Second, func(d *indexer.Device) {
			d.Note = "Bought in March.\nIt's the one with the big red <b>Star</b> on its lid, next to the window in the kitchen upstairs."
		}, "box"),
		named("second", 2*time.Second, nil, "alpha", "zulu-star"),
		named("tagged", 3*time.Second, func(d *indexer.Device) { d.Tags = []string{"star"} }, "pi"),
		named("mac", 4*time.Second, func(d *indexer.Device) { d.MACs = []string{"00:00:5e:00:ca:fe", "00:00:5e:00:53:01"} }, "nic"),
		searchable("other", "theirs", 0, func(d *indexer.Device) { d.Note = "star" }),
	)
	member := f.as("acme-member")
	resp, ids := member.find(&apiv1.SearchRequest{Query: "star"})
	if want := "whole older second begins says inside noted tagged"; ids != want && ids != strings.Replace(want, "says inside", "inside says", 1) || !resp.GetNamesFirst() {
		t.Errorf("star finds %s, want %s, with names first: %v", ids, want, resp.GetNamesFirst())
	}
	places := func(resp *apiv1.SearchResponse) string {
		var out []string
		for _, h := range resp.GetHits() {
			for _, w := range h.GetFoundWords() {
				mark := "-"
				if m := w.GetMark(); m != nil {
					mark = w.GetText()[strings.Index(w.GetText(), ""):][m.GetStart():m.GetEnd()]
				}
				out = append(out, fmt.Sprintf("%s %s %q", h.GetDeviceId(), strings.TrimPrefix(w.GetPlace().String(), "PLACE_"), mark))
			}
		}
		return strings.Join(out, ", ")
	}
	if got, want := places(resp), `second NAME "star", noted NOTE`; !strings.HasPrefix(got, want) || strings.Count(got, ",") != 1 {
		t.Errorf("the words are in %s, want %s", got, want)
	}
	for _, h := range resp.GetHits() {
		if h.GetDeviceId() == "noted" {
			if got, want := h.GetFoundWords()[0].GetText(), "…March. It's the one with the big red <b>Star</b> on its lid, next to the window in t…"; got != want {
				t.Errorf("the note says %q, want %q", got, want)
			}
		}
		if h.GetDeviceId() == "says" && (len(h.GetServices()) != 2 || !h.GetServices()[0].GetMatched() || h.GetServices()[1].GetMatched() || len(h.GetServices()[0].GetMarks()) != 1) {
			t.Errorf("the service that says it isn't marked: %v", h.GetServices())
		}
	}
	for q, want := range map[string]string{"cafe": `mac MAC "ca:fe"`, "5301": `mac MAC "53:01"`, `"cafe"`: "", "name:zulu": "", "star port:80": "", "-star": ""} {
		resp, ids := member.find(&apiv1.SearchRequest{Query: q})
		if got := places(resp); got != want {
			t.Errorf("%s: the words are in %s, want %s (it finds %s)", q, got, want, ids)
		}
		if resp.GetNamesFirst() != (strings.HasPrefix(q, "cafe") || strings.HasPrefix(q, "5301") || q == `"cafe"` || q == "star port:80") {
			t.Errorf("%s: names first is %v", q, resp.GetNamesFirst())
		}
	}

	// Who made it counts as the page has it, and not who has its MAC address, or who's only probable.
	x.store(
		named("nas", 0, func(d *indexer.Device) {
			d.Facts = []indexer.Fact{{Fact: "maker", Value: "Synology"}, {Fact: "model", Value: "DS920+"}, {Fact: "os", Value: "dsm"}}
		}, "attic"),
		named("card", 0, func(d *indexer.Device) { d.Vendors = []string{"Synology"} }, "cellar"),
		named("maybe", 0, func(d *indexer.Device) { d.Facts = []indexer.Fact{{Fact: "maker", Value: "Synology", Probably: true}} }, "shed"),
	)
	for q, want := range map[string]string{
		"synology": `nas: nas MAKER "Synology"`, "syno": `nas: nas MAKER "Syno"`, "ds920": `nas: nas MODEL "DS920"`, "maker:synology": "nas: ", "maker.probably:synology": "maybe: ",
		"vendor:synology": "card: ", "os:linux": "nas: ", "os:dsm model:ds920": "nas: ", "-os:linux synology": ": ",
	} {
		if resp, ids := member.find(&apiv1.SearchRequest{Query: q}); ids+": "+places(resp) != want {
			t.Errorf("%s finds %s: %s, want %s", q, ids, places(resp), want)
		}
	}

	// A file of services has those that say the word, and all of a device that's only called so.
	rows, err := csv.NewReader(strings.NewReader(member.file("tv OR hello", "csv", "service"))).ReadAll()
	if err != nil || len(rows) != 2 || rows[1][4] != "81" {
		t.Errorf("the services that say hello are %v, %v", rows, err)
	}
	if rows, err = csv.NewReader(strings.NewReader(member.file("tv", "csv", "service"))).ReadAll(); err != nil || len(rows) != 3 {
		t.Errorf("the services of the tv are %v, %v", rows, err)
	}
}
