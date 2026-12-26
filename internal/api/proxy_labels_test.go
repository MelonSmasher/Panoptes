package api

import (
	"slices"
	"testing"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/indexer"
)

func TestProxyOnTheCard(t *testing.T) {
	t.Parallel()
	for _, value := range []string{"no", "other", "traefik"} {
		h := &apiv1.Hit{}
		hitFacts(h, []indexer.Fact{{Fact: "reverse_proxy", Value: value, Probably: true}})
		if p := h.GetReverseProxy(); value == "no" && p != nil || value != "no" && (p.GetKey() != value || !p.GetProbably()) {
			t.Errorf("for %s: %v", value, p)
		}
	}
	h := &apiv1.Hit{}
	keys := []string{"haproxy", "traefik"}
	hitFacts(h, []indexer.Fact{{Fact: "reverse_proxy", Several: keys}})
	if !slices.Equal(h.GetReverseProxy().GetSeveral(), []string{"HAProxy", "Traefik"}) || keys[0] != "haproxy" {
		t.Errorf("the names are %v, keys %v", h.GetReverseProxy(), keys)
	}
}

func TestPassedOnLabels(t *testing.T) {
	t.Parallel()
	for _, passed := range []bool{true, false} {
		s := indexer.Service{Port: 80, Protocol: "http", Source: "active", Product: "Example", PassedOn: passed}
		if service(s).GetPassedOn() != passed || (scriptKey{}).describe(indexer.Document{Services: []indexer.Service{s}}, "").Services[0].PassedOn != passed {
			t.Error("the page and scripts need the same label")
		}
		if row := serviceRow(foundHit{}, s, false); row[len(row)-1] != yes(passed) || serviceColumns[len(row)-1] != "passed_on" {
			t.Errorf("the service row is %v", row)
		}
		ev := &apiv1.Event{}
		log := eventLog{timeline: *newTimeline()}
		log.describe(ev, &eventsv1.Event{Detail: &eventsv1.Event_ServiceDatabaseOpen{ServiceDatabaseOpen: &eventsv1.ServiceDatabaseOpen{PassedOn: passed}}})
		if ev.GetService().GetPassedOn() != passed {
			t.Error("the log lost the database label")
		}
		list := []*eventsv1.Vulnerability{{CveId: "CVE-2026-0001", PassedOn: passed}}
		if vulnerabilities(list, 1).GetVulnerabilities()[0].GetPassedOn() != passed || (&eventLog{}).vulnerabilities(list, 1).Vulnerabilities.GetVulnerabilities()[0].GetPassedOn() != passed {
			t.Error("the log and the timeline need the same label")
		}
	}
}
