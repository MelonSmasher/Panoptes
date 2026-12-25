package indexer

import (
	"slices"
	"testing"
)

// The tags of rules are where those are that Panoptes works out, each once, and never among people's.
func TestGivenTags(t *testing.T) {
	t.Parallel()
	d := Device{Tags: []string{"mine"}, GivenTags: []string{"voip", "Industrial", "VoIP", "database", "industrial"},
		Services: []Service{{Source: "active", Port: 5432, Transport: "tcp", Protocol: "postgresql"}}}
	doc := Project(d)
	if want := []string{"Industrial", "VoIP", "database"}; !slices.Equal(doc.RuleTags, want) {
		t.Errorf("rule_tags has %q, want %q", doc.RuleTags, want)
	}
	if !slices.Equal(doc.Tags, []string{"mine"}) {
		t.Errorf("people's have %q", doc.Tags)
	}
}
