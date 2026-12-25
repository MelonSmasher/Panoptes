package indexer

import (
	"slices"
	"testing"
	"time"
)

func TestRuleTags(t *testing.T) {
	t.Parallel()
	with := func(c Certificate) Service {
		return Service{Source: "active", Protocol: "http", SSL: &SSL{Cert: &c}}
	}
	for what, tt := range map[string]struct {
		services []Service
		want     []string
	}{
		"nothing":                     {nil, nil},
		"an ordinary web page":        {[]Service{with(Certificate{}), {Source: "active", Protocol: "http", Product: "nginx"}, {Source: "active", SSL: &SSL{}}}, nil},
		"a certificate of its own":    {[]Service{with(Certificate{SelfSigned: true})}, []string{TagSelfSigned}},
		"one that runs out":           {[]Service{with(Certificate{Expiring: true})}, []string{TagCertExpiring}},
		"one that has run out":        {[]Service{with(Certificate{Expired: true, Expiring: true})}, []string{TagCertExpired}},
		"one of each":                 {[]Service{with(Certificate{Expired: true}), with(Certificate{Expiring: true})}, []string{TagCertExpired, TagCertExpiring}},
		"databases":                   {[]Service{{Source: "active", Protocol: "redis"}, {Source: "active", Protocol: "http", Product: "Elastic"}}, []string{TagDatabase}},
		"one that was only announced": {[]Service{{Source: "passive", Protocol: "redis"}}, nil},
	} {
		if got := ruleTags(tt.services); !slices.Equal(got, tt.want) {
			t.Errorf("%s has the tags %q, want %q", what, got, tt.want)
		}
	}
}

// A user's tags and those that Panoptes makes don't mix, even if they're the same. And a service
// that doesn't fit in the document still counts.
func TestRuleTagsStayApart(t *testing.T) {
	t.Parallel()
	d := Device{Tags: []string{"database", "approved"}, Services: []Service{{Port: 6379, Source: "active", Protocol: "redis", LastSeen: noon}}}
	for i := range maxServices {
		d.Services = append(d.Services, Service{Port: 5353, Source: "passive", Protocol: "mdns", LastSeen: noon.Add(time.Duration(i+1) * time.Second)})
	}
	doc := Project(d)
	if !slices.Equal(doc.Tags, []string{"approved", "database"}) || !slices.Equal(doc.RuleTags, []string{TagDatabase}) || doc.MissingServices != 1 {
		t.Errorf("its tags are %q and %q, and %d services are missing", doc.Tags, doc.RuleTags, doc.MissingServices)
	}
}
