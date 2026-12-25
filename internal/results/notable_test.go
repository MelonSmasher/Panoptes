package results

import (
	"errors"
	"slices"
	"testing"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

func TestNotable(t *testing.T) {
	t.Parallel()
	const open, login = enrichv1.Access_ACCESS_OPEN, enrichv1.Access_ACCESS_LOGIN
	db := func(protocol, product string, access enrichv1.Access) *enrichv1.Service {
		return &enrichv1.Service{Port: 9000, Protocol: protocol, Product: product, Access: access}
	}
	for what, tt := range map[string]struct {
		old, s *enrichv1.Service
		common bool
		again  bool // it was there, but nobody could tell for a while
		want   []string
	}{
		"a common port":                  {nil, db("ssh", "", 0), true, false, nil},
		"another one":                    {nil, db("ssh", "", 0), false, false, []string{"service.uncommon"}},
		"a port that was there":          {db("ssh", "", 0), db("ssh", "", 0), false, false, nil},
		"an open database":               {nil, db("redis", "Redis", open), true, false, []string{"service.database_open"}},
		"on a port that isn't common":    {nil, db("mongodb", "", open), false, false, []string{"service.uncommon", "service.database_open"}},
		"one with a login":               {nil, db("redis", "Redis", login), true, false, nil},
		"one that lost its login":        {db("redis", "", login), db("redis", "", open), true, false, []string{"service.database_open"}},
		"one that got a login":           {db("redis", "", open), db("redis", "", login), true, false, nil},
		"one that answers over HTTP":     {nil, db("http", "Elastic", open), true, false, []string{"service.database_open"}},
		"a web page anyone can see":      {nil, db("http", "nginx", open), true, false, nil},
		"one that's recognized again":    {&enrichv1.Service{Unfinished: true}, db("redis", "", open), true, true, nil},
		"a database in place of another": {db("redis", "", open), db("mongodb", "", open), true, false, nil},
	} {
		details, err := notable("lan", []byte{192, 0, 2, 1}, eventsv1.Transport_TRANSPORT_TCP, tt.old, tt.s, tt.again, func() (bool, error) { return tt.common, nil })
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, detail := range details {
			ev := &eventsv1.Event{}
			detail(ev)
			got = append(got, wire.EventType(ev))
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: %v, want %v", what, got, tt.want)
		}
	}
	broken := errors.New("broken")
	if _, err := notable("lan", nil, 0, nil, db("ssh", "", 0), false, func() (bool, error) { return false, broken }); !errors.Is(err, broken) {
		t.Errorf("it went on without the list: %v", err)
	}
}
