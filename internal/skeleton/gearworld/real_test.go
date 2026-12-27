package gearworld

import (
	"fmt"
	"os"
	"testing"

	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/ingest/hardware"
)

// server has the decisions as the server makes them. Around them is still the reference, until entry 6 has an adapter of its own.
var server = Judge{May: mayuse.May, Compare: hardware.Compare}

// wholeServer are the stories that take more of the server than these decisions. They're played against the real server, by
// TestIntegrationGearWorldStories in internal/ingest.
var wholeServer = map[string]bool{
	"a stack splits while a part is off":                                                                                       true,
	"a switch is excluded, and a host passes our questions on to it":                                                           true,
	"an access point gets another address, and its old one goes to a printer that turns down the login":                        true,
	"an access point is off, a printer that nobody knows gets its address after three hours, and it comes back at another one": true,
	"an access point is off, a printer that nobody knows gets its address at once, and it comes back at another one":           true,
	"somebody excludes the address that a switch is read at, and it has another one":                                           true,
	"somebody has said that an unclear one is a device of its own, and then the other one changes":                             true,
}

// The stories, and then the 60 days, with the server's own decisions.
func TestServerStories(t *testing.T) {
	t.Parallel()
	for _, story := range Stories {
		if wholeServer[story.Name] {
			continue
		}
		t.Run(story.Name, func(t *testing.T) {
			t.Parallel()
			story.Play(t, NewReference(server, NoMistake))
		})
	}
}

// Without PANOPTES_GEAR_CLAIMS_MENDED, these are the server's decisions as they are. With it, an eye's claim doesn't stop what has
// proved itself (section 10, point 4), which shows whether anything else is wrong.
func serversJudge() Judge {
	if os.Getenv("PANOPTES_GEAR_CLAIMS_MENDED") == "" {
		return server
	}
	return Judge{Compare: server.Compare, May: func(a mayuse.Asked) mayuse.Reason {
		a.OurOwn = a.OurOwn && (!a.Proven || a.Login != mayuse.V3)
		return server.May(a)
	}}
}

func TestServerSixtyDays(t *testing.T) {
	t.Parallel()
	first := number(t, "PANOPTES_SEED_OFFSET", 1)
	for seed := first; seed < first+number(t, "PANOPTES_SEED_ROUNDS", 2); seed++ {
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
			t.Parallel()
			w := SixtyDays(NewReference(serversJudge(), NoMistake), seed)
			for _, b := range w.Broken {
				t.Errorf("network %d: %s: %s", seed, b.Rule, b.What)
			}
			if t.Failed() {
				t.Logf("this is what happened:\n%s", w.story(15))
			}
		})
	}
}
