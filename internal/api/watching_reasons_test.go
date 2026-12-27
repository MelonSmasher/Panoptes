package api

import (
	"testing"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// The messages are those that eyes send, word for word. An eye that says something else, or a server that's newer than its eyes, ends up
// with a reason that nobody knows, and never with a wrong one.
func TestWhyAnEyeCantLook(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct {
		why     cause
		reason  apiv1.NotWatched_Reason
		address string
	}{
		"its router is silent":         {cause{router: true, failed: "path: 198.51.100.1 didn't answer before the sweep, so the range wasn't swept"}, apiv1.NotWatched_REASON_ROUTER, "198.51.100.1"},
		"an address went silent":       {cause{failed: "path: 198.51.100.1 didn't answer after the sweep"}, apiv1.NotWatched_REASON_SILENT, "198.51.100.1"},
		"few answered":                 {cause{failed: "path: only 2 of the 40 addresses that answered last time did"}, apiv1.NotWatched_REASON_FEWER, ""},
		"no route":                     {cause{failed: "no_route: the host has no route to 198.51.100.1: network is unreachable"}, apiv1.NotWatched_REASON_NO_ROUTE, ""},
		"an interface that's down":     {cause{failed: "interface: interface vlan30 is down"}, apiv1.NotWatched_REASON_INTERFACE, ""},
		"no guard, says the last look": {cause{failed: "guard: the host's guard isn't in place: it's stale"}, apiv1.NotWatched_REASON_GUARD, ""},
		"no guard, says the heartbeat": {cause{unguarded: true, failed: "interface: interface vlan30 is down"}, apiv1.NotWatched_REASON_GUARD, ""},
		"an interface without a guard": {cause{said: "interface vlan30 isn't guarded: it's neither a VLAN interface in hostguard's configuration nor a management interface"}, apiv1.NotWatched_REASON_NOT_ALLOWED, ""},
		"it takes too long":            {cause{failed: "timeout: the run reached its time limit"}, apiv1.NotWatched_REASON_TIME, ""},
		"no sweeps":                    {cause{off: true}, apiv1.NotWatched_REASON_TURNED_OFF, ""},
		"something else":               {cause{said: "it didn't work", failed: "internal: it didn't work"}, apiv1.NotWatched_REASON_UNSPECIFIED, ""},
		"nothing":                      {cause{}, apiv1.NotWatched_REASON_UNSPECIFIED, ""},
	} {
		w := &apiv1.NotWatched_Watcher{}
		if x.why.on(w); w.GetReason() != x.reason || w.GetAddress() != x.address {
			t.Errorf("%s: %v %q, want %v %q", name, w.GetReason(), w.GetAddress(), x.reason, x.address)
		}
		w = &apiv1.NotWatched_Watcher{Offline: true}
		if x.why.on(w); w.GetReason() != 0 || w.GetAddress() != "" {
			t.Errorf("%s, and it's offline: %v", name, w)
		}
	}
}
