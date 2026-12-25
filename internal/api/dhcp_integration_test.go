//go:build integration

package api

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
)

// segments returns every segment and its servers, a line for each.
func (b *browser) segments(t *testing.T) (out []string) {
	t.Helper()
	for _, g := range call(t, b.settings().ListDhcpServers, &apiv1.ListDhcpServersRequest{}).GetSegments() {
		line := fmt.Sprintf("%s %s %s %v", g.GetEye().GetName(), g.GetSite().GetName(), g.GetInterface(), g.GetCidrs())
		if g.GetLearning() {
			line += " learning"
		}
		if g.GetMore() > 0 {
			line += fmt.Sprintf(" and %d more", g.GetMore())
		}
		if g.GetRefused() > 0 || g.GetLastRefusedAt() != nil {
			line += fmt.Sprintf(", and no room for %d until %s", g.GetRefused(), g.GetLastRefusedAt().AsTime().Format("15:04"))
		}
		out = append(out, line)
		if g.GetMore() > 0 {
			continue
		}
		for _, d := range g.GetServers() {
			line := "  " + d.GetServer() + map[bool]string{true: " belongs there", false: " doesn't"}[d.GetAllowed()]
			if d.GetLastHeardAt() == nil {
				line += ", never heard"
			}
			out = append(out, line)
		}
	}
	return out
}

// Whoever says which server belongs on a new network has said it for all of them. A wrong one that answers before the
// right one has been heard often enough may not get on the list by itself.
func TestIntegrationAllowingADHCPServerEndsTheLearning(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	admin := f.as("acme-admin")
	call(t, admin.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "vlan10", "10.0.0.0/24")})
	allow := func(iface, server string) {
		t.Helper()
		call(t, admin.settings().AllowDhcpServer, &apiv1.AllowDhcpServerRequest{EyeId: "east", Interface: iface, Server: server})
	}
	learning := func(when, iface string, want bool) {
		t.Helper()
		var got bool
		if err := f.pool.QueryRow(t.Context(), `SELECT learning FROM dhcp_segments WHERE org_id = 'acme' AND eye_id = 'east' AND interface = $1 AND learning = (learned_at IS NULL)`, iface).Scan(&got); err != nil || got != want {
			t.Errorf("%s, it's learning: %v, %v", when, got, err)
		}
	}
	allow("vlan10", "10.0.0.1") // which nobody has heard yet
	learning("after the first one was added", "vlan10", false)
	if got := admin.segments(t); !slices.Contains(got, "acme East acme HQ vlan10 [10.0.0.0/24]") {
		t.Errorf("the list says %q", got)
	}

	// Ingest has heard one, and put it on the list. Somebody agrees.
	call(t, admin.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "vlan30", "10.0.30.0/24")})
	f.exec(`INSERT INTO dhcp_segments (org_id, eye_id, interface) VALUES ('acme', 'east', 'vlan30')`)
	f.exec(`INSERT INTO dhcp_servers (org_id, eye_id, interface, server, allowed, first_seen, last_seen) VALUES ('acme', 'east', 'vlan30', '10.0.30.1', true, $1, $1)`, noon)
	learning("before", "vlan30", true)
	allow("vlan30", "10.0.30.1")
	learning("after somebody said yes to what was heard", "vlan30", false)
}

func TestIntegrationDHCPServers(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	admin, editor, other := f.as("acme-admin"), f.as("acme-member"), f.as("other-admin")
	want := func(when string, lines ...string) {
		t.Helper()
		if diff := cmp.Diff(lines, editor.segments(t)); diff != "" {
			t.Errorf("%s (-want +got):\n%s", when, diff)
		}
	}
	allow := func(b *browser, iface, server string) (*apiv1.DhcpServer, error) {
		resp, err := b.settings().AllowDhcpServer(t.Context(), connect.NewRequest(&apiv1.AllowDhcpServerRequest{EyeId: "east", Interface: iface, Server: server}))
		if err != nil {
			return nil, err
		}
		return resp.Msg.GetServer(), nil
	}
	remove := func(b *browser, server string) *apiv1.RemoveDhcpServerResponse {
		t.Helper()
		return call(t, b.settings().RemoveDhcpServer, &apiv1.RemoveDhcpServerRequest{EyeId: "east", Interface: "vlan10", Server: server})
	}
	empty := editor.segments(t)
	call(t, admin.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "vlan10", "10.0.0.0/24")})
	want("before anything was heard", append(empty, "acme East acme HQ vlan10 [10.0.0.0/24] learning")...)

	// What ingest leaves there: two that it heard first, and two strangers.
	f.exec(`INSERT INTO dhcp_segments (org_id, eye_id, interface, learning, learned_at) VALUES ('acme', 'east', 'vlan10', false, $1)`, noon)
	for n, s := range []struct {
		server  string
		allowed bool
	}{{"10.0.0.1", true}, {"000300015e005301", true}, {"10.0.0.66", false}, {"10.0.0.67", false}} {
		f.exec(`INSERT INTO dhcp_servers (org_id, eye_id, interface, server, allowed, first_seen, last_seen, times_seen, alerted_at) VALUES ('acme', 'east', 'vlan10', $1, $2, $3, $3, 1, $3)`,
			s.server, s.allowed, noon.Add(time.Duration(n)*time.Minute))
	}
	head := append(empty, "acme East acme HQ vlan10 [10.0.0.0/24]")
	want("what was heard", append(head, "  000300015e005301 belongs there", "  10.0.0.1 belongs there", "  10.0.0.67 doesn't", "  10.0.0.66 doesn't")...)
	f.exec(`UPDATE dhcp_segments SET refused = 12, last_refused_at = $1`, noon.Add(time.Hour))
	full := append(empty, "acme East acme HQ vlan10 [10.0.0.0/24], and no room for 12 until "+noon.Add(time.Hour).UTC().Format("15:04"))
	want("when there was no room for more", append(full, "  000300015e005301 belongs there", "  10.0.0.1 belongs there", "  10.0.0.67 doesn't", "  10.0.0.66 doesn't")...)
	f.exec(`UPDATE dhcp_segments SET refused = 0, last_refused_at = NULL`)

	// Somebody knows one of them, and a new one that hasn't been switched on yet.
	if d, err := allow(editor, "vlan10", " 10.0.0.66 "); err != nil || !d.GetAllowed() || !d.GetLastHeardAt().AsTime().Equal(noon.Add(2*time.Minute)) {
		t.Errorf("allowing a server that was heard: %v, %v", d, err)
	}
	if d, err := allow(editor, "vlan10", "00:01-00 01 AB:CD"); err != nil || d.GetServer() != "00010001abcd" || d.GetFirstHeardAt() != nil {
		t.Errorf("allowing a server that nobody has heard: %v, %v", d, err)
	}
	want("both belong there", append(head, "  10.0.0.66 belongs there", "  000300015e005301 belongs there", "  10.0.0.1 belongs there", "  00010001abcd belongs there, never heard", "  10.0.0.67 doesn't")...)

	// Events from before know it, too.
	for id, d := range map[string]*eventsv1.DhcpRogueServer{
		"known":     {EyeId: "east", Interface: "vlan10", Server: &eventsv1.DhcpRogueServer_ServerIp{ServerIp: []byte{10, 0, 0, 66}}},
		"by duid":   {EyeId: "east", Interface: "vlan10", Server: &eventsv1.DhcpRogueServer_ServerDuid{ServerDuid: []byte{0, 1, 0, 1, 0xab, 0xcd}}},
		"stranger":  {EyeId: "east", Interface: "vlan10", Server: &eventsv1.DhcpRogueServer_ServerIp{ServerIp: []byte{10, 0, 0, 67}}},
		"elsewhere": {EyeId: "east", Interface: "vlan20", Server: &eventsv1.DhcpRogueServer_ServerIp{ServerIp: []byte{10, 0, 0, 66}}},
	} {
		raw, err := proto.Marshal(&eventsv1.Event{EventId: id, OrgId: "acme", OccurredAt: timestamppb.New(noon), Detail: &eventsv1.Event_DhcpRogueServer{DhcpRogueServer: d}})
		if err != nil {
			t.Fatal(err)
		}
		f.exec(`INSERT INTO events (org_id, event_id, occurred_at, type, event) VALUES ('acme', $1, $2, 'dhcp.rogue_server', $3)`, id, noon, raw)
	}
	got := map[string]bool{}
	for _, e := range call(t, editor.events().ListEvents, &apiv1.ListEventsRequest{Types: []string{"dhcp.rogue_server"}}).GetEvents() {
		got[e.GetEventId()] = e.GetRogueDhcp().GetAllowed()
	}
	if diff := cmp.Diff(map[string]bool{"known": true, "by duid": true, "stranger": false, "elsewhere": false}, got); diff != "" {
		t.Errorf("which of the servers in the events belong there by now (-want +got):\n%s", diff)
	}

	// And takes some away again. One that's still there is announced again right away.
	if remove(admin, "10.0.0.66").GetWasLast() || remove(admin, "0001-0001-ABCD").GetWasLast() {
		t.Error("there are others")
	}
	want("one is a stranger again, and the other was never there", append(head, "  000300015e005301 belongs there", "  10.0.0.1 belongs there", "  10.0.0.67 doesn't", "  10.0.0.66 doesn't")...)
	var again bool
	if err := f.pool.QueryRow(t.Context(), `SELECT alerted_at IS NULL FROM dhcp_servers WHERE org_id = 'acme' AND server = '10.0.0.66'`).Scan(&again); err != nil || !again {
		t.Errorf("the next event about it waits: %v, %v", again, err)
	}
	remove(admin, "10.0.0.1")
	if !remove(admin, "000300015e005301").GetWasLast() {
		t.Error("it doesn't say that nothing is left to go by")
	}

	// Only where there's something to hear, only what can be a server, and only so many.
	refusedWith := func(what string, err error, code connect.Code, text string) {
		t.Helper()
		if connect.CodeOf(err) != code || !strings.Contains(err.Error(), text) {
			t.Errorf("%s: %v, want %v with %q", what, err, code, text)
		}
	}
	for text, want := range map[string]string{
		"": "enter the server's address", "2001:db8::1": "goes by its DUID", "0.0.0.0": "can't be a server's address", "224.0.0.1": "can't be", "255.255.255.255": "can't be",
		"router": "neither an IPv4 address nor a DUID", "10.10.100.300": "neither an IPv4 address nor a DUID", "0001": "3 to 130 bytes, and this one has 2", strings.Repeat("ab", 131): "has 131",
	} {
		_, err := allow(editor, "vlan10", text)
		refusedWith(text, err, connect.CodeInvalidArgument, want)
	}
	_, err := allow(editor, "vlan99", "10.0.0.1")
	refusedWith("an interface that nothing is on", err, connect.CodeNotFound, "no network on that interface")
	_, err = editor.settings().RemoveDhcpServer(t.Context(), connect.NewRequest(&apiv1.RemoveDhcpServerRequest{EyeId: "east", Interface: "vlan10", Server: "10.0.0.67"}))
	refusedWith("one that isn't on the list", err, connect.CodeNotFound, "isn't on this list")
	f.exec(`INSERT INTO dhcp_servers (org_id, eye_id, interface, server, allowed, times_seen) SELECT 'acme', 'east', 'vlan10', '10.0.1.' || n, true, 0 FROM generate_series(1, $1) n`, maxAllowed)
	_, err = allow(editor, "vlan10", "10.0.0.67")
	refusedWith("one more than there's room for", err, connect.CodeFailedPrecondition, "100 servers on this list already")
	if _, err = allow(editor, "vlan10", "10.0.1.7"); err != nil {
		t.Errorf("one that's there already: %v", err)
	}
	f.exec(`INSERT INTO dhcp_servers (org_id, eye_id, interface, server, allowed, first_seen, last_seen) SELECT 'acme', 'east', 'vlan10', '10.0.2.' || n, false, $1, $1 FROM generate_series(1, 60) n`, noon)
	if got := editor.segments(t); !strings.HasSuffix(got[len(got)-1], " and 14 more") { // 60, and four from before
		t.Errorf("a list with many strangers ends with %q", got[len(got)-1])
	}

	// Viewers neither see nor change it, and nobody of another organization does.
	f.viewer()
	viewer := f.as("acme-viewer")
	_, err = viewer.settings().ListDhcpServers(t.Context(), connect.NewRequest(&apiv1.ListDhcpServersRequest{}))
	refusedWith("a viewer's list", err, connect.CodePermissionDenied, "editor or an administrator")
	_, err = allow(viewer, "vlan10", "10.0.0.67")
	refusedWith("a viewer's server", err, connect.CodePermissionDenied, "editor or an administrator")
	if got := strings.Join(other.segments(t), "\n"); strings.Contains(got, "vlan10") || strings.Contains(got, "10.0.") {
		t.Errorf("another organization sees\n%s", got)
	}
	_, err = allow(other, "vlan10", "10.0.0.1")
	refusedWith("another organization", err, connect.CodeNotFound, "no network on that interface")
}
