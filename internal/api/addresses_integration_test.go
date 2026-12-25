//go:build integration

package api

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
)

func (b *browser) addresses() apiv1connect.AddressServiceClient {
	return apiv1connect.NewAddressServiceClient(b, b.f.web.URL)
}

// ago is a time in days before noon.
func daysAgo(n float64) time.Time { return noon.Add(-time.Duration(n * 24 * float64(time.Hour))) }

// past is an address that has had many holders, with the times in days before noon:
//
//	400-300  old, which is retired, and is only in the history
//	300-200  laptop, last seen 210 days before
//	200-190  nobody
//	190-100  phone, under the ID that it had before it was merged into laptop
//	150      somebody who claimed it, and never had it
//	100-     nas
//
// In another address space, it's always been the printer's. Other organizations have the same.
func (f *fixture) past() {
	f.t.Helper()
	f.networks()
	for _, org := range []string{"other", "acme"} {
		for id, status := range map[string]string{"old": "retired", "laptop": "active", "nas": "active", "printer": "stale"} {
			f.device(org, id, status)
		}
		f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) SELECT $1, d, 'dhcp', $1 || ' ' || d, $2, $2 FROM unnest('{old,laptop,nas}'::text[]) d`, org, noon)
	}
	for _, org := range []string{"other", "acme"} {
		f.merged(org, "phone", "laptop")
		history := func(id, device, mac string, from, last, to float64, reason string) {
			f.t.Helper()
			f.exec(`INSERT INTO binding_history (org_id, binding_id, address_space_id, ip, mac, earlier_macs, device_id, opened_at, closed_at, close_reason, last_observed, sources, lookups)
				VALUES ($1, $2, 'lan', '192.0.2.7', $3::text::macaddr, '{}', $4, $5, $6, $7, $8, '[]', '[]')`, org, id, mac, device, daysAgo(from), daysAgo(to), reason, daysAgo(last))
		}
		history("h1", "old", "00:00:5e:00:53:01", 400, 300, 300, "taken")
		history("h2", "laptop", "00:00:5e:00:53:02", 300, 210, 200, "absent")
		history("h3", "phone", "00:00:5e:00:53:03", 190, 100, 100, "taken")
		history("h4", "printer", "00:00:5e:00:53:04", 150, 150, 150, "contested")
		f.bind(org, "nas", "lan", "192.0.2.7", daysAgo(100), "", time.Time{})
		f.bind(org, "printer", "lab", "192.0.2.7", daysAgo(500), "", time.Time{})
	}
}

func TestIntegrationWhoHadAnAddress(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.past()
	f.viewer()
	b := f.as("acme-viewer")
	list := func(req *apiv1.ListAddressHoldersRequest) []string {
		t.Helper()
		resp, err := b.addresses().ListAddressHolders(t.Context(), connect.NewRequest(req))
		if err != nil {
			t.Fatal(err)
		}
		days := func(x *timestamppb.Timestamp) string {
			if x == nil {
				return "now"
			}
			return fmt.Sprint(noon.Sub(x.AsTime()).Hours() / 24)
		}
		var out []string
		for _, h := range resp.Msg.GetHolders() {
			s := fmt.Sprintf("%s (%s) in %s %s-%s %s", h.GetDevice().GetId(), h.GetDevice().GetName(), h.GetAddressSpace().GetId(), days(h.GetFrom()), days(h.GetTo()), h.GetEndedBecause())
			if h.GetRetired() {
				s += " retired"
			}
			if h.GetCertain() {
				s += " certain"
			}
			out = append(out, strings.TrimSpace(s))
		}
		return out
	}
	at := func(days float64) *timestamppb.Timestamp { return timestamppb.New(daysAgo(days)) }
	const nas, phone, laptop, old = "nas (acme nas) in lan 100-now", "laptop (acme laptop) in lan 190-100 taken", "laptop (acme laptop) in lan 300-200 absent", "old (acme old) in lan 400-300 taken retired"
	const printer = "printer (192.0.2.7) in lab 500-now"
	for name, tt := range map[string]struct {
		req  *apiv1.ListAddressHoldersRequest
		want []string
	}{
		"all of them":            {&apiv1.ListAddressHoldersRequest{Ip: " 192.0.2.7 "}, []string{nas, printer, phone, laptop, old}},
		"an address space":       {&apiv1.ListAddressHoldersRequest{Ip: "192.0.2.7", AddressSpaceId: "lan"}, []string{nas, phone, laptop, old}},
		"another form of it":     {&apiv1.ListAddressHoldersRequest{Ip: "::ffff:192.0.2.7", AddressSpaceId: "lab"}, []string{printer}},
		"now":                    {&apiv1.ListAddressHoldersRequest{Ip: "192.0.2.7", AddressSpaceId: "lan", At: at(0)}, []string{nas + "  certain"}},
		"long ago":               {&apiv1.ListAddressHoldersRequest{Ip: "192.0.2.7", AddressSpaceId: "lan", At: at(350)}, []string{old + " certain"}},
		"before it was clear":    {&apiv1.ListAddressHoldersRequest{Ip: "192.0.2.7", AddressSpaceId: "lan", At: at(205)}, []string{laptop}},
		"nobody":                 {&apiv1.ListAddressHoldersRequest{Ip: "192.0.2.7", AddressSpaceId: "lan", At: at(195)}, nil},
		"while it was contested": {&apiv1.ListAddressHoldersRequest{Ip: "192.0.2.7", AddressSpaceId: "lan", At: at(150)}, []string{phone}},
		"before anybody":         {&apiv1.ListAddressHoldersRequest{Ip: "192.0.2.7", At: at(1000)}, nil},
		"another address":        {&apiv1.ListAddressHoldersRequest{Ip: "192.0.2.8"}, nil},
	} {
		if got := list(tt.req); !slices.Equal(got, tt.want) {
			t.Errorf("%s: got\n  %s\nwant\n  %s", name, strings.Join(got, "\n  "), strings.Join(tt.want, "\n  "))
		}
	}
	for name, tt := range map[string]struct {
		req  *apiv1.ListAddressHoldersRequest
		code connect.Code
	}{
		"no address":                 {&apiv1.ListAddressHoldersRequest{Ip: "nas"}, connect.CodeInvalidArgument},
		"an address with a zone":     {&apiv1.ListAddressHoldersRequest{Ip: "fe80::1%eth0"}, connect.CodeInvalidArgument},
		"the future":                 {&apiv1.ListAddressHoldersRequest{Ip: "192.0.2.7", At: at(-1)}, connect.CodeInvalidArgument},
		"an address space of nobody": {&apiv1.ListAddressHoldersRequest{Ip: "192.0.2.7", AddressSpaceId: "nowhere"}, connect.CodeNotFound},
	} {
		_, err := b.addresses().ListAddressHolders(t.Context(), connect.NewRequest(tt.req))
		wantCode(t, err, tt.code, name)
	}

	f.exec(`INSERT INTO binding_history (org_id, binding_id, address_space_id, ip, mac, earlier_macs, device_id, opened_at, closed_at, close_reason, last_observed, sources, lookups)
		SELECT 'acme', 'many' || n, 'lan', '192.0.2.9', NULL, '{}', 'nas', $1::timestamptz - n * interval '1 hour', $1::timestamptz - n * interval '1 hour', 'absent', $1, '[]', '[]' FROM generate_series(1, 250) n`, noon)
	seen, cursor := 0, ""
	for range 3 {
		resp, err := b.addresses().ListAddressHolders(t.Context(), connect.NewRequest(&apiv1.ListAddressHoldersRequest{Ip: "192.0.2.9", Cursor: cursor}))
		if err != nil {
			t.Fatal(err)
		}
		seen, cursor = seen+len(resp.Msg.GetHolders()), resp.Msg.GetNextCursor()
	}
	if seen != 250 || cursor != "" {
		t.Errorf("there were %d holders, and then %q", seen, cursor)
	}
}

// An answer about some time says what speaks against it: when the device was really seen there, whether an eye was
// looking, and who else it could have been.
func TestIntegrationHowSureWhoHadAnAddress(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.viewer()
	_, key := f.key("acme", 0, "lan", "lab")
	b := f.as("acme-viewer")
	for _, org := range []string{"other", "acme"} {
		for _, id := range []string{"nas", "tablet", "phone", "rogue"} {
			f.device(org, id, "active")
		}
	}
	h := func(n float64) time.Time { return noon.Add(-time.Duration(n * float64(time.Hour))) }
	bind := func(id, device, mac string, from, last float64, to *float64, reason string) {
		t.Helper()
		var closed *time.Time
		var why *string
		if to != nil {
			at := h(*to)
			closed, why = &at, &reason
		}
		f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, closed_at, close_reason, last_bound, last_observed, source_interval, relevant_until)
			VALUES ('acme', $1, 'lan', '192.0.2.7', $2::text::macaddr, $3, 1, $4, $5, $6, $7, $7, '5 minutes', $5)`, id, mac, device, h(from), closed, why, h(last))
	}
	hours := func(n float64) *float64 { return &n }
	// The tablet left 50 hours ago, which was clear 48 hours ago. The phone came 40 hours ago, and is still there. In
	// between, somebody else used the address for an hour. A phone sleeps now and then.
	const tabletMAC, phoneMAC, rogueMAC = "00:00:5e:00:53:01", "00:00:5e:00:53:02", "00:00:5e:00:53:03"
	bind("b1", "tablet", tabletMAC, 90, 50, hours(48), "absent")
	bind("b2", "phone", phoneMAC, 40, 0.05, nil, "")
	bind("b3", "rogue", rogueMAC, 21, 20, hours(20), "contested")
	for _, x := range []struct {
		mac        string
		from, to   float64
		every, org string
	}{{tabletMAC, 90, 50, "5 minutes", "acme"}, {phoneMAC, 40, 31, "5 minutes", "acme"}, {phoneMAC, 30, 10, "5 minutes", "acme"}, {phoneMAC, 7, 0.05, "5 minutes", "acme"}, {rogueMAC, 90, 0, "7 minutes", "other"}} {
		f.exec(`INSERT INTO sightings (org_id, address_space_id, ip, seen_at, mac) SELECT $1, 'lan', '192.0.2.7', t, $2::text::macaddr FROM generate_series($3::timestamptz, $4::timestamptz, $5::text::interval) t`, x.org, x.mac, h(x.from), h(x.to), x.every)
	}
	f.exec(`INSERT INTO watch_posts (org_id, post_id, reporter, eye_id, range_id, address_space_id, cidr, posted_from) VALUES ('acme', 'p1', 'east', 'east', 'office', 'lan', '192.0.2.0/24', $1)`, h(100))
	f.exec(`INSERT INTO eye_outages (org_id, eye_id, last_heard_at, declared_at, ended_at) VALUES ('acme', 'east', $1, $1, $2)`, h(10), h(7))
	f.exec(`INSERT INTO collection_gaps (org_id, eye_id, message_id, reason, lost_from, lost_to, losses, received_at) VALUES ('acme', 'east', 'm1', 'outbox_age', $1, $2, '[]', $2), ('acme', 'east', 'm2', 'outbox_age', $3, $4, '[]', $4)`, h(60), h(58), h(70.05), h(70))

	ask := func(ago float64) string {
		t.Helper()
		resp := call(t, b.addresses().ListAddressHolders, &apiv1.ListAddressHoldersRequest{Ip: "192.0.2.7", At: timestamppb.New(h(ago))})
		when := func(x *timestamppb.Timestamp) string {
			if x == nil {
				return "?"
			}
			return fmt.Sprintf("%.1f", noon.Sub(x.AsTime()).Hours())
		}
		var out []string
		for _, x := range resp.GetHolders() {
			line := fmt.Sprintf("%s seen %s and %s", x.GetDevice().GetId(), when(x.GetSeenBefore()), when(x.GetSeenAfter()))
			if x.GetCertain() {
				line += ", certain"
			}
			out = append(out, line)
		}
		for _, x := range resp.GetOthers() {
			out = append(out, fmt.Sprintf("or %s %s to %s", x.GetDevice().GetId(), when(x.GetFrom()), when(x.GetTo())))
		}
		for _, x := range resp.GetUnwatched() {
			line := fmt.Sprintf("unwatched in %s from %s to %s", x.GetAddressSpace().GetId(), when(x.GetFrom()), when(x.GetTo()))
			for _, e := range x.GetEyes() {
				line += " by " + e.GetName()
			}
			out = append(out, line)
		}
		if resp.GetWatchingForgotten() {
			out = append(out, "forgotten")
		}
		// A program gets the same answer, in short.
		sure := len(resp.GetHolders()) == 1 && resp.GetHolders()[0].GetCertain()
		if got := f.ask(key, "/192.0.2.7?at="+url.QueryEscape(h(ago).Format(time.RFC3339)), "", nil); len(got.body.Results) != len(resp.GetHolders()) || len(got.body.Results) == 1 && *got.body.Results[0].Certain != sure {
			t.Errorf("%v hours ago, the lookup API says %s", ago, got.raw)
		}
		return strings.Join(out, "; ")
	}
	for ago, want := range map[float64]string{
		80:    "tablet seen 80.0 and 80.0, certain",
		70.02: "tablet seen 70.1 and 70.0, certain", // three minutes are no gap
		59:    "tablet seen 59.0 and 59.0; unwatched in lan from 60.0 to 58.0 by acme East",
		49:    "tablet seen 50.0 and ?; or phone 40.0 to ?",
		45:    "or phone 40.0 to ?; or tablet 90.0 to 48.0",
		35:    "phone seen 35.0 and 35.0, certain",
		30.5:  "phone seen 31.0 and 30.0", // it slept, and nobody else was seen
		20.5:  "phone seen 20.5 and 20.5; or rogue 21.0 to 20.0",
		8.5:   "phone seen 10.0 and 7.0; unwatched in lan from 10.0 to 7.0 by acme East",
		1:     "phone seen 1.0 and 1.0, certain",
		0:     "phone seen 0.1 and ?, certain",
		95:    "or tablet 90.0 to 48.0",
		120:   "or tablet 90.0 to 48.0; unwatched in lan from ? to 100.0",
		3000:  "or tablet 90.0 to 48.0; unwatched in lan from ? to 100.0; forgotten",
	} {
		if got := ask(ago); got != want {
			t.Errorf("%v hours ago:\n  got  %s\n  want %s", ago, got, want)
		}
	}

	// If it's quiet, nobody knows for long whether it's still there.
	f.exec(`UPDATE bindings SET last_bound = $1, last_observed = $1 WHERE org_id = 'acme' AND binding_id = 'b2'`, h(3))
	f.exec(`DELETE FROM sightings WHERE org_id = 'acme' AND seen_at > $1`, h(3))
	for ago, want := range map[float64]string{2.8: "phone seen 3.0 and ?, certain", 1: "phone seen 3.0 and ?"} {
		if got := ask(ago); got != want {
			t.Errorf("quiet, %v hours ago:\n  got  %s\n  want %s", ago, got, want)
		}
	}
	// The eye is off again, and then nobody is meant to look there any more.
	f.exec(`INSERT INTO eye_outages (org_id, eye_id, last_heard_at, declared_at) VALUES ('acme', 'east', $1, $1)`, h(2.9))
	if got, want := ask(2.8), "phone seen 3.0 and ?; unwatched in lan from 2.9 to ? by acme East"; got != want {
		t.Errorf("offline:\n  got  %s\n  want %s", got, want)
	}
	f.exec(`UPDATE watch_posts SET posted_until = $1 WHERE org_id = 'acme'`, h(2))
	if got, want := ask(1), "phone seen 3.0 and ?; unwatched in lan from 2.0 to ?"; got != want {
		t.Errorf("without a range:\n  got  %s\n  want %s", got, want)
	}
}

// A program can ask who had an address at some time, and only learns that.
func TestIntegrationLookupOfThePast(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.past()
	f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, service, worker_id, first_seen, since, last_seen)
		SELECT 'acme', 'lan', '192.0.2.7', 'tcp', 6379, generation, 'nas', 'redis', '', 'w1', $1, $1, $1 FROM bindings WHERE org_id = 'acme' AND device_id = 'nas'`, noon)
	_, lan := f.key("acme", 0, "lan")
	all := f.curious("acme", "lan", "lab")
	then := func(days float64) string { return "?at=" + url.QueryEscape(daysAgo(days).Format(time.RFC3339)) }

	f.wantLookup(f.ask(lan, "/192.0.2.7", "", nil), http.StatusOK, "lan=nas", "without a time")
	if got := f.ask(lan, "/192.0.2.7", "", nil); strings.Contains(got.raw, "held_") || strings.Contains(got.raw, "certain") {
		t.Errorf("an ordinary answer has something about the past: %s", got.raw)
	}
	for _, tt := range []struct {
		days    float64
		want    string
		certain bool
	}{{0, "lan=nas", true}, {50, "lan=nas", true}, {150, "lan=laptop stale", false}, {205, "lan=laptop stale", false}, {250, "lan=laptop stale", true}, {350, "lan=old stale", true}} {
		got := f.ask(lan, "/192.0.2.7"+then(tt.days), "", nil)
		what := fmt.Sprintf("%v days before", tt.days)
		f.wantLookup(got, http.StatusOK, tt.want, what)
		if len(got.body.Results) != 1 {
			continue
		}
		r := got.body.Results[0]
		if r.Certain == nil || *r.Certain != tt.certain || r.HeldFrom == nil || r.HeldFrom.After(daysAgo(tt.days)) || (r.HeldTo == nil) != (r.DeviceID == "nas") || r.HeldTo != nil && r.HeldTo.Before(daysAgo(tt.days)) {
			t.Errorf("%s: %s", what, got.raw)
		}
	}
	for _, days := range []float64{195, 1000} {
		f.wantLookup(f.ask(lan, "/192.0.2.7"+then(days), "", nil), http.StatusNotFound, "", fmt.Sprintf("%v days before", days))
	}
	// Of one that's retired, there's the MAC address that it had.
	if r := f.ask(lan, "/192.0.2.7"+then(350), "", nil).body.Results[0]; r.Status != "retired" || !slices.Equal(r.MACs, []string{"00:00:5e:00:53:01"}) || r.FirstSeen.IsZero() || r.Hostnames == nil {
		t.Errorf("a retired device is %+v", r)
	}

	// Several at once, in all address spaces, for a key that sees everything. Nobody knows which ports were
	// open then.
	got := f.ask(all, "", fmt.Sprintf(`{"ips": ["192.0.2.7", "192.0.2.8"], "aspace": "all", "at": %q}`, daysAgo(350).Format(time.RFC3339)), nil)
	if got.status != http.StatusOK || len(got.body.Lookups) != 2 || who(got.body.Lookups[0].Results) != "lab=printer, lan=old stale" && who(got.body.Lookups[0].Results) != "lan=old stale, lab=printer" || len(got.body.Lookups[1].Results) != 0 {
		t.Errorf("several at once: %d %s", got.status, got.raw)
	}
	if now := f.ask(all, "/192.0.2.7"+then(0), "", nil); strings.Contains(now.raw, "services") || strings.Contains(now.raw, "vulns") || strings.Contains(now.raw, "database") {
		t.Errorf("there's something about now in it: %s", now.raw)
	}

	// An answer can be kept, and it's another one for each time that has another holder.
	tag := f.ask(lan, "/192.0.2.7"+then(150), "", nil).header
	if again := f.ask(lan, "/192.0.2.7"+then(150), "", http.Header{"If-None-Match": tag.Values("ETag")}); again.status != http.StatusNotModified {
		t.Errorf("the same again: %d", again.status)
	}
	if other := f.ask(lan, "/192.0.2.7"+then(250), "", http.Header{"If-None-Match": tag.Values("ETag")}); other.status != http.StatusOK {
		t.Errorf("the same device at another time: %d", other.status)
	}

	for name, path := range map[string]string{"no time": "?at=yesterday", "the future": then(-1)} {
		if got := f.ask(lan, "/192.0.2.7"+path, "", nil); got.status != http.StatusBadRequest || got.body.Error == "" {
			t.Errorf("%s: %d %s", name, got.status, got.raw)
		}
	}
	rows, err := f.pool.Query(t.Context(), `SELECT DISTINCT coalesce(round(extract(epoch FROM $1 - about_time) / 86400)::text, 'now') FROM lookup_log WHERE org_id = 'acme' ORDER BY 1`, noon)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var logged []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		logged = append(logged, s)
	}
	if want := []string{"0", "1000", "150", "195", "205", "250", "350", "50", "now"}; !slices.Equal(logged, want) {
		t.Errorf("the log has the times %q, want %q", logged, want)
	}
}
