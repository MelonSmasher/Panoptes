//go:build integration

package notifier

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
	"github.com/melonsmasher/panoptes/internal/outbox"
)

// Another site goes into a digest of its own. Whoever has only signed in so far is nobody's news, and isn't in a digest either.
func TestIntegrationQuietReasons(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	n := w.notifier(t, o)
	all := w.hook(t, "all")
	w.subscribe(t, channel.Subscription{ChannelID: all.ID, AllSites: true, Randomized: channel.Ignored})
	opened := func(port uint32, because eventsv1.QuietReason) *eventsv1.Event {
		return w.event("printer", func(ev *eventsv1.Event) {
			ev.Detail = &eventsv1.Event_ServiceOpened{ServiceOpened: &eventsv1.ServiceOpened{AddressSpaceId: "lan", Ip: ip("192.0.2.7"), Transport: eventsv1.Transport_TRANSPORT_TCP, Port: port}}
			outbox.Quieten(ev, because)
		})
	}
	maybe := w.event("printer", func(ev *eventsv1.Event) {
		ev.Detail = &eventsv1.Event_VulnNamed{VulnNamed: &eventsv1.VulnNamed{Total: 1, Vulnerabilities: []*eventsv1.Vulnerability{{CveId: "CVE-2024-3393", Severity: "high", Kev: true, Software: "PAN-OS 98.7.5"}}}}
		outbox.Quieten(ev, eventsv1.QuietReason_QUIET_REASON_ONLY_POSSIBLE)
	})
	handle(t, n, maybe, opened(8080, eventsv1.QuietReason_QUIET_REASON_OTHER_SITE), opened(8081, eventsv1.QuietReason_QUIET_REASON_ONLY_SIGNED_IN))
	w.step(t, n)
	if got := o.got(); len(got) != 0 {
		t.Errorf("people hear at once: %q", got)
	}
	w.want(t, "what waits for a digest", `SELECT reason, trigger FROM alert_digest_items ORDER BY 1`, "only_possible kev_named", "other_site new_service")
}

// Two hundred switches of a kind can all have what attackers use, and nobody can tell whether it's switched on. That's one line, with the
// names behind it, and nobody is told at once.
func TestIntegrationPossibleAndExploited(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	n := w.notifier(t, o)
	all := w.hook(t, "all")
	w.subscribe(t, channel.Subscription{ChannelID: all.ID, AllSites: true, Randomized: channel.Ignored})
	w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'switch-' || i, 1, 'mac', 'active', now(), false, 'hq', now(), now(), now(), now() FROM generate_series(101, 300) i`)
	w.exec(t, `INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) SELECT 'acme', 'switch-' || i, 'rdns', 'sw-' || i, now(), now() FROM generate_series(101, 300) i`)
	maybe := func(device string, cves ...string) {
		t.Helper()
		handle(t, n, w.event(device, func(ev *eventsv1.Event) {
			named := &eventsv1.VulnNamed{Total: uint32(len(cves))} //nolint:gosec // few
			for _, id := range cves {
				named.Vulnerabilities = append(named.Vulnerabilities, &eventsv1.Vulnerability{CveId: id, Severity: "critical", Kev: true, Software: "Example OS 1.2"})
			}
			ev.Detail = &eventsv1.Event_VulnNamed{VulnNamed: named}
			outbox.Quieten(ev, eventsv1.QuietReason_QUIET_REASON_ONLY_POSSIBLE)
		}))
	}
	for i := 101; i <= 300; i++ {
		maybe(fmt.Sprintf("switch-%d", i), "CVE-2024-0001")
	}
	// This one has a dozen more, and an alert only describes ten.
	var many []string
	for i := range 12 {
		many = append(many, fmt.Sprintf("CVE-2024-10%02d", i))
	}
	maybe("printer", many...)
	w.step(t, n)
	if got := o.got(); len(got) != 0 {
		t.Fatalf("people hear at once: %q", got)
	}

	w.pass(24 * time.Hour)
	if err := n.sendDigests(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.want(t, "the digests", `SELECT count(DISTINCT alert_id), count(*) FROM alert_digest_items WHERE alert_id IS NOT NULL`, "1 201")
	var raw []byte
	var d alert.Alert
	if err := w.pool.QueryRow(t.Context(), `SELECT content FROM alerts WHERE content->>'type' = 'digest'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	if d.Subject() != "13 exploited vulnerabilities, not confirmed" || d.Summary.Total != 13 || len(d.Summary.Events) != 13 {
		t.Errorf("the digest is %q, with %d of %d lines", d.Subject(), len(d.Summary.Events), d.Summary.Total)
	}
	ids := map[string]bool{}
	for _, e := range d.Summary.Events {
		ids[e.ID] = true
	}
	if len(ids) != 13 {
		t.Errorf("13 lines have %d IDs", len(ids))
	}
	first := d.Summary.Events[0].Title.Plain()
	if !strings.HasPrefix(first, "Exploited vulnerability, not confirmed: CVE-2024-0001 on 200 devices: sw-101, sw-102, ") || !strings.HasSuffix(first, " and 190 more") || strings.Count(first, "sw-") != 10 {
		t.Errorf("the first line is %q", first)
	}
	if last := d.Summary.Events[12]; last.Title.Plain() != "Exploited vulnerability, not confirmed: CVE-2024-1000 on Front Desk Printer" || last.Device == nil {
		t.Errorf("the last line is %q", last.Title.Plain())
	}
	if text := d.Plain(0); !strings.Contains(text, "\nDevices: 201 at Main Office\n") || strings.Contains(text, "\nand ") || strings.Contains(strings.ToLower(text), "vulnerable") {
		t.Errorf("the text is:\n%s", text)
	}
}

// A row that doesn't say which vulnerabilities it's about can't wait in there for ever. And nobody else's webhook gets the list that's only
// for this digest.
func TestIntegrationPossibleWithoutItsVulnerabilities(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	n := w.notifier(t, &outside{})
	all := w.hook(t, "all")
	w.subscribe(t, channel.Subscription{ChannelID: all.ID, AllSites: true, Randomized: channel.Ignored})
	for _, because := range []eventsv1.QuietReason{eventsv1.QuietReason_QUIET_REASON_ONLY_POSSIBLE, eventsv1.QuietReason_QUIET_REASON_NEW_COVERAGE} {
		handle(t, n, w.event("printer", func(ev *eventsv1.Event) {
			ev.Detail = &eventsv1.Event_VulnNamed{VulnNamed: &eventsv1.VulnNamed{Total: 1, Vulnerabilities: []*eventsv1.Vulnerability{{CveId: "CVE-2024-0001", Severity: "high", Kev: true, Software: "Example OS 1.2"}}}}
			outbox.Quieten(ev, because)
		}))
	}
	w.want(t, "which have the list", `SELECT reason, content->'details'->'cves' IS NOT NULL AS list FROM alert_digest_items ORDER BY 1`, "baseline false", "only_possible true")
	w.exec(t, `UPDATE alert_digest_items SET content = (content::jsonb #- '{details,cves}')::json`)
	w.pass(24 * time.Hour)
	if err := n.sendDigests(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.want(t, "what still waits", `SELECT reason FROM alert_digest_items WHERE alert_id IS NULL`)
	w.want(t, "the digest", `SELECT content->'summary'->>'total', json_array_length(content->'summary'->'events') FROM alerts WHERE content->'summary'->>'reason' = 'only_possible'`, "1 1")
}
