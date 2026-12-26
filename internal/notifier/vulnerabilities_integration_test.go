//go:build integration

package notifier

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
)

func service(at string, port uint32, product, version string) *eventsv1.VulnerableService {
	return &eventsv1.VulnerableService{AddressSpaceId: "lan", Ip: ip(at), Transport: eventsv1.Transport_TRANSPORT_TCP, Port: port, Product: product, Version: version}
}

func TestIntegrationWhatAlertsAboutVulnerabilitiesSay(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	n := w.notifier(t, nil)
	f := func(v float32) *float32 { return &v }

	bad := &eventsv1.Vulnerability{
		CveId: "CVE-2024-0001", Severity: "critical", Cvss: f(9.8), Epss: f(0.94), Kev: true,
		Services: []*eventsv1.VulnerableService{service("192.0.2.7", 80, "nginx", "1.24.0")},
	}
	unrated := &eventsv1.Vulnerability{
		CveId: "CVE-2026-0002", Severity: "unknown",
		Services: []*eventsv1.VulnerableService{service("2001:db8::7", 443, "evil.example.com", "1.0 @room"), service("192.0.2.7", 443, "nginx", "1.24.0")},
	}
	var many []*eventsv1.Vulnerability
	for i := range 12 {
		many = append(many, &eventsv1.Vulnerability{CveId: fmt.Sprintf("CVE-2025-%04d", i+1), Severity: "low", Epss: f(0.0004)})
	}
	const device, site = "Device: Front Desk Printer", "Site: Main Office"
	const note = "Note: this goes by the version that the software gives; nobody has tested it"
	const badSays = "CVE-2024-0001: critical (CVSS 9.8), known to be exploited, 94% chance of being exploited within 30 days, on 192.0.2.7:80/tcp with nginx 1.24.0"
	const badDetails = `{"cvss":9.8,"epss":0.94,"id":"CVE-2024-0001","kev":true,"services":[{"address_space":{"id":"lan","name":"LAN"},"ip":"192.0.2.7","port":80,"product":"nginx","transport":"tcp","version":"1.24.0"}],"severity":"critical","unrepaired":false}`

	manySay := []string{"300 new vulnerabilities on Front Desk Printer", device, "IP address: 192.0.2.7"}
	var manyDetails []string
	for i := range 10 {
		manySay = append(manySay, fmt.Sprintf("CVE-2025-%04d: low, under 1%% chance of being exploited within 30 days", i+1))
		manyDetails = append(manyDetails, fmt.Sprintf(`{"cvss":null,"epss":0.0004,"id":"CVE-2025-%04d","kev":false,"services":[],"severity":"low","unrepaired":false}`, i+1))
	}
	manySay = append(manySay, "And: 290 more", note, site)

	for _, tt := range []struct {
		what    string
		event   *eventsv1.Event
		says    []string // what's between the title and the time
		details string
	}{
		{
			"a new one", w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_VulnNew{VulnNew: &eventsv1.VulnNew{Vulnerabilities: []*eventsv1.Vulnerability{bad}, Total: 1}}
			}),
			[]string{"New vulnerability: CVE-2024-0001 on Front Desk Printer", device, "IP address: 192.0.2.7", badSays, note, site},
			`{"total":1,"vulnerabilities":[` + badDetails + `]}`,
		},
		{
			"two that are exploited, on software that says what looks like a link", w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_VulnKev{VulnKev: &eventsv1.VulnKev{Vulnerabilities: []*eventsv1.Vulnerability{bad, unrated}, Total: 2}}
			}),
			[]string{
				"2 exploited vulnerabilities on Front Desk Printer", device, "IP address: 192.0.2.7", badSays,
				"CVE-2026-0002: not rated yet, on [2001:db8::7]:443/tcp with evil[.]example[.]com 1[.]0 [@]room and other services", note, site,
			},
			`{"total":2,"vulnerabilities":[` + badDetails + `,{"cvss":null,"epss":null,"id":"CVE-2026-0002","kev":false,"services":[` +
				`{"address_space":{"id":"lan","name":"LAN"},"ip":"2001:db8::7","port":443,"product":"evil.example.com","transport":"tcp","version":"1.0 @room"},` +
				`{"address_space":{"id":"lan","name":"LAN"},"ip":"192.0.2.7","port":443,"product":"nginx","transport":"tcp","version":"1.24.0"}],"severity":"unknown","unrepaired":false}]}`,
		},
		{
			"one that's likely to be exploited", w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_VulnEpss{VulnEpss: &eventsv1.VulnEpss{Vulnerabilities: []*eventsv1.Vulnerability{bad}, Total: 1, Threshold: 0.5}}
			}),
			[]string{"Vulnerability is likely to be exploited: CVE-2024-0001 on Front Desk Printer", device, "IP address: 192.0.2.7", badSays, note, site},
			`{"total":1,"vulnerabilities":[` + badDetails + `]}`,
		},
		{
			"one that nobody has repaired", w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_VulnKev{VulnKev: &eventsv1.VulnKev{Total: 1, Vulnerabilities: []*eventsv1.Vulnerability{
					{CveId: "CVE-2026-0003", Severity: "high", Kev: true, Unrepaired: true, Services: []*eventsv1.VulnerableService{service("192.0.2.7", 80, "nginx", "")}},
				}}}
			}),
			[]string{
				"Exploited vulnerability: CVE-2026-0003 on Front Desk Printer", device, "IP address: 192.0.2.7",
				"CVE-2026-0003: high, known to be exploited, and nobody has named a version that repairs it, on 192.0.2.7:80/tcp with nginx", note, site,
			},
			`{"total":1,"vulnerabilities":[{"cvss":null,"epss":null,"id":"CVE-2026-0003","kev":true,"services":[` +
				`{"address_space":{"id":"lan","name":"LAN"},"ip":"192.0.2.7","port":80,"product":"nginx","transport":"tcp","version":""}],"severity":"high","unrepaired":true}]}`,
		},
		{
			"one behind a proxy", w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_VulnKev{VulnKev: &eventsv1.VulnKev{Total: 1, Vulnerabilities: []*eventsv1.Vulnerability{
					{CveId: "CVE-2026-0004", Severity: "high", Kev: true, PassedOn: true, Services: []*eventsv1.VulnerableService{service("192.0.2.7", 443, "Apache httpd", "2.4.49")}},
				}}}
			}),
			[]string{
				"Exploited vulnerability: CVE-2026-0004 on Front Desk Printer (passed on by this proxy)", device, "IP address: 192.0.2.7",
				"CVE-2026-0004: high, known to be exploited, passed on by this proxy, so it may run on another machine, or on this one, on 192.0.2.7:443/tcp with Apache httpd 2.4.49", note, site,
			},
			`{"total":1,"vulnerabilities":[{"cvss":null,"epss":null,"id":"CVE-2026-0004","kev":true,"passed_on":true,"services":[` +
				`{"address_space":{"id":"lan","name":"LAN"},"ip":"192.0.2.7","port":443,"product":"Apache httpd","transport":"tcp","version":"2.4.49"}],"severity":"high","unrepaired":false}]}`,
		},
		{
			"one that nobody can tell", w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_VulnNamed{VulnNamed: &eventsv1.VulnNamed{Total: 1, Vulnerabilities: []*eventsv1.Vulnerability{
					{CveId: "CVE-2026-0005", Severity: "high", Kev: true, VendorSays: "before build 7, see evil.example.com @room", Services: []*eventsv1.VulnerableService{service("192.0.2.7", 443, "nginx", "1.24.0")}},
				}}}
			}),
			[]string{
				"Exploited vulnerability, not confirmed: CVE-2026-0005 on Front Desk Printer", device, "IP address: 192.0.2.7",
				"CVE-2026-0005: high, known to be exploited, on 192.0.2.7:443/tcp with nginx 1.24.0; about the versions, the vendor writes: before build 7, see evil[.]example[.]com [@]room",
				"Note: it's in software that's on this device, but it isn't clear whether the version here has it", site,
			},
			`{"total":1,"vulnerabilities":[{"cvss":null,"epss":null,"id":"CVE-2026-0005","kev":true,"services":[` +
				`{"address_space":{"id":"lan","name":"LAN"},"ip":"192.0.2.7","port":443,"product":"nginx","transport":"tcp","version":"1.24.0"}],"severity":"high","unrepaired":false,"vendor_says":"before build 7, see evil.example.com @room"}]}`,
		},
		{
			"one of what the device runs itself", w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_VulnNew{VulnNew: &eventsv1.VulnNew{Total: 1, Vulnerabilities: []*eventsv1.Vulnerability{
					{CveId: "CVE-2026-0004", Severity: "high", Software: "ExtremeXOS 30.7.1.1"},
				}}}
			}),
			[]string{
				"New vulnerability: CVE-2026-0004 on Front Desk Printer", device, "IP address: 192.0.2.7",
				"CVE-2026-0004: high, in ExtremeXOS 30[.]7[.]1[.]1, which the device runs itself", note, site,
			},
			`{"total":1,"vulnerabilities":[{"cvss":null,"epss":null,"id":"CVE-2026-0004","kev":false,"services":[],"severity":"high","software":"ExtremeXOS 30.7.1.1","unrepaired":false}]}`,
		},
		{
			"more than an alert has room for", w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_VulnNew{VulnNew: &eventsv1.VulnNew{Vulnerabilities: many, Total: 300}}
			}),
			manySay, `{"total":300,"vulnerabilities":[` + strings.Join(manyDetails, ",") + `]}`,
		},
	} {
		got, _, err := n.describe(t.Context(), dbtest.AppOf(w.pool), tt.event, triggerOf(tt.event))
		if err != nil {
			t.Errorf("%s: %v", tt.what, err)
			continue
		}
		if tt.what == "one behind a proxy" {
			digest := &alert.Alert{Type: alert.Digest, Summary: &alert.Summary{Total: 1, Events: []alert.Event{*got}}}
			if !strings.Contains(digest.Plain(0), "passed on by this proxy") || !strings.Contains(digest.HTML(0), "passed on by this proxy") {
				t.Error("the digest lost the proxy warning")
			}
		}
		a := &alert.Alert{ID: got.ID, Type: alert.Single, Title: got.Title, Event: got}
		says, _, _ := strings.Cut(a.Plain(0), "\nWhen: ")
		if lines := slices.DeleteFunc(strings.Split(says, "\n"), func(s string) bool { return s == "" }); !slices.Equal(lines, tt.says) {
			t.Errorf("%s says\n  %s\nwant\n  %s", tt.what, strings.Join(lines, "\n  "), strings.Join(tt.says, "\n  "))
		}
		if raw, err := json.Marshal(got.Details); err != nil || string(raw) != tt.details {
			t.Errorf("%s has the details %s, %v\nwant %s", tt.what, raw, err, tt.details)
		}
	}
}

func TestIntegrationWhoHearsAboutVulnerabilities(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	n := w.notifier(t, o)
	hq, all := w.hook(t, "hq"), w.hook(t, "all")
	w.subscribe(t, channel.Subscription{ChannelID: hq.ID, Sites: []string{"hq"}}, channel.Subscription{ChannelID: all.ID, AllSites: true, Randomized: channel.Ignored})
	found := func(id string) func(*eventsv1.Event) {
		return func(ev *eventsv1.Event) {
			ev.Detail = &eventsv1.Event_VulnNew{VulnNew: &eventsv1.VulnNew{
				Vulnerabilities: []*eventsv1.Vulnerability{{CveId: id, Severity: "high", Services: []*eventsv1.VulnerableService{service("192.0.2.8", 80, "nginx", "1.24.0")}}}, Total: 1,
			}}
		}
	}

	// A phone's software is as vulnerable as anything else's. What a network started out with
	// waits for the digest.
	first := w.event("printer", found("CVE-2024-0002"))
	first.Baseline = true
	handle(t, n, w.event("phone", found("CVE-2024-0001")), first)
	w.step(t, n)
	if got := o.got(); !slices.Equal(got, []string{"all |  | New vulnerability: CVE-2024-0001 on 192.0.2.8"}) {
		t.Errorf("there's %q", got)
	}
	w.want(t, "what waits for a digest", `SELECT c.name, i.reason, i.trigger FROM alert_digest_items i JOIN notification_channels c USING (org_id, channel_id) ORDER BY 1`,
		"all baseline new_vuln", "hq baseline new_vuln")
}
