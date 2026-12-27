//go:build integration

package notifier

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
)

func TestIntegrationWhatAlertsAboutServicesSay(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	n := w.notifier(t, nil)
	w.exec(t, `
		INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, product, version, service, worker_id, first_seen, since, last_seen)
		SELECT 'acme', 'lan', ip::inet, transport, port, 1, 'printer', protocol, product, version, '', 'w1', now(), now(), now() FROM (VALUES
			('192.0.2.7', 'tcp', 80, 'http', 'nginx', '1.24.0'), ('192.0.2.7', 'udp', 80, 'quic', '', ''), ('2001:db8::7', 'tcp', 80, 'http', 'evil.example.com', ''),
			('192.0.2.7', 'tcp', 9999, '', '', '')) v (ip, transport, port, protocol, product, version)`)

	behind, err := proto.Marshal(&enrichv1.Service{Protocol: "http", Data: "HTTP/1.1 200 OK\nVia: 1.1 Caddy"})
	if err != nil {
		t.Fatal(err)
	}
	w.exec(t, `
		INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, product, version, service, worker_id, first_seen, since, last_seen)
		VALUES ('acme', 'lan', '192.0.2.7', 'tcp', 8443, 1, 'printer', 'http', 'Apache httpd', '2.4.49', $1, 'w1', now(), now(), now())`, behind)

	const tcp, udp = eventsv1.Transport_TRANSPORT_TCP, eventsv1.Transport_TRANSPORT_UDP
	opened := func(at string, transport eventsv1.Transport, port uint32) func(*eventsv1.Event) {
		return func(ev *eventsv1.Event) {
			ev.Detail = &eventsv1.Event_ServiceOpened{ServiceOpened: &eventsv1.ServiceOpened{AddressSpaceId: "lan", Ip: ip(at), Transport: transport, Port: port}}
		}
	}
	expires := time.Date(2027, 2, 1, 8, 0, 0, 0, time.UTC)
	expiring := func(before time.Duration) func(*eventsv1.Event) {
		return func(ev *eventsv1.Event) {
			ev.OccurredAt = timestamppb.New(expires.Add(-before))
			ev.Detail = &eventsv1.Event_ServiceCertExpiring{ServiceCertExpiring: &eventsv1.ServiceCertExpiring{
				AddressSpaceId: "lan", Ip: ip("192.0.2.7"), Transport: tcp, Port: 443,
				Certificate: &eventsv1.CertificateSummary{Name: "printer.example.com", Sha256: []byte{0xab, 1}, NotAfter: timestamppb.New(expires)},
			}}
		}
	}
	const device, site = "Device: Front Desk Printer", "Site: Main Office"
	const where = `"address_space":{"id":"lan","name":"LAN"},`
	for _, tt := range []struct {
		what    string
		event   *eventsv1.Event
		says    []string // what's between the title and the time
		details string
	}{
		{
			"a changed page", w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_ServicePageChanged{ServicePageChanged: &eventsv1.ServicePageChanged{AddressSpaceId: "lan", Ip: ip("192.0.2.7"), Port: 80, Transport: tcp, Old: &eventsv1.PageSummary{Title: "Home"}, New: &eventsv1.PageSummary{Title: "Files", Login: true}}}
			}),
			[]string{"Web page changed: Front Desk Printer, 192.0.2.7:80/tcp", device, "Service: 192.0.2.7:80/tcp", "Before: Home", "Now: Files, asks for a password", site},
			`{` + where + `"ip":"192.0.2.7","new_app":"","new_login":true,"new_title":"Files","old_app":"","old_login":false,"old_title":"Home","port":80,"transport":"tcp"}`,
		},
		{
			"a page behind a proxy", w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_ServicePageChanged{ServicePageChanged: &eventsv1.ServicePageChanged{AddressSpaceId: "lan", Ip: ip("192.0.2.7"), Port: 80, Transport: tcp, PassedOn: true, Old: &eventsv1.PageSummary{Title: "Home"}, New: &eventsv1.PageSummary{Title: "Files", Login: true}}}
			}),
			[]string{"Web page changed: Front Desk Printer, 192.0.2.7:80/tcp (passed on by this proxy)", device, "Service: 192.0.2.7:80/tcp", "Where: " + proxyWarning, "Before: Home", "Now: Files, asks for a password", site},
			`{` + where + `"ip":"192.0.2.7","new_app":"","new_login":true,"new_title":"Files","old_app":"","old_login":false,"old_title":"Home","passed_on":true,"port":80,"transport":"tcp"}`,
		},
		{
			"a new site", w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_ServiceSiteChanged{ServiceSiteChanged: &eventsv1.ServiceSiteChanged{AddressSpaceId: "lan", Ip: ip("192.0.2.7"), Port: 443, Transport: tcp, Name: "wiki.example.com", Title: "Wiki"}}
			}),
			[]string{"New web site: Front Desk Printer, 192.0.2.7:443/tcp", device, "Service: 192.0.2.7:443/tcp", "Name: wiki[.]example[.]com", "Title: Wiki", site},
			`{` + where + `"ip":"192.0.2.7","port":443,"site":"wiki.example.com","title":"Wiki","transport":"tcp"}`,
		},
		{
			"a site that's gone", w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_ServiceSiteChanged{ServiceSiteChanged: &eventsv1.ServiceSiteChanged{AddressSpaceId: "lan", Ip: ip("192.0.2.7"), Port: 443, Transport: tcp, Name: "wiki.example.com", Gone: true}}
			}),
			[]string{"Web site gone: Front Desk Printer, 192.0.2.7:443/tcp", device, "Service: 192.0.2.7:443/tcp", "Name: wiki[.]example[.]com", site},
			`{` + where + `"gone":true,"ip":"192.0.2.7","port":443,"site":"wiki.example.com","title":"","transport":"tcp"}`,
		},
		{
			"a new service", w.event("printer", opened("192.0.2.7", tcp, 80)),
			[]string{"New service: Front Desk Printer, 192.0.2.7:80/tcp", device, "Service: 192.0.2.7:80/tcp", "Protocol: http", "Software: nginx 1.24.0", site},
			`{` + where + `"ip":"192.0.2.7","port":80,"product":"nginx","protocol":"http","transport":"tcp","version":"1.24.0"}`,
		},
		{
			"the same port over UDP", w.event("printer", opened("192.0.2.7", udp, 80)),
			[]string{"New service: Front Desk Printer, 192.0.2.7:80/udp", device, "Service: 192.0.2.7:80/udp", "Protocol: quic", site},
			`{` + where + `"ip":"192.0.2.7","port":80,"product":"","protocol":"quic","transport":"udp","version":""}`,
		},
		{
			"one that says what looks like a link", w.event("printer", opened("2001:db8::7", tcp, 80)),
			[]string{
				"New service: Front Desk Printer, [2001:db8::7]:80/tcp", device, "Service: [2001:db8::7]:80/tcp", "Protocol: http",
				"Software: evil[.]example[.]com", site,
			},
			`{` + where + `"ip":"2001:db8::7","port":80,"product":"evil.example.com","protocol":"http","transport":"tcp","version":""}`,
		},
		{
			"one that's gone again, on a device without a name", w.event("bare", opened("192.0.2.7", tcp, 81)),
			[]string{"New service: 192.0.2.7:81/tcp", "Service: 192.0.2.7:81/tcp"},
			`{` + where + `"ip":"192.0.2.7","port":81,"transport":"tcp"}`,
		},
		{
			"an uncommon port", w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_ServiceUncommon{ServiceUncommon: &eventsv1.ServiceUncommon{AddressSpaceId: "lan", Ip: ip("192.0.2.7"), Transport: tcp, Port: 9999}}
			}),
			[]string{"Uncommon port: Front Desk Printer, 192.0.2.7:9999/tcp", device, "Service: 192.0.2.7:9999/tcp", site},
			`{` + where + `"ip":"192.0.2.7","port":9999,"product":"","protocol":"","transport":"tcp","version":""}`,
		},
		{
			"a new service behind a proxy", w.event("printer", opened("192.0.2.7", tcp, 8443)),
			[]string{"New service: Front Desk Printer, 192.0.2.7:8443/tcp", device, "Service: 192.0.2.7:8443/tcp", "Protocol: http", "Software: Apache httpd 2.4.49", "Where: " + proxyWarning, site},
			`{` + where + `"ip":"192.0.2.7","passed_on":true,"port":8443,"product":"Apache httpd","protocol":"http","transport":"tcp","version":"2.4.49"}`,
		},
		{
			"an uncommon port behind a proxy", w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_ServiceUncommon{ServiceUncommon: &eventsv1.ServiceUncommon{AddressSpaceId: "lan", Ip: ip("192.0.2.7"), Transport: tcp, Port: 8443, Protocol: "http"}}
			}),
			[]string{"Uncommon port: Front Desk Printer, 192.0.2.7:8443/tcp", device, "Service: 192.0.2.7:8443/tcp", "Protocol: http", "Software: Apache httpd 2.4.49", "Where: " + proxyWarning, site},
			`{` + where + `"ip":"192.0.2.7","passed_on":true,"port":8443,"product":"Apache httpd","protocol":"http","transport":"tcp","version":"2.4.49"}`,
		},
		{
			"a service that's gone", w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_ServiceClosed{ServiceClosed: &eventsv1.ServiceClosed{AddressSpaceId: "lan", Ip: ip("192.0.2.7"), Transport: tcp, Port: 80}}
			}),
			[]string{"Service gone: Front Desk Printer, 192.0.2.7:80/tcp", device, "Service: 192.0.2.7:80/tcp", site},
			`{` + where + `"ip":"192.0.2.7","port":80,"transport":"tcp"}`,
		},
		{
			"a port that only went silent", w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_ServiceClosed{ServiceClosed: &eventsv1.ServiceClosed{AddressSpaceId: "lan", Ip: ip("192.0.2.7"), Transport: tcp, Port: 80, Silent: true}}
			}),
			[]string{
				"Service stopped answering: Front Desk Printer, 192.0.2.7:80/tcp", device, "Service: 192.0.2.7:80/tcp",
				"Maybe filtered: it stayed silent in several scans in a row, so it's gone or behind a firewall", site,
			},
			`{` + where + `"ip":"192.0.2.7","port":80,"silent":true,"transport":"tcp"}`,
		},
		{
			"an open database", w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_ServiceDatabaseOpen{ServiceDatabaseOpen: &eventsv1.ServiceDatabaseOpen{AddressSpaceId: "lan", Ip: ip("192.0.2.7"), Transport: tcp, Port: 6379, Protocol: "redis"}}
			}),
			[]string{
				"Database open to anyone: Front Desk Printer, 192.0.2.7:6379/tcp", device, "Service: 192.0.2.7:6379/tcp", "Database: redis",
				"Problem: it answers without a login", site,
			},
			`{` + where + `"ip":"192.0.2.7","port":6379,"protocol":"redis","transport":"tcp"}`,
		},
		{
			"another certificate", w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_ServiceCertChanged{ServiceCertChanged: &eventsv1.ServiceCertChanged{
					AddressSpaceId: "lan", Ip: ip("192.0.2.7"), Transport: tcp, Port: 443,
					Old: &eventsv1.CertificateSummary{Name: "printer.example.com", Sha256: []byte{0xab, 1}, NotAfter: timestamppb.New(expires)},
					New: &eventsv1.CertificateSummary{Sha256: []byte{0xab, 2}, NotAfter: timestamppb.New(expires.AddDate(1, 0, 0))},
				}}
			}),
			[]string{
				"Certificate changed: Front Desk Printer, 192.0.2.7:443/tcp", device, "Service: 192.0.2.7:443/tcp",
				"Old certificate: printer[.]example[.]com, expires 2027-02-01", "New certificate: without a name, expires 2028-02-01", site,
			},
			`{` + where + `"ip":"192.0.2.7","new_expires_at":"2028-02-01T08:00:00Z","new_name":"","new_sha256":"ab02","old_expires_at":"2027-02-01T08:00:00Z",` +
				`"old_name":"printer.example.com","old_sha256":"ab01","port":443,"transport":"tcp"}`,
		},
		{
			"another certificate, without a date that makes sense", w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_ServiceCertChanged{ServiceCertChanged: &eventsv1.ServiceCertChanged{
					AddressSpaceId: "lan", Ip: ip("192.0.2.7"), Transport: tcp, Port: 443,
					Old: &eventsv1.CertificateSummary{Name: "printer.example.com", Sha256: []byte{0xab, 1}, NotAfter: timestamppb.New(expires)},
					New: &eventsv1.CertificateSummary{Name: "printer.example.com", Sha256: []byte{0xab, 2}},
				}}
			}),
			[]string{
				"Certificate changed: Front Desk Printer, 192.0.2.7:443/tcp", device, "Service: 192.0.2.7:443/tcp",
				"Old certificate: printer[.]example[.]com, expires 2027-02-01", "New certificate: printer[.]example[.]com", site,
			},
			`{` + where + `"ip":"192.0.2.7","new_name":"printer.example.com","new_sha256":"ab02","old_expires_at":"2027-02-01T08:00:00Z",` +
				`"old_name":"printer.example.com","old_sha256":"ab01","port":443,"transport":"tcp"}`,
		},
		{
			"a certificate that expires", w.event("printer", expiring(13*24*time.Hour+time.Minute)),
			[]string{
				"Certificate expires in 14 days: Front Desk Printer, 192.0.2.7:443/tcp", device, "Service: 192.0.2.7:443/tcp",
				"Certificate: printer[.]example[.]com, expires 2027-02-01", site,
			},
			`{` + where + `"expires_at":"2027-02-01T08:00:00Z","ip":"192.0.2.7","name":"printer.example.com","port":443,"sha256":"ab01","transport":"tcp"}`,
		},
		{
			"another host key", w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_ServiceHostkeyChanged{ServiceHostkeyChanged: &eventsv1.ServiceHostkeyChanged{
					AddressSpaceId: "lan", Ip: ip("192.0.2.7"), Transport: tcp, Port: 22, OldFingerprint: "SHA256:old", NewFingerprint: "SHA256:new",
				}}
			}),
			[]string{
				"SSH host key changed: Front Desk Printer, 192.0.2.7:22/tcp", device, "Service: 192.0.2.7:22/tcp", "Old key: SHA256:old", "New key: SHA256:new",
				"Problem: the device was replaced or set up again, or something else answers in its place", site,
			},
			`{` + where + `"ip":"192.0.2.7","new_fingerprint":"SHA256:new","old_fingerprint":"SHA256:old","port":22,"transport":"tcp"}`,
		},
	} {
		got, _, err := n.describe(t.Context(), dbtest.AppOf(w.pool), tt.event, triggerOf(tt.event))
		if err != nil {
			t.Errorf("%s: %v", tt.what, err)
			continue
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
	for left, want := range map[time.Duration]string{
		time.Hour: "Certificate expires within a day", 24 * time.Hour: "Certificate expires within a day", 25 * time.Hour: "Certificate expires in 2 days",
		0: "Certificate expired", -time.Hour: "Certificate expired",
	} {
		ev := w.event("printer", expiring(left))
		got, _, err := n.describe(t.Context(), dbtest.AppOf(w.pool), ev, triggerOf(ev))
		if err != nil {
			t.Fatal(err)
		}
		if title := got.Title.Plain(); title != want+": Front Desk Printer, 192.0.2.7:443/tcp" {
			t.Errorf("%v before it expires, the title is %q", left, title)
		}
	}
}

func TestIntegrationServicesOfPhones(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	n := w.notifier(t, o)
	hq, all := w.hook(t, "hq"), w.hook(t, "all")
	w.subscribe(t, channel.Subscription{ChannelID: hq.ID, Sites: []string{"hq"}}, channel.Subscription{ChannelID: all.ID, AllSites: true, Randomized: channel.Ignored})

	// What a device with a random MAC address offers matters as much as what others do.
	opened := func(ev *eventsv1.Event) {
		ev.Detail = &eventsv1.Event_ServiceOpened{ServiceOpened: &eventsv1.ServiceOpened{AddressSpaceId: "lan", Ip: ip("192.0.2.8"), Transport: eventsv1.Transport_TRANSPORT_TCP, Port: 8080}}
	}
	first := w.event("printer", opened)
	first.Baseline = true
	handle(t, n, w.event("phone", opened), first)
	w.step(t, n)
	if got := o.got(); !slices.Equal(got, []string{"all |  | New service: 192.0.2.8:8080/tcp"}) {
		t.Errorf("there's %q", got)
	}
	w.want(t, "what waits for a digest", `SELECT c.name, i.reason, i.trigger FROM alert_digest_items i JOIN notification_channels c USING (org_id, channel_id) ORDER BY 1`,
		"all baseline new_service", "hq baseline new_service")
}
