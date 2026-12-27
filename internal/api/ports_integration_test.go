//go:build integration

package api

import (
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
	"github.com/melonsmasher/panoptes/internal/results/commonports"
)

func TestIntegrationCommonPorts(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('other', 'theirs', 'Theirs', 'lan')`)
	s := f.as("acme-admin").settings()
	set := func(r *apiv1.SetCommonPortsRequest) {
		t.Helper()
		call(t, s.SetCommonPorts, r)
	}
	want := func(what string, want ...*apiv1.CommonPorts) {
		t.Helper()
		if diff := cmp.Diff(want, call(t, s.GetSettings, &apiv1.GetSettingsRequest{}).GetCommonPorts(), protocmp.Transform(), protocmp.IgnoreFields(&apiv1.CommonPorts{}, "revision")); diff != "" {
			t.Errorf("%s (-want +got):\n%s", what, diff)
		}
	}
	// This is where whoever looks for uncommon ports gets them from.
	common := func(what, site string, port uint32, want bool) {
		t.Helper()
		p, err := commonports.At(t.Context(), f.pool, "acme", site)
		if err != nil || p.Has("tcp", port) != want {
			t.Errorf("%s: %d is common at %q: %v, %v", what, port, site, !want, err)
		}
	}
	builtIn := &apiv1.CommonPorts{Tcp: unsigned(commonports.Default().TCP), Udp: unsigned(commonports.Default().UDP), BuiltIn: true}
	want("at first", builtIn)

	hq := &apiv1.Named{Id: "hq", Name: "acme HQ"}
	set(&apiv1.SetCommonPortsRequest{SiteId: "hq", Tcp: []uint32{8443, 22, 22}})
	want("one site", builtIn, &apiv1.CommonPorts{Site: hq, Tcp: []uint32{22, 8443}})
	set(&apiv1.SetCommonPortsRequest{Tcp: []uint32{23}, Udp: []uint32{53}})
	set(&apiv1.SetCommonPortsRequest{SiteId: "hq"})
	want("nothing is common at a site", &apiv1.CommonPorts{Tcp: []uint32{23}, Udp: []uint32{53}}, &apiv1.CommonPorts{Site: hq})
	common("a site with an empty list", "hq", 23, false)
	common("another site", "", 23, true)

	for what, tt := range map[string]struct {
		request *apiv1.SetCommonPortsRequest
		code    connect.Code
	}{
		"port 0":                   {&apiv1.SetCommonPortsRequest{Tcp: []uint32{0}}, connect.CodeInvalidArgument},
		"port 65536":               {&apiv1.SetCommonPortsRequest{Udp: []uint32{65536}}, connect.CodeInvalidArgument},
		"a list to take away":      {&apiv1.SetCommonPortsRequest{Tcp: []uint32{1}, Reset_: true}, connect.CodeInvalidArgument},
		"a site that isn't there":  {&apiv1.SetCommonPortsRequest{SiteId: "x", Tcp: []uint32{1}}, connect.CodeNotFound},
		"resetting one like that":  {&apiv1.SetCommonPortsRequest{SiteId: "x", Reset_: true}, connect.CodeNotFound},
		"another organization's":   {&apiv1.SetCommonPortsRequest{SiteId: "theirs", Tcp: []uint32{1}}, connect.CodeNotFound},
		"more than fit in a table": {&apiv1.SetCommonPortsRequest{Tcp: upTo(maxCommonPorts + 1)}, connect.CodeInvalidArgument},
	} {
		refused(t, what, s.SetCommonPorts, tt.request, tt.code, "")
	}
	set(&apiv1.SetCommonPortsRequest{SiteId: "hq", Reset_: true})
	common("a site without a list any more", "hq", 23, true)
	set(&apiv1.SetCommonPortsRequest{Reset_: true})
	set(&apiv1.SetCommonPortsRequest{Reset_: true}) // which there's nothing left of
	want("at the end", builtIn)
	set(&apiv1.SetCommonPortsRequest{Tcp: upTo(maxCommonPorts)})
}

func upTo(n uint32) (ports []uint32) {
	for p := uint32(1); p <= n; p++ {
		ports = append(ports, p)
	}
	return ports
}

func TestIntegrationServiceEvents(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'annex', 'Annex', 'lab')`) // where no eye is
	f.device("acme", "dev", "active")
	f.device("acme", "elsewhere", "active")
	f.exec(`UPDATE devices SET site_id = 'annex' WHERE device_id = 'elsewhere'`)
	f.exec(`INSERT INTO device_names (org_id, device_id, source, name, reporter, first_seen, last_seen) VALUES ('acme', 'dev', 'mdns', 'printer', 'east', $1, $1)`, noon)

	const tcp, udp = eventsv1.Transport_TRANSPORT_TCP, eventsv1.Transport_TRANSPORT_UDP
	ip := []byte{192, 0, 2, 7}
	hq, annex, lan := &apiv1.Named{Id: "hq", Name: "acme HQ"}, &apiv1.Named{Id: "annex", Name: "Annex"}, &apiv1.Named{Id: "lan", Name: "acme LAN"}
	dev, elsewhere := &apiv1.Named{Id: "dev", Name: "printer"}, &apiv1.Named{Id: "elsewhere"}
	place := func(port uint32, transport, protocol string) *apiv1.Event_ServicePlace {
		return &apiv1.Event_ServicePlace{Ip: "192.0.2.7", AddressSpace: lan, Port: port, Transport: transport, Protocol: protocol}
	}
	cvss, epss := float32(9.8), float32(0.94)
	bad := &eventsv1.Vulnerability{CveId: "CVE-2024-0001", Severity: "critical", Cvss: &cvss, Epss: &epss, Kev: true, Services: []*eventsv1.VulnerableService{
		{AddressSpaceId: "lan", Ip: ip, Transport: tcp, Port: 80, Product: "nginx", Version: "1.24.0"},
	}}
	nginx := place(80, "tcp", "")
	nginx.Product, nginx.Version = "nginx", "1.24.0"
	badly := &apiv1.Event_Vulnerability{CveId: "CVE-2024-0001", Severity: "critical", Cvss: &cvss, Epss: &epss, Kev: true, Services: []*apiv1.Event_ServicePlace{nginx}}
	many, few := []*eventsv1.Vulnerability{bad}, []*apiv1.Event_Vulnerability{badly}
	for range maxEventVulns {
		many = append(many, &eventsv1.Vulnerability{CveId: "CVE-2024-0002", Severity: "unknown"})
		if len(few) < maxEventVulns {
			few = append(few, &apiv1.Event_Vulnerability{CveId: "CVE-2024-0002", Severity: "unknown"})
		}
	}
	site := "annex"
	var want []*apiv1.Event
	for i, tt := range []struct {
		device string
		event  *eventsv1.Event // only its detail
		want   *apiv1.Event    // what comes of that, and its type
	}{
		{
			"dev", &eventsv1.Event{Detail: &eventsv1.Event_ServiceOpened{ServiceOpened: &eventsv1.ServiceOpened{AddressSpaceId: "lan", Ip: ip, Transport: udp, Port: 53}}},
			&apiv1.Event{Type: "service.opened", Device: dev, Site: hq, Detail: &apiv1.Event_Service{Service: place(53, "udp", "")}},
		},
		{
			"dev", &eventsv1.Event{Detail: &eventsv1.Event_ServiceClosed{ServiceClosed: &eventsv1.ServiceClosed{AddressSpaceId: "lan", Ip: ip, Transport: tcp, Port: 80}}},
			&apiv1.Event{Type: "service.closed", Device: dev, Site: hq, Detail: &apiv1.Event_Service{Service: place(80, "tcp", "")}},
		},
		{
			"dev", &eventsv1.Event{Detail: &eventsv1.Event_ServiceClosed{ServiceClosed: &eventsv1.ServiceClosed{AddressSpaceId: "lan", Ip: ip, Transport: tcp, Port: 80, Silent: true}}},
			&apiv1.Event{Type: "service.closed", Device: dev, Site: hq, Detail: &apiv1.Event_Service{Service: func() *apiv1.Event_ServicePlace {
				p := place(80, "tcp", "")
				p.Silent = true
				return p
			}()}},
		},
		{
			"dev", &eventsv1.Event{Detail: &eventsv1.Event_ServiceUncommon{ServiceUncommon: &eventsv1.ServiceUncommon{AddressSpaceId: "lan", Ip: ip, Transport: tcp, Port: 23, Protocol: "telnet"}}},
			&apiv1.Event{Type: "service.uncommon", Device: dev, Site: hq, Detail: &apiv1.Event_Service{Service: place(23, "tcp", "telnet")}},
		},
		{
			"dev", &eventsv1.Event{Detail: &eventsv1.Event_ServiceDatabaseOpen{ServiceDatabaseOpen: &eventsv1.ServiceDatabaseOpen{AddressSpaceId: "lan", Ip: ip, Transport: tcp, Port: 6379, Protocol: "redis"}}},
			&apiv1.Event{Type: "service.database_open", Device: dev, Site: hq, Detail: &apiv1.Event_Service{Service: place(6379, "tcp", "redis")}},
		},
		{
			"dev", &eventsv1.Event{Detail: &eventsv1.Event_ServiceCertChanged{ServiceCertChanged: &eventsv1.ServiceCertChanged{
				AddressSpaceId: "lan", Ip: ip, Transport: tcp, Port: 443,
				Old: &eventsv1.CertificateSummary{Name: "a.example.com", Sha256: []byte{0xab}, NotAfter: at(0)}, New: &eventsv1.CertificateSummary{Sha256: []byte{0xac}, NotAfter: at(-time.Hour)},
			}}},
			&apiv1.Event{Type: "service.cert_changed", Device: dev, Site: hq, Detail: &apiv1.Event_CertChanged_{CertChanged: &apiv1.Event_CertChanged{
				Service: place(443, "tcp", ""), OldName: "a.example.com", OldFingerprint: "ab", NewFingerprint: "ac", ExpiresAt: at(-time.Hour),
			}}},
		},
		{
			"dev", &eventsv1.Event{Detail: &eventsv1.Event_ServiceCertExpiring{ServiceCertExpiring: &eventsv1.ServiceCertExpiring{
				AddressSpaceId: "lan", Ip: ip, Transport: tcp, Port: 443, Certificate: &eventsv1.CertificateSummary{Name: "a.example.com", Sha256: []byte{0xab}, NotAfter: at(-time.Hour)},
			}}},
			&apiv1.Event{Type: "service.cert_expiring", Device: dev, Site: hq, Detail: &apiv1.Event_CertExpiring_{CertExpiring: &apiv1.Event_CertExpiring{
				Service: place(443, "tcp", ""), Name: "a.example.com", ExpiresAt: at(-time.Hour),
			}}},
		},
		{
			"dev", &eventsv1.Event{Detail: &eventsv1.Event_ServicePageChanged{ServicePageChanged: &eventsv1.ServicePageChanged{PassedOn: true, AddressSpaceId: "lan", Ip: ip, Port: 443, Transport: tcp, Old: &eventsv1.PageSummary{Title: "Home"}, New: &eventsv1.PageSummary{Title: "Files", Login: true}}}},
			&apiv1.Event{Type: "service.page_changed", Device: dev, Site: hq, Detail: &apiv1.Event_PageChanged{PageChanged: &apiv1.TimelineEntry_PageChanged{PassedOn: true, AddressSpace: lan, Ip: "192.0.2.7", Port: 443, Old: &apiv1.TimelineEntry_PageChanged_Page{Title: "Home"}, New: &apiv1.TimelineEntry_PageChanged_Page{Title: "Files", Login: true}}}},
		},
		{
			"dev", &eventsv1.Event{Detail: &eventsv1.Event_ServiceSiteChanged{ServiceSiteChanged: &eventsv1.ServiceSiteChanged{AddressSpaceId: "lan", Ip: ip, Port: 443, Transport: tcp, Name: "wiki.example.com", Title: "Wiki", Gone: true}}},
			&apiv1.Event{Type: "service.site_changed", Device: dev, Site: hq, Detail: &apiv1.Event_SiteChanged{SiteChanged: &apiv1.TimelineEntry_SiteChanged{AddressSpace: lan, Ip: "192.0.2.7", Port: 443, Name: "wiki.example.com", Title: "Wiki", Gone: true}}},
		},
		{
			"dev", &eventsv1.Event{Detail: &eventsv1.Event_ServiceHostkeyChanged{ServiceHostkeyChanged: &eventsv1.ServiceHostkeyChanged{
				AddressSpaceId: "lan", Ip: ip, Transport: tcp, Port: 22, OldFingerprint: "SHA256:a", NewFingerprint: "SHA256:b",
			}}},
			&apiv1.Event{Type: "service.hostkey_changed", Device: dev, Site: hq, Detail: &apiv1.Event_HostkeyChanged_{HostkeyChanged: &apiv1.Event_HostkeyChanged{
				Service: place(22, "tcp", "ssh"), OldFingerprint: "SHA256:a", NewFingerprint: "SHA256:b",
			}}},
		},
		{
			"dev", &eventsv1.Event{Detail: &eventsv1.Event_VulnNew{VulnNew: &eventsv1.VulnNew{Vulnerabilities: many, Total: 300}}},
			&apiv1.Event{Type: "vuln.new", Device: dev, Site: hq, Detail: &apiv1.Event_Vulnerabilities_{Vulnerabilities: &apiv1.Event_Vulnerabilities{Vulnerabilities: few, Total: 300}}},
		},
		{
			"dev", &eventsv1.Event{Detail: &eventsv1.Event_VulnKev{VulnKev: &eventsv1.VulnKev{Vulnerabilities: []*eventsv1.Vulnerability{bad}, Total: 1}}},
			&apiv1.Event{Type: "vuln.kev", Device: dev, Site: hq, Detail: &apiv1.Event_Vulnerabilities_{Vulnerabilities: &apiv1.Event_Vulnerabilities{Vulnerabilities: []*apiv1.Event_Vulnerability{badly}, Total: 1}}},
		},
		{
			"dev", &eventsv1.Event{Detail: &eventsv1.Event_VulnEpss{VulnEpss: &eventsv1.VulnEpss{Vulnerabilities: []*eventsv1.Vulnerability{bad}, Total: 1, Threshold: 0.5}}},
			&apiv1.Event{Type: "vuln.epss", Device: dev, Site: hq, Detail: &apiv1.Event_Vulnerabilities_{Vulnerabilities: &apiv1.Event_Vulnerabilities{Vulnerabilities: []*apiv1.Event_Vulnerability{badly}, Total: 1}}},
		},
		{
			"", &eventsv1.Event{Detail: &eventsv1.Event_RuleMatched{RuleMatched: &eventsv1.RuleMatched{RuleId: "R1", RuleName: "Telnet", SiteId: &site, Total: 9, Matches: []*eventsv1.RuleMatched_Match{
				{DeviceId: "dev", Ip: ip, Transport: tcp, Port: 23, Protocol: "telnet"}, {DeviceId: "elsewhere", ReadingLabel: "Power", ReadingValue: "On battery", ObservedAt: timestamppb.New(noon), RestoredAt: timestamppb.New(noon.Add(time.Minute))},
			}}}},
			&apiv1.Event{Type: "rule.matched", Site: annex, Detail: &apiv1.Event_RuleMatched_{RuleMatched: &apiv1.Event_RuleMatched{
				AlertRule: &apiv1.Named{Id: "R1", Name: "Telnet"}, Total: 9,
				Matches: []*apiv1.RuleMatch{{Device: dev, Ip: "192.0.2.7", Port: 23, Transport: "tcp", Protocol: "telnet"}, {Device: elsewhere, ReadingLabel: "Power", ReadingValue: "On battery", ObservedAt: timestamppb.New(noon), RestoredAt: timestamppb.New(noon.Add(time.Minute))}},
			}}},
		},
		{
			"", &eventsv1.Event{Detail: &eventsv1.Event_RuleMatched{RuleMatched: &eventsv1.RuleMatched{RuleId: "R1", RuleName: "Telnet", Total: 1}}},
			&apiv1.Event{Type: "rule.matched", Detail: &apiv1.Event_RuleMatched_{RuleMatched: &apiv1.Event_RuleMatched{AlertRule: &apiv1.Named{Id: "R1", Name: "Telnet"}, Total: 1}}},
		},
	} {
		id := string(rune('a' + i))
		tt.event.EventId, tt.event.OrgId, tt.event.OccurredAt = id, "acme", at(time.Duration(i)*time.Hour)
		if tt.device != "" {
			tt.event.DeviceId = &tt.device
		}
		raw, err := proto.Marshal(tt.event)
		if err != nil {
			t.Fatal(err)
		}
		f.exec(`INSERT INTO events (org_id, event_id, occurred_at, type, device_id, event) VALUES ('acme', $1, $2, $3, $4, $5)`,
			id, tt.event.GetOccurredAt().AsTime(), wire.EventType(tt.event), tt.event.DeviceId, raw)
		tt.want.EventId, tt.want.OccurredAt = id, tt.event.GetOccurredAt()
		want = append(want, tt.want)
	}
	b := f.as("acme-member").events()
	if diff := cmp.Diff(want, call(t, b.ListEvents, &apiv1.ListEventsRequest{}).GetEvents(), protocmp.Transform()); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
	for site, count := range map[string]int{"hq": 13, "annex": 1} {
		if got := call(t, b.ListEvents, &apiv1.ListEventsRequest{SiteIds: []string{site}}).GetEvents(); len(got) != count {
			t.Errorf("at %s, there are %d events, want %d: %v", site, len(got), count, got)
		}
	}
}
