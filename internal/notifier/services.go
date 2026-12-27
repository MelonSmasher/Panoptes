package notifier

import (
	"context"
	"encoding/hex"
	"fmt"
	"math"
	"net/netip"
	"regexp"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/classify/proxies"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// servicePlace is where a service is. Every event about one has it.
type servicePlace interface {
	GetAddressSpaceId() string
	GetIp() []byte
	GetTransport() eventsv1.Transport
	GetPort() uint32
}

// serviceOf returns where the service is that an event is about, or nil if it isn't about one.
func serviceOf(ev *eventsv1.Event) servicePlace {
	switch d := ev.GetDetail().(type) {
	case *eventsv1.Event_ServiceOpened:
		return d.ServiceOpened
	case *eventsv1.Event_ServiceClosed:
		return d.ServiceClosed
	case *eventsv1.Event_ServiceCertChanged:
		return d.ServiceCertChanged
	case *eventsv1.Event_ServiceHostkeyChanged:
		return d.ServiceHostkeyChanged
	case *eventsv1.Event_ServiceCertExpiring:
		return d.ServiceCertExpiring
	case *eventsv1.Event_ServiceDatabaseOpen:
		return d.ServiceDatabaseOpen
	case *eventsv1.Event_ServiceUncommon:
		return d.ServiceUncommon
	case *eventsv1.Event_ServicePageChanged:
		return d.ServicePageChanged
	case *eventsv1.Event_ServiceSiteChanged:
		return d.ServiceSiteChanged
	}
	return nil
}

// endpoint writes an address and a port, such as 192.0.2.7:80/tcp.
func endpoint(ip []byte, port uint32, transport eventsv1.Transport) string {
	a, _ := netip.AddrFromSlice(ip)
	return netip.AddrPortFrom(a.Unmap(), uint16(min(port, math.MaxUint16))).String() + "/" + transportName(transport) //nolint:gosec // just limited
}

func transportName(t eventsv1.Transport) string {
	if t == eventsv1.Transport_TRANSPORT_UDP {
		return "udp"
	}
	return "tcp"
}

const dayFormat = "2006-01-02"

// aboutService describes an event about a service. d is the device that has it.
func aboutService(ctx context.Context, q db.Querier, ev *eventsv1.Event, at servicePlace, d *device, what *alert.Event) error {
	space, err := named(ctx, q, `SELECT name FROM address_spaces WHERE org_id = $1 AND address_space_id = $2`, ev.GetOrgId(), at.GetAddressSpaceId())
	if err != nil {
		return err
	}
	place := value(endpoint(at.GetIp(), at.GetPort(), at.GetTransport()))
	what.Details["ip"], what.Details["address_space"], what.Details["port"], what.Details["transport"] = addr(at.GetIp()), space, at.GetPort(), transportName(at.GetTransport())
	fact := func(label string, v ...any) {
		what.Facts = append(what.Facts, alert.Fact{Label: label, Value: join(v...)})
	}
	// Without a name, the device would go by an address, and there's one in the title already.
	title := func(what string) alert.Text {
		if d.Name == "" {
			return alert.Say(what+": ", place)
		}
		return alert.Say(what+": ", alert.From(d.Name), ", ", place)
	}
	if d.Name != "" {
		fact("Device", alert.From(d.Name))
	}
	fact("Service", place)
	certificate := func(label string, c *eventsv1.CertificateSummary) {
		name := alert.Say("without a name")
		if c.GetName() != "" {
			name = alert.Say(alert.From(c.GetName()))
		}
		if at := c.GetNotAfter(); at != nil {
			fact(label, name, ", expires "+at.AsTime().UTC().Format(dayFormat))
		} else {
			fact(label, name) // some have a date that isn't one
		}
	}
	details := func(prefix string, c *eventsv1.CertificateSummary) {
		what.Details[prefix+"name"], what.Details[prefix+"sha256"] = c.GetName(), hex.EncodeToString(c.GetSha256())
		if at := c.GetNotAfter(); at != nil {
			what.Details[prefix+"expires_at"] = at.AsTime().UTC()
		}
	}

	switch e := ev.GetDetail().(type) {
	case *eventsv1.Event_ServiceOpened, *eventsv1.Event_ServiceUncommon:
		what.Title = title("New service")
		if e, ok := e.(*eventsv1.Event_ServiceUncommon); ok {
			what.Title = title("Uncommon port")
			what.Details["protocol"] = e.ServiceUncommon.GetProtocol()
		}
		return software(ctx, q, ev.GetOrgId(), at, what)

	case *eventsv1.Event_ServiceClosed:
		what.Title = title("Service gone")
		if e.ServiceClosed.GetSilent() {
			// The host hasn't said that nothing is there any more.
			what.Title = title("Service stopped answering")
			what.Details["silent"] = true
			fact("Maybe filtered", "it stayed silent in several scans in a row, so it's gone or behind a firewall")
		}

	case *eventsv1.Event_ServiceDatabaseOpen:
		what.Title = title("Database open to anyone")
		what.Details["protocol"] = e.ServiceDatabaseOpen.GetProtocol()
		fact("Database", alert.From(e.ServiceDatabaseOpen.GetProtocol()))
		fact("Problem", "it answers without a login")
		if e.ServiceDatabaseOpen.GetPassedOn() {
			what.Title = join(what.Title, " (passed on by this proxy)")
			what.Details["passed_on"] = true
			fact("Where", proxyWarning)
		}

	case *eventsv1.Event_ServiceCertChanged:
		c := e.ServiceCertChanged
		what.Title = title("Certificate changed")
		certificate("Old certificate", c.GetOld())
		certificate("New certificate", c.GetNew())
		details("old_", c.GetOld())
		details("new_", c.GetNew())

	case *eventsv1.Event_ServiceCertExpiring:
		c := e.ServiceCertExpiring.GetCertificate()
		left := math.Ceil(c.GetNotAfter().AsTime().Sub(ev.GetOccurredAt().AsTime()).Hours() / 24)
		switch {
		case left <= 0:
			what.Title = title("Certificate expired")
		case left == 1:
			what.Title = title("Certificate expires within a day")
		default:
			what.Title = title(fmt.Sprintf("Certificate expires in %.0f days", left))
		}
		certificate("Certificate", c)
		details("", c)

	case *eventsv1.Event_ServiceHostkeyChanged:
		k := e.ServiceHostkeyChanged
		what.Title = title("SSH host key changed")
		fact("Old key", value(k.GetOldFingerprint()))
		fact("New key", value(k.GetNewFingerprint()))
		fact("Problem", "the device was replaced or set up again, or something else answers in its place")
		what.Details["old_fingerprint"], what.Details["new_fingerprint"] = k.GetOldFingerprint(), k.GetNewFingerprint()

	case *eventsv1.Event_ServiceSiteChanged:
		c := e.ServiceSiteChanged
		what.Title = title("New web site")
		if c.GetGone() {
			what.Title = title("Web site gone")
			what.Details["gone"] = true
		}
		fact("Name", alert.From(c.GetName())) // "Site" is where the device is
		if c.GetTitle() != "" {
			fact("Title", alert.From(c.GetTitle()))
		}
		what.Details["site"], what.Details["title"] = c.GetName(), c.GetTitle()

	case *eventsv1.Event_ServicePageChanged:
		what.Title = title("Web page changed")
		if e.ServicePageChanged.GetPassedOn() {
			what.Title = join(what.Title, " (passed on by this proxy)")
			what.Details["passed_on"] = true
			fact("Where", proxyWarning)
		}
		for _, p := range []struct {
			label, prefix string
			page          *eventsv1.PageSummary
		}{{"Before", "old_", e.ServicePageChanged.GetOld()}, {"Now", "new_", e.ServicePageChanged.GetNew()}} {
			said := []any{"without a title"}
			if p.page.GetTitle() != "" {
				said = []any{alert.From(p.page.GetTitle())}
			}
			if p.page.GetApp() != "" {
				said = append(said, ", ", alert.From(p.page.GetApp()))
			}
			if p.page.GetLogin() {
				said = append(said, ", asks for a password")
			}
			fact(p.label, said...)
			what.Details[p.prefix+"title"], what.Details[p.prefix+"app"], what.Details[p.prefix+"login"] = p.page.GetTitle(), p.page.GetApp(), p.page.GetLogin()
		}
	}
	return nil
}

// plainVersion is what nothing takes for a link or an address, such as 1.24.0 or 9.6p1.
var plainVersion = regexp.MustCompile(`^[0-9]{1,8}(\.[0-9]{1,8}){0,2}(p[0-9]{1,3})?$`)

// versionPart shows a version the way that people write it, if there's no harm in that.
func versionPart(version string) alert.Part {
	if plainVersion.MatchString(version) {
		return value(version)
	}
	return alert.From(version)
}

// software adds what's known by now about what's behind a port.
func software(ctx context.Context, q db.Querier, orgID string, at servicePlace, what *alert.Event) error {
	ip, _ := netip.AddrFromSlice(at.GetIp())
	rows, err := q.Query(ctx, `
		SELECT protocol, product, version, service FROM active_services
		WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND transport = $4 AND port = $5`,
		orgID, at.GetAddressSpaceId(), ip.Unmap(), transportName(at.GetTransport()), at.GetPort())
	if err != nil {
		return fmt.Errorf("notifier: looking up a service: %w", err)
	}
	var protocol, product, version string
	var answer []byte
	if _, err := pgx.ForEachRow(rows, []any{&protocol, &product, &version, &answer}, func() error {
		what.Details["protocol"], what.Details["product"], what.Details["version"] = protocol, product, version
		if protocol != "" {
			what.Facts = append(what.Facts, alert.Fact{Label: "Protocol", Value: alert.Say(alert.From(protocol))})
		}
		if product != "" {
			name := alert.Say(alert.From(product))
			if version != "" {
				name = join(name, " ", versionPart(version))
			}
			what.Facts = append(what.Facts, alert.Fact{Label: "Software", Value: name})
		}
		if s := (&enrichv1.Service{}); proto.Unmarshal(answer, s) == nil && proxies.Elsewhere(s) {
			what.Details["passed_on"] = true
			what.Facts = append(what.Facts, alert.Fact{Label: "Where", Value: alert.Say(proxyWarning)})
		}
		return nil
	}); err != nil {
		return fmt.Errorf("notifier: looking up a service: %w", err)
	}
	return nil // if it's gone again, there's nothing to add
}
