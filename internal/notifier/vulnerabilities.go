package notifier

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/outbox"
)

// maxVulns is how many vulnerabilities an alert describes, the worst ones. It counts the others:
// a digest can have a hundred events, with a hundred vulnerabilities each.
const maxVulns = 10

// vulnerabilityList is what every event about vulnerabilities has.
type vulnerabilityList interface {
	GetVulnerabilities() []*eventsv1.Vulnerability
	GetTotal() uint32
}

// vulnerabilitiesOf returns the vulnerabilities that an event is about, or nil if it isn't about
// any.
func vulnerabilitiesOf(ev *eventsv1.Event) vulnerabilityList {
	switch d := ev.GetDetail().(type) {
	case *eventsv1.Event_VulnNew:
		return d.VulnNew
	case *eventsv1.Event_VulnKev:
		return d.VulnKev
	case *eventsv1.Event_VulnEpss:
		return d.VulnEpss
	case *eventsv1.Event_VulnNamed:
		return d.VulnNamed
	}
	return nil
}

// percent writes a probability the way that people say it. Something small isn't nothing.
func percent(p float32) string {
	if p > 0 && p < 0.01 {
		return "under 1%"
	}
	return strconv.FormatFloat(math.Round(float64(p)*100), 'f', 0, 64) + "%"
}

// aboutVulnerabilities describes an event about vulnerabilities. Nobody has tested them, and the
// alert says so.
func aboutVulnerabilities(ctx context.Context, q db.Querier, ev *eventsv1.Event, v vulnerabilityList, d *device, what *alert.Event) error {
	fact := func(label string, text ...any) {
		what.Facts = append(what.Facts, alert.Fact{Label: label, Value: join(text...)})
	}
	list := v.GetVulnerabilities()
	total := max(int(v.GetTotal()), len(list))
	many := total != 1
	var title string
	note := "this goes by the version that the software gives; nobody has tested it"
	switch ev.GetDetail().(type) {
	case *eventsv1.Event_VulnNamed:
		title = "Exploited vulnerability, not confirmed"
		note = "it's in software that's on this device, but it isn't clear whether the version here has it"
		if many {
			title = fmt.Sprintf("%d exploited vulnerabilities, not confirmed,", total)
			note = "they're in software that's on this device, but it isn't clear whether the version here has them"
		}
	case *eventsv1.Event_VulnKev:
		title = "Exploited vulnerability"
		if many {
			title = fmt.Sprintf("%d exploited vulnerabilities", total)
		}
	case *eventsv1.Event_VulnEpss:
		title = "Vulnerability is likely to be exploited"
		if many {
			title = fmt.Sprintf("%d vulnerabilities are likely to be exploited", total)
		}
	default:
		title = "New vulnerability"
		if many {
			title = fmt.Sprintf("%d new vulnerabilities", total)
		}
	}
	who, at := d.label()
	if !many && len(list) == 1 {
		what.Title = join(title+": ", value(list[0].GetCveId()), " on ", who)
	} else {
		what.Title = join(title+" on ", who)
	}
	// Digests list titles only. Keep the warning even when an alert names several programs.
	for _, x := range list {
		if x.GetPassedOn() {
			if many {
				what.Title = join(what.Title, " (includes answers passed on by this proxy)")
			} else {
				what.Title = join(what.Title, " (passed on by this proxy)")
			}
			break
		}
	}
	if d.Name != "" {
		fact("Device", alert.From(d.Name))
	}
	if at != nil {
		fact("IP address", at)
	}

	spaces := map[string]alert.Ref{}
	details := []map[string]any{}
	for _, x := range list[:min(len(list), maxVulns)] {
		services := []map[string]any{}
		for _, s := range x.GetServices() {
			space, ok := spaces[s.GetAddressSpaceId()]
			if !ok {
				var err error
				if space, err = named(ctx, q, `SELECT name FROM address_spaces WHERE org_id = $1 AND address_space_id = $2`, ev.GetOrgId(), s.GetAddressSpaceId()); err != nil {
					return err
				}
				spaces[s.GetAddressSpaceId()] = space
			}
			services = append(services, map[string]any{
				"address_space": space, "ip": addr(s.GetIp()), "port": s.GetPort(), "transport": transportName(s.GetTransport()),
				"product": s.GetProduct(), "version": s.GetVersion(),
			})
		}
		details = append(details, map[string]any{
			"id": x.GetCveId(), "severity": x.GetSeverity(), "cvss": number(x.Cvss), "epss": number(x.Epss), "kev": x.GetKev(), "unrepaired": x.GetUnrepaired(), "services": services, //nolint:protogetter // unset isn't zero
		})
		if s := x.GetSoftware(); s != "" {
			details[len(details)-1]["software"] = s
		}
		about := alert.Say(x.GetSeverity())
		if s := x.GetSeverity(); s == "" || s == "unknown" {
			about = alert.Say("not rated yet")
		}
		if x.Cvss != nil {
			about = join(about, fmt.Sprintf(" (CVSS %.1f)", x.GetCvss()))
		}
		if x.GetKev() {
			about = join(about, ", known to be exploited")
		}
		if x.GetUnrepaired() {
			about = join(about, ", and nobody has named a version that repairs it")
		}
		if x.GetPassedOn() {
			about = join(about, ", "+proxyWarning)
			details[len(details)-1]["passed_on"] = true
		}
		if x.Epss != nil {
			about = join(about, ", "+percent(x.GetEpss())+" chance of being exploited within 30 days")
		}
		if s := x.GetSoftware(); s != "" {
			about = join(about, ", in ", alert.From(s), ", which the device runs itself")
		}
		for n, s := range x.GetServices() {
			if n > 0 {
				about = join(about, " and other services")
				break
			}
			about = join(about, ", on ", value(endpoint(s.GetIp(), s.GetPort(), s.GetTransport())))
			if s.GetProduct() != "" {
				about = join(about, " with ", alert.From(s.GetProduct()))
				if s.GetVersion() != "" {
					about = join(about, " ", versionPart(s.GetVersion()))
				}
			}
		}
		if s := x.GetVendorSays(); s != "" {
			about = join(about, "; about the versions, the vendor writes: ", alert.From(s))
			details[len(details)-1]["vendor_says"] = s
		}
		fact(x.GetCveId(), about)
	}
	if rest := total - len(details); rest > 0 {
		fact("And", fmt.Sprintf("%d more", rest))
	}
	fact("Note", note)
	what.Details["total"], what.Details["vulnerabilities"] = total, details
	if outbox.WhyQuiet(ev) == eventsv1.QuietReason_QUIET_REASON_ONLY_POSSIBLE {
		var all []string
		for _, x := range list {
			all = append(all, x.GetCveId())
		}
		what.Details[detailCVEs] = all
	}
	return nil
}

// detailCVEs has all the vulnerabilities of an event by their IDs, and not only those that it describes. It's for byVulnerability, and in no
// other event.
const detailCVEs = "cves"

// maxCalled is how many devices a line of a digest names.
const maxCalled = 10

// byVulnerability makes one event of a digest for each vulnerability, and not for each device. Otherwise two hundred switches of a kind
// would be two hundred lines. add takes an event, list returns the ones to show and how many there are, those on the most devices first,
// and places how many devices there are at each site.
type byVulnerability struct {
	all   map[string]*affected
	sites map[string]*atSite // by their IDs
	// others are events that don't say which vulnerabilities they're about. They stay as they are, or they'd wait forever.
	others []alert.Event
}

type atSite struct {
	site    *alert.Ref
	devices map[string]bool
}

type affected struct {
	id      string
	first   *alert.Event
	devices map[string]bool
	called  []alert.Text // the first of them
}

func (b *byVulnerability) add(e *alert.Event) {
	which, d, site := e.ID, device{}, "" // it can be gone by now
	if e.Device != nil {
		which, d.Device = e.Device.ID, *e.Device
	}
	if e.Site != nil {
		site = e.Site.ID
	}
	if b.sites[site] == nil {
		b.sites[site] = &atSite{site: e.Site, devices: map[string]bool{}}
	}
	b.sites[site].devices[which] = true
	ids, _ := e.Details[detailCVEs].([]any)
	if len(ids) == 0 {
		b.others = append(b.others, *e)
	}
	for _, one := range ids {
		id, _ := one.(string)
		a := b.all[id]
		if a == nil {
			a = &affected{id: id, first: e, devices: map[string]bool{}}
			b.all[id] = a
		}
		if a.devices[which] {
			continue
		}
		if a.devices[which] = true; len(a.called) < maxCalled {
			who, _ := d.label()
			a.called = append(a.called, who)
		}
	}
}

func (b *byVulnerability) places() (counts []alert.Count) {
	for _, p := range b.sites {
		counts = append(counts, alert.Count{Trigger: alert.KEVNamed, Site: p.site, Count: len(p.devices)})
	}
	name := func(c alert.Count) string {
		if c.Site == nil {
			return ""
		}
		return c.Site.Name + " " + c.Site.ID
	}
	slices.SortFunc(counts, func(x, y alert.Count) int {
		return cmp.Or(cmp.Compare(y.Count, x.Count), cmp.Compare(name(x), name(y)))
	})
	return counts
}

func (b *byVulnerability) list(most int) (events []alert.Event, total int) {
	all := slices.SortedFunc(maps.Values(b.all), func(x, y *affected) int {
		return cmp.Or(cmp.Compare(len(y.devices), len(x.devices)), cmp.Compare(y.id, x.id))
	})
	for _, a := range all[:min(len(all), most)] {
		e := alert.Event{ID: a.first.ID + "/" + a.id, Trigger: a.first.Trigger, OccurredAt: a.first.OccurredAt, Details: map[string]any{"id": a.id, "devices": len(a.devices)}}
		if len(a.devices) == 1 {
			e.Site, e.Device = a.first.Site, a.first.Device
			e.Title = join("Exploited vulnerability, not confirmed: ", value(a.id), " on ", a.called[0])
		} else {
			e.Title = join("Exploited vulnerability, not confirmed: ", value(a.id), fmt.Sprintf(" on %d devices: ", len(a.devices)))
			for i, who := range a.called {
				if i > 0 {
					e.Title = join(e.Title, ", ")
				}
				e.Title = join(e.Title, who)
			}
			if more := len(a.devices) - len(a.called); more > 0 {
				e.Title = join(e.Title, fmt.Sprintf(" and %d more", more))
			}
		}
		events = append(events, e)
	}
	events = append(events, b.others[:min(len(b.others), most-len(events))]...)
	return events, len(all) + len(b.others)
}

// proxyWarning is what people hear of software that a proxy passes on.
const proxyWarning = "passed on by this proxy, so it may run on another machine, or on this one"

// number is a float with 32 bits as people wrote it, or nil.
func number(v *float32) any {
	if v == nil {
		return nil
	}
	n, err := strconv.ParseFloat(strconv.FormatFloat(float64(*v), 'g', -1, 32), 64)
	if err != nil {
		return nil
	}
	return n
}
