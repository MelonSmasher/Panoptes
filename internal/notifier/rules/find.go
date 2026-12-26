// Package rules turns saved searches into alerts.
//
// A rule's search runs every few minutes. What it finds is compared with what it found before, and
// what's worth telling becomes an event, rule.matched, in the events log and on the message bus.
// From there on, a rule is a trigger like the built-in ones: the notifier sends its events to
// whoever is subscribed.
//
// If the search is about services, each service that it finds is a match of its own. Otherwise each
// device is.
package rules

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/query"
	"github.com/melonsmasher/panoptes/internal/query/hostindex"
)

const (
	// MaxDevices is how many devices a rule's search may find. A search that finds more isn't about
	// anything in particular, and looking through them every few minutes would cost too much.
	MaxDevices = 10_000
	// maxMatches is how many matches a rule may have, for the same reason.
	maxMatches = 2 * MaxDevices
	// page is how many devices are read at a time. A hundred of them with as many services as a
	// document holds make an answer of more than 50 MB.
	page = 100
)

var (
	// ErrTooMany means that a search finds more than MaxDevices, or too many services on them.
	ErrTooMany error = tooMany(fmt.Sprintf("the search finds more than %d devices; make it narrower", MaxDevices))
	// errManyMatches is an ErrTooMany.
	errManyMatches error = tooMany(fmt.Sprintf("the search finds more than %d services; make it narrower", maxMatches))
	// ErrNoIndex means that there's nothing to search, or that it doesn't answer.
	ErrNoIndex = errors.New("the search index isn't available right now")
	// ErrLate means that the index ran out of time, and has only looked at some of the devices. That's about one search and
	// not about the index: others can still work.
	ErrLate = errors.New("the search takes too long, so nobody knows everything that it finds; make it narrower")
)

// tooMany is what's too much about a search.
type tooMany string

func (e tooMany) Error() string { return string(e) }

func (tooMany) Is(target error) bool { return target == ErrTooMany }

// Match is something that a search found: a service, or a device.
type Match struct {
	label, value     string
	readAt, restored time.Time
	DeviceID         string
	// Name is the device's primary hostname, or "".
	Name string
	// Site is where the device is, or nil.
	Site *indexer.Ref
	// Place tells the services of a device apart. It's empty for a device.
	Place string
	// IP is where the service is. For a device, and for a service that was only heard of, it's one of
	// the device's addresses. It isn't valid if there's none.
	IP netip.Addr
	// Space is the address space that IP is in. It's empty if that isn't known.
	Space indexer.Ref
	// Port, Transport and Protocol are only set for a service.
	Port      int
	Transport string
	Protocol  string
	// LastSeen is when the service, or the device, was last seen.
	LastSeen time.Time
	// Incomplete says that the device has more services than the index holds. The search may have
	// missed some.
	Incomplete bool

	// anywhere has every address of the device, if it's not known which one the match is at. IP and
	// Space are the first of them then.
	anywhere []address
	// formerPlace is what Place was before it had the address space in it, or "" if it still is.
	formerPlace string
}

// address is one in an address space. The same one in another can be another device.
type address struct {
	ip    netip.Addr
	space indexer.Ref
}

// Index is where to search.
type Index struct {
	Client *opensearch.Client
	// Name is the index, or its alias. Default indexer.Alias.
	Name string

	most int // instead of MaxDevices, for tests
}

// Parse reads a saved search, in the form that it was written out in.
func Parse(normalized string) *query.Query {
	return query.ParseStored(normalized, indexer.Phase)
}

// AboutServices reports whether what a search finds are services, and not devices.
func AboutServices(q *query.Query) bool {
	return slices.ContainsFunc(q.Alternatives, func(a query.Alternative) bool {
		return slices.ContainsFunc(a.Present, func(o *query.Object) bool { return o.Group == query.Service })
	})
}

// Find returns everything that a search finds in an organization, or an error if that's too much:
// it never leaves anything out without a word. now is what ages in the search count back from.
func (x Index) Find(ctx context.Context, orgID string, q *query.Query, now time.Time) ([]Match, error) {
	if x.Client == nil {
		return nil, ErrNoIndex
	}
	compiled, err := hostindex.Compile(q, hostindex.Options{Now: now, Every: query.Service})
	if err != nil {
		return nil, fmt.Errorf("rules: compiling a search: %w", err)
	}
	services, name, most := AboutServices(q), cmp.Or(x.Name, indexer.Alias), cmp.Or(x.most, MaxDevices)
	body := hostindex.Object{
		"query": hostindex.Object{"bool": hostindex.Object{"filter": []hostindex.Object{{"term": hostindex.Object{"org_id": orgID}}, compiled.Query}}},
		"size":  page, "track_total_hits": most + 1, "timeout": "20s",
		// By ID, so that a device that's seen meanwhile doesn't move from one page to another.
		"sort": []hostindex.Object{{"_id": hostindex.Object{"order": "asc"}}},
		"_source": hostindex.Object{"includes": []string{
			"device_id", "hostname", "site", "last_seen", "bindings.ip", "bindings.aspace", "services.port", "services.transport", "services.protocol", "services.source",
			"services.ip", "services.aspace_id", "services.last_seen", "services.mdns", "services.upnp", "missing_services",
		}},
	}
	var all []Match
	for {
		var answer struct {
			Late bool `json:"timed_out"`
			Hits struct {
				Total struct {
					Value int `json:"value"`
				} `json:"total"`
				Hits []struct {
					Source indexer.Document  `json:"_source"`
					Sort   []json.RawMessage `json:"sort"`
					hostindex.Hit
				} `json:"hits"`
			} `json:"hits"`
		}
		if err := x.Client.Do(ctx, http.MethodPost, "/"+name+"/_search?allow_partial_search_results=false", body, &answer); err != nil {
			switch {
			case errors.Is(ctx.Err(), context.DeadlineExceeded) && len(all) > 0:
				return nil, ErrLate // it does answer, but not soon enough
			case ctx.Err() != nil && !errors.Is(ctx.Err(), context.DeadlineExceeded):
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("%w: %w", ErrNoIndex, err)
		}
		if answer.Late {
			return nil, ErrLate // what's there looks like a whole answer
		}
		if answer.Hits.Total.Value > most {
			return nil, ErrTooMany
		}
		for _, h := range answer.Hits.Hits {
			if !services {
				all = append(all, device(h.Source))
				continue
			}
			var found []Match
			for _, m := range compiled.Matches(h.Hit) {
				if m.Group == query.Service && m.Offset < len(h.Source.Services) {
					found = append(found, service(h.Source, h.Source.Services[m.Offset]))
				}
			}
			if len(found) == 0 {
				// Only a part of the search is about services, and this device fits another one.
				found = []Match{device(h.Source)}
			}
			all = append(all, found...)
		}
		if len(all) > maxMatches {
			return nil, errManyMatches
		}
		n := len(answer.Hits.Hits)
		if n < page {
			return all, nil
		}
		body["search_after"], body["track_total_hits"] = answer.Hits.Hits[n-1].Sort, false
	}
}

// answers reports whether there's an index that can be searched at all.
func (x Index) answers(ctx context.Context) bool {
	if x.Client == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var answer struct {
		Late bool `json:"timed_out"`
	}
	path := "/" + cmp.Or(x.Name, indexer.Alias) + "/_search?allow_partial_search_results=false"
	err := x.Client.Do(ctx, http.MethodPost, path, hostindex.Object{"size": 1, "_source": false, "timeout": "5s"}, &answer)
	return err == nil && !answer.Late
}

// FindDevices returns the IDs of the devices that a search finds, or an error if that's too many. If only isn't nil, it
// looks at no others.
func (x Index) FindDevices(ctx context.Context, orgID string, q *query.Query, now time.Time, only []string) ([]string, error) {
	compiled, err := hostindex.Compile(q, hostindex.Options{Now: now})
	if err != nil {
		return nil, fmt.Errorf("rules: compiling a search: %w", err)
	}
	filter := []hostindex.Object{compiled.Query}
	if only != nil {
		filter = append(filter, these(orgID, only))
	}
	var ids []string
	return ids, x.each(ctx, orgID, filter, func(id string, _ int64) { ids = append(ids, id) })
}

// Versions returns how new each of these devices is in the index, as far as searches see it. One that isn't there is
// left out.
func (x Index) Versions(ctx context.Context, orgID string, ids []string) (map[string]int64, error) {
	versions := map[string]int64{}
	if len(ids) == 0 {
		return versions, nil
	}
	return versions, x.each(ctx, orgID, []hostindex.Object{these(orgID, ids)}, func(id string, version int64) { versions[id] = version })
}

// these is a filter for some devices. device_id isn't a field that can be searched, and looking for it finds nothing.
func these(orgID string, ids []string) hostindex.Object {
	docs := make([]string, len(ids))
	for i, id := range ids {
		docs[i] = indexer.DocumentID(indexer.Key{OrgID: orgID, DeviceID: id})
	}
	return hostindex.Object{"ids": hostindex.Object{"values": docs}}
}

// each goes through the devices that match every one of some filters, with how new they are.
func (x Index) each(ctx context.Context, orgID string, filter []hostindex.Object, fn func(id string, version int64)) error {
	const page = 1000
	if x.Client == nil {
		return ErrNoIndex
	}
	most := cmp.Or(x.most, MaxDevices)
	body := hostindex.Object{
		"query": hostindex.Object{"bool": hostindex.Object{"filter": append([]hostindex.Object{{"term": hostindex.Object{"org_id": orgID}}}, filter...)}},
		"size":  page, "track_total_hits": most + 1, "timeout": "20s", "version": true, "_source": []string{"device_id"},
		"sort": []hostindex.Object{{"_id": hostindex.Object{"order": "asc"}}},
	}
	// Two copies of the index can be a moment apart. This always asks the same one, so that one search doesn't know less
	// than the one before.
	path := "/" + cmp.Or(x.Name, indexer.Alias) + "/_search?allow_partial_search_results=false&preference=panoptes-" + orgID
	for {
		var answer struct {
			Late bool `json:"timed_out"`
			Hits struct {
				Total struct {
					Value int `json:"value"`
				} `json:"total"`
				Hits []struct {
					Version int64 `json:"_version"`
					Source  struct {
						DeviceID string `json:"device_id"`
					} `json:"_source"`
					Sort []json.RawMessage `json:"sort"`
				} `json:"hits"`
			} `json:"hits"`
		}
		if err := x.Client.Do(ctx, http.MethodPost, path, body, &answer); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("%w: %w", ErrNoIndex, err)
		}
		if answer.Late {
			return ErrLate
		}
		if answer.Hits.Total.Value > most {
			return ErrTooMany
		}
		for _, h := range answer.Hits.Hits {
			fn(h.Source.DeviceID, h.Version)
		}
		n := len(answer.Hits.Hits)
		if n < page {
			return nil
		}
		body["search_after"], body["track_total_hits"] = answer.Hits.Hits[n-1].Sort, false
	}
}

func device(d indexer.Document) Match {
	m := Match{DeviceID: d.DeviceID, Site: d.Site, LastSeen: d.LastSeen, Incomplete: d.MissingServices > 0}
	if len(d.Hostnames) > 0 {
		m.Name = d.Hostnames[0]
	}
	for _, b := range d.Bindings {
		if ip, err := netip.ParseAddr(b.IP); err == nil {
			m.anywhere = append(m.anywhere, address{ip, b.Space})
		}
	}
	if len(m.anywhere) > 0 {
		m.IP, m.Space = m.anywhere[0].ip, m.anywhere[0].space
	}
	return m
}

func service(d indexer.Document, s indexer.Service) Match {
	m := device(d)
	m.Port, m.Transport, m.Protocol, m.LastSeen = s.Port, s.Transport, s.Protocol, s.LastSeen
	place := []string{strconv.Itoa(s.Port) + "/" + s.Transport}
	if ip, err := netip.ParseAddr(s.IP); err == nil {
		m.IP, m.Space = ip, indexer.Ref{ID: s.SpaceID}
		place = append(place, ip.String())
		if s.SpaceID != "" { // or else the document is from before services had it
			m.formerPlace = strings.Join(place, " ")
			place = append(place, s.SpaceID)
			// The device's addresses say what it's called.
			if i := slices.IndexFunc(m.anywhere, func(a address) bool { return a.space.ID == s.SpaceID }); i >= 0 {
				m.Space = m.anywhere[i].space
			}
		}
		m.anywhere = nil
	} else {
		place = append(place, s.Protocol)
		switch {
		case s.MDNS != nil:
			place = append(place, s.MDNS.Service, s.MDNS.Name)
		case s.UPnP != nil:
			place = append(place, s.UPnP.USN)
		}
	}
	m.Place = strings.Join(place, " ")
	return m
}

// Ignored is an address and a port that a rule leaves alone.
type Ignored struct {
	IP netip.Addr
	// Port 0 means all of them, and the device itself.
	Port int
	// SpaceID is the address space that it's in. Empty: the address in any of them.
	SpaceID string
}

// ignores reports whether a rule leaves a match alone.
func ignores(list []Ignored, m Match) bool {
	return slices.ContainsFunc(list, func(i Ignored) bool {
		if i.Port != 0 && i.Port != m.Port {
			return false
		}
		covers := func(a address) bool { return i.IP == a.ip && (i.SpaceID == "" || i.SpaceID == a.space.ID) }
		return covers(address{m.IP, m.Space}) || slices.ContainsFunc(m.anywhere, covers)
	})
}

// Split parts what a rule leaves alone from the rest.
func Split(found []Match, list []Ignored) (counted, ignored []Match) {
	for _, m := range found {
		if ignores(list, m) {
			ignored = append(ignored, m)
		} else {
			counted = append(counted, m)
		}
	}
	return counted, ignored
}
