// Package trends counts the inventory day by day, and keeps the numbers.
//
// # What a number is
//
// It's always how many devices there were, and always for a whole day in UTC. A device counts for a
// day if it was seen at any time in it. Counting who's there at one moment would miss the laptops
// that are off at midnight, or the machines that are off at noon.
//
// The numbers of today are taken every hour, and each time replace the ones before. The last time is
// after the day has ended, once every eye that's online has told of the next one: by then, the server
// has read all that they had to say. If that takes too long, or nobody counts for the rest of a day, it
// keeps what it has, and isn't complete. If nobody counts at all, it has no numbers: nothing is worked
// out for a day in the past, because the inventory only knows how things are now.
//
// Who was seen on a day is the exception. device_days knows that for a while, so a device that comes
// back right after midnight isn't taken for one that never left, and what an eye couldn't tell until
// its outage was over still counts: the numbers that come from it are counted again then.
//
// # Where they come from
//
// The built-in series come from Postgres, in one statement and so from one moment. Tracked searches
// come from the search index, like any other search. Both count the same way: what a series says
// about today is what its query finds.
//
// # Outages
//
// While an eye is offline, it sees nobody, and then a day has fewer devices for that reason alone.
// The numbers can't tell. So each day has a list of the eyes that were offline in it, and whoever
// shows the numbers says so.
package trends

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/query"
)

// Day is a day in UTC, as the number of days since 1970.
type Day int32

const dayFormat = "2006-01-02"

// DayOf returns the day that a moment is in.
func DayOf(t time.Time) Day { return Day(math.Floor(float64(t.Unix()) / 86400)) }

// ParseDay reads a day such as 2026-12-22.
func ParseDay(s string) (Day, error) {
	t, err := time.Parse(dayFormat, s)
	if err != nil || t.Year() < 1970 {
		return 0, fmt.Errorf("%q isn't a day such as 2026-12-22", s)
	}
	return DayOf(t), nil
}

// Start is the first moment of the day. Its end is the start of the next one.
func (d Day) Start() time.Time { return time.Unix(int64(d)*86400, 0).UTC() }

func (d Day) String() string { return d.Start().Format(dayFormat) }

// goneAfter is how many days a device has to stay away before it counts as gone.
const goneAfter = 7

const (
	// maxValues is how many values of a built-in series are kept for a day, and maxFacetValues how
	// many of a tracked search's facet.
	maxValues, maxFacetValues = 200, 50
	// MaxFilters is how many filters a tracked search can be broken down by.
	MaxFilters = 5
	// Devices is the value that the total of a tracked search goes by.
	Devices = "devices"
)

// Series is a built-in one.
type Series struct {
	ID string
	// Name is for people to read.
	Name string
	// Few says that it has a handful of fixed values, in this order. Otherwise it's nil, and the
	// values are whatever is out there.
	Few []string

	find  func(value string, from, until Day) string
	fresh string // what narrows the query down to what's new since a day, or ""
	// found means that it's about what workers found. How that was on an earlier day, nobody knows.
	found bool
}

// BuiltIn are the built-in series, in the order to show them.
func BuiltIn() []Series { return builtIn }

// Lookup returns the built-in series with an ID, or nil.
func Lookup(id string) *Series {
	i := slices.IndexFunc(builtIn, func(s Series) bool { return s.ID == id })
	if i < 0 {
		return nil
	}
	return &builtIn[i]
}

// seen is for devices that were seen since a day began.
func seen(d Day) string { return "last_seen:>=" + d.String() }

func with(field, value string) string { return query.Default().Lookup(field).With(value) }

// having makes the query for a series that's about one value of a filter.
func having(field string) func(string, Day, Day) string {
	return func(value string, _, until Day) string {
		if value == "" {
			return "" // no query finds what isn't there
		}
		return with(field, value) + " " + seen(until) // nobody can search for a vendor without a letter in its name
	}
}

func fixed(queries map[string]string) func(string, Day, Day) string {
	return func(value string, _, until Day) string {
		q := queries[value]
		if q == "" {
			return ""
		}
		return q + " " + seen(until)
	}
}

const (
	newDevices  = "first_seen"
	newServices = "service.first_seen"
)

var builtIn = []Series{
	{
		ID: "status", Name: "Devices", Few: []string{"active", "provisional", "stale"}, fresh: newDevices,
		find: func(value string, _, until Day) string {
			switch value {
			case "active":
				return "-status:provisional " + seen(until)
			case "provisional":
				return "status:provisional " + seen(until)
			case "stale":
				return "last_seen:<" + until.String()
			}
			return ""
		},
	},
	{
		ID: "changes", Name: "New and gone", Few: []string{"new", "randomized", "baseline", "gone"},
		find: func(value string, from, until Day) string {
			arrived := fmt.Sprintf("arrived:>=%s,<%s", from, until+1)
			switch value {
			case "new":
				return arrived + " randomized:false " + seen(from)
			case "randomized":
				return arrived + " randomized:true " + seen(from)
			case "gone":
				return fmt.Sprintf("last_seen:>=%s,<%s", from-goneAfter, until-goneAfter+1)
			}
			return "" // these never arrived, and neither did those whose arrival is too old to be kept
		},
	},
	{
		// How many hardware addresses, that is. Nobody knows how many people that is.
		ID: "visitors", Name: "Visitors", Few: []string{"seen"},
		find: fixed(map[string]string{"seen": "visitor:true"}),
	},
	{ID: "site", Name: "Sites", find: having("site"), fresh: newDevices},
	{ID: "type", Name: "Types of devices", find: having("device.type"), fresh: newDevices},
	{ID: "vendor", Name: "Vendors", find: having("vendor"), fresh: newDevices},
	{
		ID: "port", Name: "Open ports", fresh: newServices, found: true,
		find: func(value string, _, until Day) string {
			port, transport, _ := strings.Cut(value, "/")
			return fmt.Sprintf("port:%s transport:%s source:active %s", port, transport, seen(until))
		},
	},
	{
		ID: "product", Name: "Products", fresh: newServices, found: true,
		find: having("product"),
	},
	{
		ID: "certificate", Name: "Certificates", Few: []string{"expired", "30d", "later"}, found: true,
		find: fixed(map[string]string{"expired": "ssl.cert.expires:<=0d", "30d": "ssl.cert.expires:>0d,<30d", "later": "ssl.cert.expires:>=30d"}),
	},
	{
		ID: "vulnerability", Name: "Vulnerabilities", Few: []string{"kev", "critical", "high", "medium", "low", "unknown"}, found: true,
		find: func(value string, _, until Day) string {
			if value == "kev" {
				return "vuln.kev:true " + seen(until)
			}
			return with("vuln.severity", value) + " " + seen(until)
		},
	},
}

// Find returns the query that finds the devices with a value, from one day to another: as many as
// the series says for the last day, or for new and gone ones, as many as for all of the days
// together. It's about how things are now, so for days long past it finds those that are left. It's
// "" if there's no such query.
func (s *Series) Find(value string, from, until Day) string {
	return readable(s.find(value, from, until))
}

// readable returns a query unless it can't be read. Anybody can ask for any value.
func readable(q string) string {
	if q == "" || query.Parse(q, query.Options{Phase: indexer.Phase}).Err() != nil {
		return ""
	}
	return q
}

// FindNew narrows Find down to what's new after a day, or returns "" if that can't be told.
func (s *Series) FindNew(value string, after, until Day) string {
	q := s.find(value, until, until)
	if q == "" || s.fresh == "" || value == "stale" {
		return ""
	}
	return readable(fmt.Sprintf("%s %s:>=%s", q, s.fresh, after+1))
}

// NewBetween finds the devices that were first seen after one day and up to the end of another, and
// GoneBetween those that were seen on the first or later, and not since the last one began.
func NewBetween(after, until Day) string {
	return fmt.Sprintf("first_seen:>=%s,<%s %s", after+1, until+1, seen(after+1))
}

// GoneBetween is described with NewBetween.
func GoneBetween(from, until Day) string { return fmt.Sprintf("last_seen:>=%s,<%s", from, until) }

// Filters checks what a tracked search is to be broken down by.
func Filters(names []string) ([]query.Facet, error) {
	if len(names) > MaxFilters {
		return nil, fmt.Errorf("a search can be broken down by up to %d filters", MaxFilters)
	}
	var out []query.Facet
	for _, name := range names {
		if strings.ContainsAny(name, ":,") {
			return nil, fmt.Errorf("%q isn't the name of a filter", name)
		}
		facets, issues := query.ParseFacets(name, maxFacetValues, query.Options{Phase: indexer.Phase})
		if len(issues) > 0 {
			return nil, fmt.Errorf("%s", issues[0].Message)
		}
		f := facets[0]
		switch {
		case f.Field.Type == query.Time:
			// Its values are stretches of time, which are others each day.
			return nil, fmt.Errorf("%s has other values every day, so there's no trend", f.Field.Name)
		case slices.ContainsFunc(out, func(o query.Facet) bool { return o.Field == f.Field }):
			return nil, fmt.Errorf("the filter %s is there twice", f.Field.Name)
		}
		out = append(out, f)
	}
	return out, nil
}
