package indexer

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/classify/proxies"
	"github.com/melonsmasher/panoptes/internal/ingest/single"
	"github.com/melonsmasher/panoptes/internal/query/hostindex"
	"github.com/melonsmasher/panoptes/internal/results/arrivals"
)

// Phase is the latest phase whose fields the documents have. Whatever reads the index has
// to parse queries for the same one.
const Phase = 7

// projection goes up whenever Project starts to make something else out of the same device.
// That rebuilds the index, because the documents in it are at their devices' versions
// already, and can't be replaced one by one. A change to the mapping needs nothing here.
const projection = 34

// largest is as much as the index has room for in a number. With more in any of them, OpenSearch would refuse the whole document, and nobody
// would find the device any more. TestNumbersFitIntoTheIndex has all of them.
const largest = math.MaxInt32

// How much of a device goes into its document. A device can announce as many names and
// services as it likes, and past a limit OpenSearch would refuse the whole document: then a
// device could keep itself out of every search. The most recently seen ones are kept.
const (
	maxBindings  = 1000
	maxServices  = hostindex.MaxEvery
	maxNames     = 200
	maxLocations = 200

	// maxNested is how many of these, and of vulnerabilities, OpenSearch takes in one document.
	// Package hostindex tells it so.
	maxNested = 10_000
)

// Document is a device as the index has it, and as the "source" of a search hit. Package
// hostindex says which of the fields can be searched. The others are for display.
type Document struct {
	Reading        *single.SearchValues `json:"reading,omitempty"`
	SupportEnd     string               `json:"support_end,omitempty"`
	SupportRegular string               `json:"support_regular,omitempty"`
	OrgID          string               `json:"org_id"`
	DeviceID       string               `json:"device_id"`
	Version        int64                `json:"version"`

	// Status is active, stale or provisional.
	Status     string `json:"status"`
	Randomized bool   `json:"randomized"`
	Known      bool   `json:"known"`
	Visitor    bool   `json:"visitor"`
	HasIPv6    bool   `json:"has_ipv6"`
	// HasVuln says that a service has a vulnerability that nobody has suppressed.
	HasVuln bool `json:"has_vuln"`
	// WorstVuln is the worst of those that its versions have for sure. Nil: there are none. It's for display.
	WorstVuln *WorstVuln `json:"worst_vuln,omitempty"`
	// Kind is nil if nobody knows what kind of device it is.
	Kind *Kind `json:"device,omitempty"`
	// Facts are its maker, its model, its serial number and what it runs, by name. They're for display, and the next ones for searches.
	Facts []Fact `json:"facts,omitempty"`
	// OS has the keys of what it runs and of the families that this belongs to, the nearest first.
	OS            []string `json:"os,omitempty"`
	ProbableOS    []string `json:"os_probably,omitempty"`
	Maker         []string `json:"maker,omitempty"`
	ProbableMaker []string `json:"maker_probably,omitempty"`
	Model         []string `json:"model,omitempty"`
	ProbableModel []string `json:"model_probably,omitempty"`
	// SerialNumber and AssetID are what it tells its switch over LLDP-MED. What its services say is in Self.
	SerialNumber string `json:"serial_number,omitempty"`
	AssetID      string `json:"asset_id,omitempty"`
	// Virtual is "yes" and the hypervisor, if that's known, for a virtual machine, also if that's only probable. For
	// anything else it's "no".
	Virtual []string `json:"virtual,omitempty"`
	// ReverseProxy is "yes" and the software, if that's known, for a device that answers for others, also if that's only
	// probable. For anything else it's "no".
	ReverseProxy []string `json:"reverse_proxy,omitempty"`
	MACs         []string `json:"mac,omitempty"`
	Vendors      []string `json:"vendor,omitempty"`
	// ProbableVendors aren't certain, and never have one that's in Vendors as well.
	ProbableVendors []string `json:"probable_vendor,omitempty"`
	// Hostnames has every name once, the primary one first.
	Hostnames []string `json:"hostname,omitempty"`
	// Names says where they came from.
	Names []Name `json:"names,omitempty"`
	Site  *Ref   `json:"site,omitempty"`
	Eyes  []Ref  `json:"eye,omitempty"`
	// Tags are the ones that users gave it. The filter tag: finds those that Panoptes did as well.
	Tags []string `json:"tag,omitempty"`
	// RuleTags are the ones that Panoptes worked out from its services, and those of rules that somebody has made.
	// They're never stored with the users': a device with a tag of a user's is kept forever.
	RuleTags []string `json:"rule_tags,omitempty"`
	// Note is what users wrote about it.
	Note string `json:"note,omitempty"`
	// Person, Ownership and Use are for administrators only. Whoever gives a document to anybody else leaves out People.
	Person           string `json:"person,omitempty"`
	PersonID         string `json:"person_id,omitempty"`
	PersonName       string `json:"person_name,omitempty"` // The filter person: finds this one, too.
	PersonDepartment string `json:"person_department,omitempty"`
	Ownership        string `json:"ownership,omitempty"`
	Use              string `json:"use,omitempty"`
	// SigninRefused is when somebody was last refused as they signed in to the network on it, and SigninReasons why, since then and before. These
	// are for administrators only, too.
	SigninRefused time.Time `json:"signin_refused,omitzero"`
	SigninReasons []string  `json:"signin_reason,omitempty"`

	FirstSeen time.Time `json:"first_seen,omitzero"`
	LastSeen  time.Time `json:"last_seen,omitzero"`
	// ArrivedAt is FirstSeen if its arrival was news, and nothing if it was just there when a network
	// was first looked at, or if the event about it is gone. Whoever wants to know whether a device is
	// new compares it with the time.
	ArrivedAt time.Time `json:"arrived_at,omitzero"`

	// WiFi is what the Wi-Fi is called that it's on: by its own sign-in, or else by the VLANs that it's in behind an access
	// point, or by what that says itself. One VLAN can have several, and then it's on one of them.
	WiFi []string `json:"wifi,omitempty"`

	DHCP *DHCP `json:"dhcp,omitempty"`
	// SNMP is only there for a polled device.
	SNMP      *SNMP             `json:"snmp,omitempty"`
	Bindings  []DocumentBinding `json:"bindings,omitempty"`
	Locations []Location        `json:"locations,omitempty"`
	Services  []Service         `json:"services,omitempty"`
	// Vulns is the deduplicated union of service and device-level vulnerabilities, for device-wide
	// search and facets.
	Vulns []Vulnerability `json:"vulns,omitempty"`

	// Truncated says that the device has more bindings, locations, services, names or
	// vulnerabilities than fit.
	Truncated bool `json:"truncated,omitempty"`
	// Incomplete and VulnsCut say it apart, for whoever may not know about vulnerabilities and what's in pictures:
	// that something else is missing, and that some vulnerabilities are.
	Incomplete bool `json:"incomplete,omitempty"`
	VulnsCut   bool `json:"vulns_cut,omitempty"`
	// MissingServices is how many services didn't fit. Whoever lists services has to say that some
	// aren't there.
	MissingServices int `json:"missing_services,omitempty"`
}

// People are the parts of a document that only administrators get to see.
var People = []string{"person", "person_id", "person_name", "person_department", "ownership", "use", "signin_refused", "signin_reason"}

// Kind is what kind of device something is.
type Kind struct {
	// Type is one of classify.Types.
	Type string `json:"type"`
}

// known puts what's known about the device where searches look for it.
func (d *Document) known() {
	d.Virtual, d.ReverseProxy = []string{classify.NotVirtual}, []string{classify.NoProxy}
	for _, f := range d.Facts {
		values, probably := f.Several, f.Probably
		if f.Value != "" {
			values = []string{f.Value}
		}
		in := func(certain, probable *[]string, values []string) {
			if probably {
				certain = probable
			}
			for _, v := range values {
				if !slices.Contains(*certain, v) {
					*certain = append(*certain, v)
				}
			}
		}
		switch f.Fact {
		case classify.Maker:
			in(&d.Maker, &d.ProbableMaker, values)
		case classify.Virtual:
			if f.Value != classify.NotVirtual {
				d.Virtual = []string{"yes"}
				if classify.HypervisorName(f.Value) != "" {
					d.Virtual = append(d.Virtual, f.Value)
				}
			}
		case classify.ReverseProxy:
			if f.Value != classify.NoProxy {
				d.ReverseProxy = append([]string{"yes"}, slices.DeleteFunc(slices.Clone(values), func(v string) bool { return proxies.Name(v) == "" })...)
			}
		case classify.Model:
			in(&d.Model, &d.ProbableModel, values)
		case classify.Serial:
			d.SerialNumber = f.Value
		case classify.Asset:
			d.AssetID = f.Value
		case classify.OS:
			// If it says two things, it may only have one of them: it could have been changed in the last week. A stack with two
			// models has both, so those are certain.
			probably = probably || f.Value == ""
			for _, v := range values {
				in(&d.OS, &d.ProbableOS, append([]string{v}, classify.SystemsAbove(v)...))
			}
		}
	}
}

// IsNew says whether the device is new at a time, as package arrivals defines it.
func (d *Document) IsNew(now time.Time) bool {
	return !d.ArrivedAt.IsZero() && d.ArrivedAt.After(now.Add(-arrivals.NewFor))
}

// Ref is something with a name of its own, such as a site.
type Ref struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// DHCP is what a device said when it asked for an address.
type DHCP struct {
	Hostname    string `json:"hostname,omitempty"`
	VendorClass string `json:"vendor_class,omitempty"`
	// Fingerprint is the options it asked for, in order, such as "1,3,6,15".
	Fingerprint string `json:"fingerprint,omitempty"`
}

// SNMP is what a switch, a router or an access point says about itself when it's polled.
type SNMP struct {
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	Location    string `json:"location,omitempty"`
	Contact     string `json:"contact,omitempty"`
	// StartedAt is when it did, or the part of it that answers SNMP. It's zero if it doesn't say.
	StartedAt time.Time `json:"started_at,omitzero"`
}

// Location is a switch port that the device is plugged into, or was the last time that it was
// seen, in one VLAN.
type Location struct {
	Switch SwitchPort `json:"switch"`
	// VLAN is nil if it isn't known.
	VLAN *int `json:"vlan,omitempty"`
	// AP is the access point that the device is connected through. One that isn't polled only has a name. It's nil if
	// there's none, or if nobody can tell which one it is.
	AP *AccessPoint `json:"ap,omitempty"`
	// LLDP is who announces themselves on the port. That can be the device, or a phone or an access
	// point that it's connected through.
	LLDP *LLDP `json:"lldp,omitempty"`
	// Port is how the port runs and what's written on it. It's nil if nothing is known about that, and for a device that isn't
	// plugged in there itself, but connected through something else.
	Port  *PortRuns `json:"port,omitempty"`
	Since time.Time `json:"since,omitzero"`
	// WiFi is what the Wi-Fi there is called, if there's an access point on the port. The document has it for the device
	// as a whole.
	WiFi []string `json:"-"`
}

// PortRuns is how a port runs, as long as something is connected to it, and what an administrator has written on it.
type PortRuns struct {
	// Speed is in Mbit/s, and Duplex half or full.
	Speed       int64  `json:"speed,omitempty"`
	Duplex      string `json:"duplex,omitempty"`
	Description string `json:"description,omitempty"`
	// Errors is how many frames went wrong on it in the last days, see inventory.PortErrors. A cable that comes and goes has them too
	// while it's gone.
	Errors int64 `json:"errors,omitempty"`
}

// AccessPoint is what a device is connected through. ID is the access point's as a device, or empty if it isn't polled.
type AccessPoint struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name"`
}

// SwitchPort is a port of a switch. ID is the switch's as a device.
type SwitchPort struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Port string `json:"port"`
}

// LLDP is what the neighbors on a port say about themselves, over LLDP or CDP.
type LLDP struct {
	Names        []string `json:"name,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
}

// DocumentBinding is an address in a document.
type DocumentBinding struct {
	IP    string `json:"ip"`
	Space Ref    `json:"aspace"`
	// State is hostindex.StateOpen or hostindex.StateLastKnown.
	State     string    `json:"state"`
	Contested bool      `json:"contested,omitempty"`
	FirstSeen time.Time `json:"first_seen,omitzero"`
	LastSeen  time.Time `json:"last_seen,omitzero"`
}

// Service is something the device offers on the network.
type Service struct {
	Port int `json:"port"`
	// Transport is tcp or udp, and Source passive or active.
	Transport string `json:"transport"`
	Protocol  string `json:"protocol,omitempty"`
	Source    string `json:"source"`
	// IP is the address that it was found at, and SpaceID the address space that this is in. Only
	// active ones have them.
	IP      string `json:"ip,omitempty"`
	SpaceID string `json:"aspace_id,omitempty"`
	// Data is the banner.
	Data    string   `json:"data,omitempty"`
	MDNS    *MDNS    `json:"mdns,omitempty"`
	NetBIOS *NetBIOS `json:"netbios,omitempty"`
	UPnP    *UPnP    `json:"upnp,omitempty"`

	// The rest is what asking the service found out, by Shodan's names.
	Product string   `json:"product,omitempty"`
	Version string   `json:"version,omitempty"`
	CPEs    []string `json:"cpe,omitempty"`
	OS      string   `json:"os,omitempty"`
	Hash    *int32   `json:"hash,omitempty"`
	// PassedOn means that a reverse proxy relayed this answer, and that the software may run elsewhere: see proxies.Elsewhere.
	PassedOn bool `json:"passed_on,omitempty"`
	// AskedAs is the name that the page was asked by, if the address alone got none. It's only for display.
	AskedAs string `json:"asked_as,omitempty"`
	// OtherSites is how many sites a web server has besides that one. It's only for display, too.
	OtherSites int `json:"other_sites,omitempty"`
	// Access is open if it answers without a login, and login if it doesn't.
	Access string `json:"access,omitempty"`
	App    *App   `json:"app,omitempty"`
	Self   *Self  `json:"self,omitempty"`
	HTTP   *HTTP  `json:"http,omitempty"`
	HasSSL *bool  `json:"has_ssl,omitempty"`
	SSL    *SSL   `json:"ssl,omitempty"`
	SSH    *SSH   `json:"ssh,omitempty"`
	SMB    *SMB   `json:"smb,omitempty"`
	// HasScreenshot is nil for passive ones, like HasSSL.
	HasScreenshot *bool       `json:"has_screenshot,omitempty"`
	Screenshot    *Screenshot `json:"screenshot,omitempty"`
	// Vulns are the known vulnerabilities that its version has. Nobody has tested them.
	Vulns []Vulnerability `json:"vulns,omitempty"`
	// Unchecked says that there are none because it doesn't give its version, so nobody can tell. Nil: it isn't
	// known what software it is.
	Unchecked *bool `json:"unchecked,omitempty"`

	FirstSeen time.Time `json:"first_seen,omitzero"`
	LastSeen  time.Time `json:"last_seen,omitzero"`
}

// MDNS is a service that was announced over mDNS.
type MDNS struct {
	// Service is the type, such as _ipp._tcp, and Name the instance.
	Service string `json:"service,omitempty"`
	Name    string `json:"name,omitempty"`
}

// NetBIOS is what a computer calls itself over NetBIOS.
type NetBIOS struct {
	Name      string `json:"name,omitempty"`
	Workgroup string `json:"workgroup,omitempty"`
}

// UPnP is what an SSDP announcement said.
type UPnP struct {
	NT       string `json:"nt,omitempty"`
	USN      string `json:"usn,omitempty"`
	Server   string `json:"server,omitempty"`
	Location string `json:"location,omitempty"`

	// From the device's own description.
	DeviceType   string `json:"device_type,omitempty"`
	Manufacturer string `json:"manufacturer,omitempty"`
	ModelName    string `json:"model_name,omitempty"`
	FriendlyName string `json:"friendly_name,omitempty"`
}

// Project makes a device's document. It mustn't be called for one that's gone.
func Project(d Device) Document {
	doc := Document{Reading: d.Reading, SupportEnd: d.SupportEnd, SupportRegular: d.SupportRegular,
		OrgID: d.OrgID, DeviceID: d.DeviceID, Version: d.Version,
		Status: d.status(), Randomized: d.Randomized, Known: d.Known, Visitor: d.Visitor,
		MACs: sorted(d.MACs), Vendors: sorted(d.Vendors), Site: d.Site, Tags: sorted(d.Tags), Note: d.Note, Person: d.Person, PersonID: d.PersonID, PersonName: d.PersonName, PersonDepartment: d.PersonDepartment, Ownership: d.Ownership, Use: d.Use,
		SigninRefused: d.SigninRefused, SigninReasons: d.SigninReasons,
		FirstSeen: d.FirstSeen, LastSeen: d.LastSeen, ArrivedAt: d.ArrivedAt,
	}
	doc.ProbableVendors = sorted(slices.DeleteFunc(slices.Clone(d.ProbableVendors), func(v string) bool { return slices.Contains(d.Vendors, v) }))
	doc.RuleTags = OnePerTag(slices.Concat(ruleTags(d.Services), d.GivenTags))
	doc.Eyes = slices.Clone(d.Eyes)
	slices.SortFunc(doc.Eyes, func(a, b Ref) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID)) })
	if d.SNMP != (SNMP{}) {
		snmp := d.SNMP
		doc.SNMP = &snmp
	}
	if d.Type != "" {
		doc.Kind = &Kind{d.Type}
	}
	doc.Facts = slices.SortedFunc(slices.Values(d.Facts), func(a, b Fact) int { return strings.Compare(a.Fact, b.Fact) })
	doc.known()
	var cut [5]bool
	doc.Names, cut[0] = d.names()
	dhcp := d.DHCP
	if i := slices.IndexFunc(doc.Names, func(n Name) bool { return n.Source == "dhcp" }); i >= 0 {
		dhcp.Hostname = doc.Names[i].Name
	}
	if dhcp != (DHCP{}) {
		doc.DHCP = &dhcp
	}
	for _, n := range doc.Names {
		if !slices.ContainsFunc(doc.Hostnames, func(h string) bool { return strings.EqualFold(h, n.Name) }) {
			doc.Hostnames = append(doc.Hostnames, n.Name)
		}
	}
	doc.Bindings, doc.HasIPv6, cut[1] = d.bindings()
	doc.Services, cut[2] = d.services()
	doc.MissingServices = len(d.Services) - len(doc.Services)
	doc.Locations, cut[3] = d.locations()
	doc.WiFi = d.wifi()
	doc.Vulns = unionVulns(d.Services, d.DeviceVulns)
	doc.HasVuln = slices.ContainsFunc(doc.Vulns, func(v Vulnerability) bool { return !v.Suppressed })
	doc.WorstVuln = worstOf(doc.Vulns)
	doc.VulnsCut = fitVulns(&doc.Vulns, doc.Services, maxNested-len(doc.Bindings)-len(doc.Services)-len(doc.Locations))
	cut[4] = fitTexts(doc.Services, maxTexts)
	pictures := fitPictures(doc.Services, maxPictureTexts)
	doc.Incomplete = slices.Contains(cut[:], true)
	doc.Truncated = doc.Incomplete || doc.VulnsCut || pictures
	return doc
}

func (d Device) status() string {
	switch {
	case d.Stale:
		return "stale"
	case d.Provisional:
		return "provisional"
	}
	return "active"
}

func (d Device) names() (names []Name, cut bool) {
	names = slices.DeleteFunc(slices.Clone(d.Names), func(n Name) bool { return n.Name == "" })
	rank := func(n Name) int {
		if i := slices.Index(nameSources, n.Source); i >= 0 {
			return i
		}
		return len(nameSources)
	}
	slices.SortFunc(names, func(a, b Name) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), b.LastSeen.Compare(a.LastSeen), cmp.Compare(a.Name, b.Name))
	})
	return first(names, maxNames)
}

// bindings returns the open ones. For a stale device, it adds the last one that it had in
// each address space, separately for IPv4 and IPv6: a search for an IPv4 range should find
// a device that last answered over IPv6.
func (d Device) bindings() (out []DocumentBinding, ipv6, cut bool) {
	list := slices.Clone(d.Bindings)
	slices.SortFunc(list, func(a, b Binding) int {
		open := func(b Binding) int {
			if b.Open {
				return 0
			}
			return 1
		}
		return cmp.Or(open(a)-open(b), b.LastSeen.Compare(a.LastSeen), a.IP.Compare(b.IP), cmp.Compare(a.Space.ID, b.Space.ID))
	})
	type family struct {
		space string
		ipv4  bool
	}
	have := map[family]bool{}
	list = slices.DeleteFunc(list, func(b Binding) bool {
		f := family{b.Space.ID, b.IP.Unmap().Is4()}
		drop := !b.Open && (!d.Stale || have[f])
		if !drop {
			have[f] = true
			ipv6 = ipv6 || !f.ipv4
		}
		return drop
	})
	list, cut = first(list, maxBindings)
	slices.SortFunc(list, func(a, b Binding) int {
		return cmp.Or(cmp.Compare(a.Rank, b.Rank), cmp.Compare(a.Space.Name, b.Space.Name), a.IP.Unmap().Compare(b.IP.Unmap()), cmp.Compare(a.Space.ID, b.Space.ID))
	})
	for _, b := range list {
		state := hostindex.StateOpen
		if !b.Open {
			state = hostindex.StateLastKnown
		}
		out = append(out, DocumentBinding{
			IP: b.IP.Unmap().WithZone("").String(), Space: b.Space, State: state, Contested: b.Contested,
			FirstSeen: b.FirstSeen, LastSeen: b.LastSeen,
		})
	}
	return out, ipv6, cut
}

// locations returns the ones where it has been last, by switch and port.
func (d Device) locations() (list []Location, cut bool) {
	vlan := func(l Location) int {
		if l.VLAN == nil {
			return 0
		}
		return *l.VLAN
	}
	compare := func(a, b Location) int {
		return cmp.Or(cmp.Compare(a.Switch.Name, b.Switch.Name), cmp.Compare(a.Switch.ID, b.Switch.ID), cmp.Compare(a.Switch.Port, b.Switch.Port), cmp.Compare(vlan(a), vlan(b)))
	}
	list = slices.Clone(d.Locations)
	slices.SortFunc(list, func(a, b Location) int { return cmp.Or(b.Since.Compare(a.Since), compare(a, b)) })
	list, cut = first(list, maxLocations)
	// Two MAC addresses of a device can be in one place, and one of them can have been unplugged since. Then the other one says
	// how the port runs.
	runs := func(l Location) int {
		if l.Port == nil || l.Port.Speed == 0 && l.Port.Duplex == "" {
			return 1
		}
		return 0
	}
	slices.SortFunc(list, func(a, b Location) int {
		return cmp.Or(compare(a, b), cmp.Compare(runs(a), runs(b)), b.Since.Compare(a.Since))
	})
	list = slices.CompactFunc(list, func(a, b Location) bool { return compare(a, b) == 0 })
	for i := range list {
		list[i].WiFi = nil // the document has it for the device as a whole
		// Some switches say the largest number there is if they don't know how fast a port runs.
		if p := list[i].Port; p != nil && max(p.Speed, p.Errors) > largest {
			runs := *p
			runs.Speed, runs.Errors = min(p.Speed, largest), min(p.Errors, largest)
			list[i].Port = &runs
		}
	}
	return list, cut
}

// wifi returns what the Wi-Fi is called that it's on.
func (d Device) wifi() (names []string) {
	if d.OwnWiFi != "" {
		return []string{d.OwnWiFi}
	}
	for _, l := range d.Locations {
		names = append(names, l.WiFi...)
	}
	return sorted(names)
}

func (d Device) services() (list []Service, cut bool) {
	list = slices.Clone(d.Services)
	if len(list) > maxServices {
		slices.SortStableFunc(list, func(a, b Service) int { return b.LastSeen.Compare(a.LastSeen) })
		list, cut = first(list, maxServices)
	}
	slices.SortStableFunc(list, func(a, b Service) int {
		return cmp.Or(cmp.Compare(a.Port, b.Port), cmp.Compare(a.Transport, b.Transport),
			cmp.Compare(a.Protocol, b.Protocol), cmp.Compare(a.Source, b.Source), cmp.Compare(a.instance(), b.instance()))
	})
	return list, cut
}

// instance tells apart services of one protocol on one port.
func (s Service) instance() string {
	switch {
	case s.Source == "active":
		return s.IP
	case s.MDNS != nil:
		return s.MDNS.Service + "\x00" + s.MDNS.Name
	case s.UPnP != nil:
		return s.UPnP.USN
	}
	return ""
}

func first[T any](list []T, most int) ([]T, bool) {
	if len(list) > most {
		return list[:most], true
	}
	return list, false
}

// OnePerTag sorts tags, and leaves out those that are the same to searches as one before them.
func OnePerTag(tags []string) (out []string) {
	for _, t := range sorted(tags) {
		if !slices.ContainsFunc(out, func(o string) bool { return strings.ToLower(o) == strings.ToLower(t) }) { //nolint:staticcheck // as the index compares them
			out = append(out, t)
		}
	}
	return out
}

func sorted(list []string) []string {
	return slices.Compact(slices.Sorted(slices.Values(list)))
}

// encode returns the document as JSON on a single line.
func (d Document) encode() ([]byte, error) {
	var b bytes.Buffer
	out := json.NewEncoder(&b)
	out.SetEscapeHTML(false)              // nobody takes this for a page, and pages would be up to six times as long
	if err := out.Encode(d); err != nil { // a year with five digits, for example
		return nil, fmt.Errorf("indexer: encoding device %s: %w", d.DeviceID, err)
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// DocumentID is what a device's document is called. It's unique over all organizations: IDs have no dots in
// them.
func DocumentID(k Key) string { return k.OrgID + "." + k.DeviceID }

func parseDocumentID(id string) (Key, bool) {
	org, device, ok := strings.Cut(id, ".")
	return Key{org, device}, ok && org != "" && device != ""
}
