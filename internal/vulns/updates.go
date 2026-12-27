package vulns

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity/called"
)

// UpdateKind is what somebody updates.
type UpdateKind int

const (
	// SoftwareUpdate means the software itself, to a version that its makers have named, or to none if they haven't.
	SoftwareUpdate UpdateKind = iota
	// PackageUpdate means a distribution's package.
	PackageUpdate
	// SystemUpdate means what a device runs itself, such as ExtremeXOS, with everything that comes with it.
	SystemUpdate
	// FirmwareUpdate means the firmware of devices of one kind by one maker, of which only the software that comes with it is known.
	FirmwareUpdate
	// StorageUpdate means software on storage. It can have come with the firmware, or have an update of its own.
	StorageUpdate
)

// Update is one thing that somebody does, on all devices where they'd do the same.
type Update struct {
	// ID stands for it, for as long as it's the same thing to do.
	ID   string
	Kind UpdateKind
	// Name is what the software or the package is called. It's empty for a firmware.
	Name string
	// AtLeast is the version that repairs it, and Later says that it has to be one after that. A distribution has one for each of its releases, so
	// for a package it's in the parts.
	AtLeast string
	Later   bool
	// Distribution is whose package it is, and Without says why there's no version of it.
	Distribution string
	Without      Without
	// Maker and Type are whose firmware it is, and of what kind of device. One of them can be empty.
	Maker, Type string
	// Devices is how many need it, and Probably how many of these are only probably by that maker.
	Devices, Probably int
	// Vulnerabilities is how many different ones the update ends, and the others are how many of these are critical, high, and known to be
	// exploited. If it names no version, it promises nothing, and then they're those that are there.
	Vulnerabilities, Critical, High, Exploited int
	// Open is how many stay open on one of the devices at least, and OpenExploited how many of these are known to be exploited.
	Open, OpenExploited int
	// Since is when the first of them was seen on one of these devices.
	Since time.Time
	Parts []UpdatePart

	urgent bool
	// worst is how many critical ones it ends on the device with the most.
	worst   int
	devices map[string]*updateDevice
}

// UpdatePart is some software that's there now.
type UpdatePart struct {
	Product, Version string
	Devices          int
	// AtLeast is the version of the distribution's package, and Included says that it comes with the system that the update is for.
	AtLeast  string
	Included bool
}

// UpdateDevice is one of the devices that need an update.
type UpdateDevice struct {
	ID, Name, IP string
	// LastKnownIP is only set when there is no uncontested current binding.
	LastKnownIP string
	// Parts are what it has now. Each has one device.
	Parts []UpdatePart
}

// updateDevice is what's known of it while the updates are put together.
type updateDevice struct {
	ip    string
	parts []partKey
}

// updateKey is the same for what's one thing to do.
type updateKey struct {
	kind                        UpdateKind
	name, atLeast, distribution string
	without                     Without
	maker, typ                  string
	later, urgent               bool
}

func (k updateKey) id() string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%#v", k))
	return hex.EncodeToString(sum[:8])
}

type partKey struct {
	product, version, atLeast string
	included                  bool
}

type set[T comparable] map[T]struct{}

func (s set[T]) add(list ...T) {
	for _, x := range list {
		s[x] = struct{}{}
	}
}

// gathered is an update while its devices are still coming in.
type gathered struct {
	names       map[string]int
	devices     map[string]*updateDevice
	probably    set[string]
	ends, stays set[*foundCVE]
	since       time.Time
	parts       map[partKey]int
	worst       int
}

// needed is what one device needs of an update.
type needed struct {
	key  updateKey
	part partKey
	*deviceSoftware
	// ends are what the update ends, or what's there if it promises nothing, and stays is what stays open with it.
	ends, stays []*foundCVE
}

// Updates returns what to update in an organization, the worst first. A device counts if it was seen after recently, as in a search.
func Updates(ctx context.Context, q *pgxpool.Pool, repairs *Repairs, org string, now, recently time.Time) ([]Update, error) {
	found, err := likelyOn(ctx, q, org, now, recently)
	if err != nil {
		return nil, err
	}
	count := 0
	for _, d := range found {
		count += len(d.software)
	}
	about := make([]Affected, 0, count)
	for _, d := range found {
		for _, s := range d.software {
			about = append(about, s.affected(d))
		}
	}
	remedies, err := repairs.Remedies(ctx, q, now, about)
	if err != nil {
		return nil, err
	}
	all := map[updateKey]*gathered{}
	for _, d := range found {
		n := len(d.software)
		gather(all, d, remedies[:n])
		remedies = remedies[n:]
	}
	out := make([]Update, 0, len(all))
	for key, g := range all {
		out = append(out, g.update(key))
	}
	slices.SortFunc(out, worse)
	return out, nil
}

// DevicesOf returns the devices that need an update, by name, but no more than most of them. The update is one of those that Updates has returned.
func DevicesOf(ctx context.Context, q db.Querier, org string, u Update, most int) ([]UpdateDevice, error) {
	rows, _ := q.Query(ctx, `
		SELECT x.device_id, x.name, x.ip FROM (
			SELECT d.device_id, coalesce(`+called.Own+`, '') AS name,
				coalesce((SELECT host(b.ip) FROM bindings b WHERE b.org_id = $1 AND b.device_id = d.device_id AND b.closed_at IS NULL AND NOT b.contested ORDER BY family(b.ip), b.ip LIMIT 1), '') AS ip
			FROM devices d WHERE d.org_id = $1 AND d.device_id = ANY ($2)) x
		ORDER BY x.name = '', lower(x.name), x.device_id LIMIT $3`, org, slices.Collect(maps.Keys(u.devices)), most)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (d UpdateDevice, err error) {
		if err := row.Scan(&d.ID, &d.Name, &d.IP); err != nil {
			return d, err
		}
		here := u.devices[d.ID]
		if d.IP == "" {
			d.LastKnownIP = here.ip
		}
		for _, part := range here.parts {
			d.Parts = append(d.Parts, part.of(1))
		}
		slices.SortFunc(d.Parts, comparePart)
		return d, nil
	})
	if err != nil {
		return nil, fmt.Errorf("vulns: naming the devices of an update: %w", err)
	}
	return list, nil
}

// gather puts what one device has where it belongs. remedies are those for its software.
func gather(all map[updateKey]*gathered, d *foundDevice, remedies []Remedy) {
	var rows [mostOnDevice]needed
	list := rows[:len(d.software)]
	var system updateKey
	var withFirmware, exploited bool
	for i, s := range d.software {
		r := remedies[i]
		n := needed{key: updateKey{kind: SoftwareUpdate, name: nameOf(s.cpe), atLeast: r.Version, later: r.Later}, part: partKey{product: s.product, version: s.version}, deviceSoftware: s, ends: s.cves}
		switch {
		case s.own:
			n.key.kind = SystemUpdate
			system = n.key
		case r.Firmware == classify.WithFirmware:
			n.key, withFirmware = updateKey{kind: FirmwareUpdate, maker: d.maker, typ: d.typ}, true
			exploited = exploited || slices.ContainsFunc(s.cves, (*foundCVE).isExploited)
		case r.Package != "":
			n.key, n.part.atLeast = updateKey{kind: PackageUpdate, name: r.Package, distribution: r.Distribution, without: r.Without}, r.Version
		case r.Firmware == classify.MaybeWithFirmware:
			n.key.kind = StorageUpdate
		}
		if r.Version != "" && len(r.Stays) > 0 {
			stays := set[string]{}
			stays.add(r.Stays...)
			n.ends, n.stays = nil, nil
			for _, c := range s.cves {
				if _, ok := stays[c.id]; ok {
					n.stays = append(n.stays, c)
				} else {
					n.ends = append(n.ends, c)
				}
			}
		}
		list[i] = n
	}
	// What comes with the firmware is in the line of the device's own system, if that needs an update as well. Nobody says that this repairs it, too.
	// One that attackers use stays by itself, whatever it comes in.
	if withFirmware && system.kind == SystemUpdate && !exploited {
		for i := range list {
			if list[i].key.kind != FirmwareUpdate {
				continue
			}
			list[i].key, list[i].part.included = system, true
			if system.atLeast != "" {
				list[i].ends, list[i].stays = nil, list[i].cves
			}
		}
	}
	// Whoever does it on this device does it for all versions that are there, so it's urgent for all of them or for none.
	urgent, critical := map[updateKey]bool{}, map[updateKey]set[*foundCVE]{}
	for _, n := range list {
		urgent[n.key] = urgent[n.key] || slices.ContainsFunc(n.cves, (*foundCVE).isExploited)
		if critical[n.key] == nil {
			critical[n.key] = set[*foundCVE]{}
		}
		for _, c := range n.ends {
			if c.severity == "critical" {
				critical[n.key].add(c)
			}
		}
	}
	for _, n := range list {
		key := n.key
		key.urgent = urgent[key]
		g := all[key]
		if g == nil {
			g = &gathered{names: map[string]int{}, devices: map[string]*updateDevice{}, probably: set[string]{}, ends: set[*foundCVE]{}, stays: set[*foundCVE]{}, parts: map[partKey]int{}}
			all[key] = g
		}
		g.add(d, n)
		g.worst = max(g.worst, len(critical[n.key]))
	}
}

func (g *gathered) add(d *foundDevice, n needed) {
	if !n.part.included {
		g.names[n.product]++
	}
	here := g.devices[d.id]
	if here == nil {
		here = &updateDevice{}
		g.devices[d.id] = here
	}
	here.ip = cmp.Or(here.ip, n.ip)
	if !slices.Contains(here.parts, n.part) {
		here.parts = append(here.parts, n.part)
		g.parts[n.part]++
	}
	if d.probably && n.key.kind == FirmwareUpdate {
		g.probably.add(d.id)
	}
	g.ends.add(n.ends...)
	g.stays.add(n.stays...)
	for _, c := range n.cves {
		if since := d.since[c.id]; !since.IsZero() && (g.since.IsZero() || since.Before(g.since)) {
			g.since = since
		}
	}
}

// nameOf returns the vendor and the product of a CPE name, whatever the version.
func nameOf(cpe string) string {
	list := strings.SplitN(cpe, ":", 6)
	return strings.Join(list[min(3, len(list)):min(5, len(list))], ":")
}

func (g *gathered) update(key updateKey) Update {
	u := Update{
		ID: key.id(), Kind: key.kind, Name: key.name, AtLeast: key.atLeast, Later: key.later, Distribution: key.distribution, Without: key.without, Maker: key.maker, Type: key.typ,
		Devices: len(g.devices), Probably: len(g.probably), Vulnerabilities: len(g.ends), Open: len(g.stays), Since: g.since, urgent: key.urgent, worst: g.worst, devices: g.devices,
	}
	for c := range g.ends {
		switch c.severity {
		case "critical":
			u.Critical++
		case "high":
			u.High++
		}
		if c.exploited {
			u.Exploited++
		}
	}
	for c := range g.stays {
		if c.exploited {
			u.OpenExploited++
		}
	}
	if key.kind != PackageUpdate && key.kind != FirmwareUpdate {
		// Services write the name of the same software in different ways.
		u.Name = slices.MinFunc(slices.Collect(maps.Keys(g.names)), func(a, b string) int { return cmp.Or(cmp.Compare(g.names[b], g.names[a]), cmp.Compare(a, b)) })
	}
	for part, devices := range g.parts {
		u.Parts = append(u.Parts, part.of(devices))
	}
	slices.SortFunc(u.Parts, comparePart)
	return u
}

func (p partKey) of(devices int) UpdatePart {
	return UpdatePart{Product: p.product, Version: p.version, Devices: devices, AtLeast: p.atLeast, Included: p.included}
}

func comparePart(a, b UpdatePart) int {
	return cmp.Or(compareBools(a.Included, b.Included), cmp.Compare(b.Devices, a.Devices), cmp.Compare(a.Product, b.Product), cmp.Compare(a.Version, b.Version), cmp.Compare(a.AtLeast, b.AtLeast))
}

// worse puts what attackers use first, then what ends the most critical ones on a single device, and then what most devices need.
func worse(a, b Update) int {
	return cmp.Or(compareBools(!a.urgent, !b.urgent), cmp.Compare(b.worst, a.worst), cmp.Compare(b.Devices, a.Devices), cmp.Compare(b.High, a.High), cmp.Compare(b.Vulnerabilities, a.Vulnerabilities),
		cmp.Compare(a.Name, b.Name), cmp.Compare(a.AtLeast, b.AtLeast), cmp.Compare(a.Maker, b.Maker), cmp.Compare(a.Type, b.Type), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.ID, b.ID))
}

// compareBools puts false first.
func compareBools(a, b bool) int {
	switch {
	case a == b:
		return 0
	case b:
		return -1
	}
	return 1
}
