package vulns

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

// SaysItsPackage is an SQL expression: what SSH says about a service s, if that names a distribution. Two of them can have the same version and
// be repaired in different ways.
const SaysItsPackage = `CASE WHEN s.protocol = 'ssh' AND s.data ~ '^SSH-\S+ (Debian|Raspbian|Ubuntu)-' THEN split_part(s.data, E'\n', 1) ELSE '' END`

// Affected is some software on a device, with what it likely has.
type Affected struct {
	// CPE is its name, as in a Match, and OS the system that the service names.
	CPE, OS string
	// Says is what SSH says about its package, as SaysItsPackage has it.
	Says string
	CVEs []string
	// Endless are those of them that nobody has repaired.
	Endless []string
	// Itself is what the device runs itself, if this is that. OwnSystem says that it is, whether anybody still knows more about it or not.
	Itself    *match.Itself
	OwnSystem bool
	// Firmware says whether the software on the device comes with its firmware, and Maker is who has surely made it, or empty.
	Firmware classify.Comes
	Maker    string
}

// Remedy is what somebody can do about some software.
type Remedy struct {
	// Repair has the version that ends all of it, or that of the distribution's package.
	match.Repair
	// Package and Distribution are set if it's a package that gets the repairs, such as openssh from Ubuntu, and Without says why there's no version
	// of it, if there's none.
	Package, Distribution string
	Without               Without
	// Stays are those of the CVEs that stay open, whatever somebody installs.
	Stays []string
	// Firmware says whether it comes with the device's. If it surely does, there's no version.
	Firmware classify.Comes
}

// Without is why there's no version of a distribution's package that repairs something.
type Without int

const (
	// Unknown means that the distribution repairs it, and that nobody can tell which version is there. Or there's one.
	Unknown Without = iota
	// NotYet means that it hasn't repaired any of what's there.
	NotYet
	// NoMore means that it doesn't repair anything in this release any more.
	NoMore
)

// comes says whether it comes with the firmware. Whoever names a distribution's package has packages, whatever kind of device it is.
func (a Affected) comes() classify.Comes {
	if a.OwnSystem || a.Says != "" || match.Installed(a.CPE) {
		return classify.NoFirmware
	}
	return a.Firmware
}

// software returns what to compare with the records, if it's the next version of its makers that somebody installs.
func (a Affected) software() (s match.Service, ok bool) {
	switch {
	case a.Says != "", a.comes() == classify.WithFirmware, len(a.Endless) == len(a.CVEs):
		return s, false
	case a.Itself != nil:
		return a.Itself.Service(), true
	}
	return match.Service{CPEs: []string{a.CPE}, OS: a.OS, On: match.SystemBy(a.Maker)}, true
}

// Remedies returns what to do about each. q has to take several questions at once, so it's no transaction.
func (r *Repairs) Remedies(ctx context.Context, q db.Querier, now time.Time, list []Affected) ([]Remedy, error) {
	var software []match.Service
	for _, a := range list {
		if s, ok := a.software(); ok {
			software = append(software, s)
		}
	}
	versions, err := r.For(ctx, q, software)
	if err != nil {
		return nil, err
	}
	fixes := map[cpe.DistroKey]match.PackageFixes{}
	out := make([]Remedy, len(list))
	for i, a := range list {
		out[i] = Remedy{Stays: a.Endless, Firmware: a.comes()}
		if s, ok := a.software(); ok {
			out[i].Repair = versions[keyOf(s)]
			continue
		}
		if p, ok := cpe.ParseDistroBanner(a.Says); ok {
			if _, known := fixes[p.DistroKey]; !known {
				if fixes[p.DistroKey], err = fixesOf(ctx, q, p.DistroKey); err != nil {
					return nil, err
				}
			}
			// It's the distribution's package, whether that has repaired anything or not.
			out[i].Package, out[i].Distribution = p.Package, p.Name()
			version, ends := fixes[p.DistroKey].Repair(p, a.CVEs)
			if version == "" {
				out[i].Without = NotYet
				continue
			}
			out[i].Version = version
			out[i].Stays = slices.DeleteFunc(slices.Clone(a.CVEs), func(cve string) bool { return slices.Contains(ends, cve) })
		} else if _, says, ok := strings.Cut(a.Says, " "); ok {
			out[i].Package = "openssh"
			out[i].Distribution, _, _ = strings.Cut(says, "-")
			// Its version can't be told: it's from the day of the release, for example, or one with FIPS.
			if !match.New(match.Service{CPEs: []string{a.CPE}, OS: a.OS}).Repaired(now) {
				out[i].Without = NoMore
			}
		}
	}
	return out, nil
}

// fixesOf returns what a distribution has said about one of its packages in one release.
func fixesOf(ctx context.Context, q db.Querier, key cpe.DistroKey) (match.PackageFixes, error) {
	rows, _ := q.Query(ctx, `SELECT cve_id, status, fixed_version FROM vuln_distro_fixes WHERE distro = $1 AND release = $2 AND package = $3`, key.Distro, key.Release, key.Package)
	fixes, err := pgx.CollectRows(rows, pgx.RowToStructByPos[match.PackageFixRow])
	if err != nil {
		return match.PackageFixes{}, fmt.Errorf("vulns: reading what %s has repaired: %w", key.Distro, err)
	}
	return match.BuildPackageFixes(fixes, false), nil
}
