package feed

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/melonsmasher/panoptes/internal/vulns/vendor"
)

const (
	// mostVersions is how many versions of a statement are kept. Package vendor doesn't read any with that many.
	mostVersions = 1000
	// mostStatements is how long the statements of a CVE can be, as JSON. The longest at the end of 2026 has 0.6 MB.
	mostStatements = 4 << 20
)

// hash is the whole name of a commit. No version looks like that.
var hash = regexp.MustCompile(`^[0-9a-fA-F]{40}([0-9a-fA-F]{24})?$`)

// commit is what's kept instead of commits. That there are some still matters: not all that the vendor says can be read.
const commit = vendor.Commit

// keep returns the statements as they're kept, in the one form that they have here: clean text, and without what
// nobody can ever compare with a version. Package vendor makes the same of them as of the whole ones.
func keep(list []vendor.Statement) []vendor.Statement {
	var out []vendor.Statement
	for _, s := range list {
		s.Vendor, s.Product, s.Package, s.DefaultStatus = clean(s.Vendor, maxText), clean(s.Product, maxText), clean(s.Package, maxText), clean(s.DefaultStatus, maxText)
		if product := strings.ToLower(s.Product); s.Package == "" && (product == "" || product == "-" || product == "n/a") {
			continue // nobody can tell what it's about
		}
		s.Platforms, s.Modules = cleanAll(s.Platforms), cleanAll(s.Modules)
		var versions []vendor.Version
		for _, v := range s.Versions {
			if v = keepVersion(v); v.Version == commit && slices.ContainsFunc(versions, func(other vendor.Version) bool {
				return other.Version == commit && other.Type == v.Type && other.Status == v.Status
			}) {
				continue
			}
			if versions = append(versions, v); len(versions) == mostVersions {
				break
			}
		}
		s.Versions = versions
		out = append(out, s)
	}
	// Without some of them, the others could seem to say more than they do.
	if b, err := json.Marshal(out); err != nil || len(b) > mostStatements {
		return nil
	}
	return out
}

func keepVersion(v vendor.Version) vendor.Version {
	v.Version, v.Status, v.Type = clean(v.Version, maxText), clean(v.Status, maxText), clean(v.Type, maxText)
	v.LessThan, v.LessThanOrEqual = clean(v.LessThan, maxText), clean(v.LessThanOrEqual, maxText)
	if hash.MatchString(v.Version) || hash.MatchString(v.LessThan) || hash.MatchString(v.LessThanOrEqual) {
		return vendor.Version{Version: commit, Status: v.Status, Type: "git"}
	}
	var changes []vendor.Change
	for _, c := range v.Changes[:min(len(v.Changes), mostVersions)] {
		changes = append(changes, vendor.Change{At: clean(c.At, maxText), Status: clean(c.Status, maxText)})
	}
	v.Changes = changes
	return v
}

// cleanAll cleans each text of a list.
func cleanAll(list []string) []string {
	var out []string
	for _, s := range list {
		out = append(out, clean(s, maxText))
	}
	return out
}
