package classify

import (
	"fmt"
	"strconv"
	"strings"
)

// windowsBuilds are the releases of Windows by their build, as Microsoft lists them. Some builds are a client's and a
// server's.
var windowsBuilds = map[int]struct{ client, server string }{
	6002:  {"Vista", "Server 2008"},
	6003:  {"", "Server 2008"}, // the same one since 2019, once it has the updates of that year
	7601:  {"7", "Server 2008 R2"},
	9200:  {"8", "Server 2012"},
	9600:  {"8.1", "Server 2012 R2"},
	10240: {"10", ""},
	10586: {"10 1511", ""},
	14393: {"10 1607", "Server 2016"},
	15063: {"10 1703", ""},
	16299: {"10 1709", "Server 1709"},
	17134: {"10 1803", "Server 1803"},
	17763: {"10 1809", "Server 2019"},
	18362: {"10 1903", "Server 1903"},
	18363: {"10 1909", "Server 1909"},
	19041: {"10 2004", "Server 2004"},
	19042: {"10 20H2", "Server 20H2"},
	19043: {"10 21H1", ""},
	19044: {"10 21H2", ""},
	19045: {"10 22H2", ""},
	20348: {"", "Server 2022"},
	22000: {"11 21H2", ""},
	22621: {"11 22H2", ""},
	22631: {"11 23H2", ""},
	25398: {"", "Server 23H2"},
	26100: {"11 24H2", "Server 2025"},
	26200: {"11 25H2", ""},
}

// either is between two releases that have the same build. Whoever has no room for both says neither.
const either = " or "

// windowsRelease returns the release of a version such as 10.0.22631 or a bare build number such as 17763: "11 23H2".
// It's "11 24H2 or Server 2025" if both have that build, and empty if nobody here knows it.
func windowsRelease(v string) string {
	parts := strings.Split(v, ".")
	if len(parts) != 1 && len(parts) != 3 {
		return ""
	}
	n, err := strconv.Atoi(parts[len(parts)-1])
	if err != nil {
		return ""
	}
	r := windowsBuilds[n]
	if r.client != "" && r.server != "" {
		return r.client + either + r.server
	}
	return r.client + r.server
}

// Windows says over SNMP which kind it is. The names are those of Microsoft's own MIB, where a "dc" is a domain controller.
const (
	windowsWorkstation = "1.3.6.1.4.1.311.1.1.3.1.1"
	windowsServer      = "1.3.6.1.4.1.311.1.1.3.1.2"
	windowsDC          = "1.3.6.1.4.1.311.1.1.3.1.3"
)

// whichWindows returns the one of two releases with the same build that Windows says it is, by its sysObjectID.
func whichWindows(release, objectID string) string {
	client, server, both := strings.Cut(release, either)
	switch {
	case both && objectID == windowsWorkstation:
		return client
	case both && (objectID == windowsServer || objectID == windowsDC):
		return server
	}
	return release
}

// inDirectory returns a release by what a directory says: which one of two it is, and a server's with its edition, such as Server 2016 Standard.
// It's empty if the directory has nothing to add, or if it says something that has another build.
func inDirectory(release, system string) string {
	client, server, both := strings.Cut(release, either)
	if !both && strings.HasPrefix(release, "Server ") {
		client, server = "", release
	}
	name, windows := strings.CutPrefix(strings.Join(strings.Fields(strings.NewReplacer("®", "", "™", "").Replace(system)), " "), "Windows ")
	edition, same := strings.CutPrefix(name, server)
	switch isServer := strings.Contains(strings.ToLower(name), "server"); {
	case !windows, isServer && server == "", !isServer && !both:
		return ""
	case !isServer:
		return client
	case same && strings.HasPrefix(edition, " ") && !strings.HasPrefix(edition, " R2") && fits(name) != "":
		return name
	}
	return server
}

// oneWindows says more about which Windows it is, if something knows that for certain. polledRelease is what it has said over SNMP.
func (m matcher) oneWindows(f *Fact, polledRelease string) {
	release := f.Version
	if release == polledRelease { // or else it's another one by now, and hasn't been asked again
		f.Version = whichWindows(release, m.SNMP.ObjectID)
	}
	if d := m.Directory; d != nil && !f.Probably && release != "" && windowsRelease(strconv.Itoa(d.Build)) == release {
		one := inDirectory(release, d.System)
		if one == "" || f.Version != release && !strings.HasPrefix(one+" ", f.Version+" ") {
			return // it says another one itself
		}
		f.Version, f.Rule, f.Clue = one, ByDirectory, ClueDirectory
		f.Reasons = append(f.Reasons, FactReason{Rule: ByDirectory, Says: "windows", Strength: strengths["certain"], Because: []string{fmt.Sprintf("active directory %q", d.System)}})
	}
}

// OneVersion returns a system's version if there's only one that it can be, and otherwise nothing.
func OneVersion(v string) string {
	if strings.Contains(v, either) {
		return ""
	}
	return v
}
