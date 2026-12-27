package classify

import (
	"fmt"
	"slices"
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
	26300: {"11 26H2", ""},
	28000: {"11 26H1", ""}, // for new machines only, and not on top of any other: https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information
}

// sameCore are the builds that a feature update only switches on, on top of another one. Windows goes on saying the lower one in the challenge
// of a login, over SMB, RDP and WinRM: 25H2 and 26H2 say 26100. For Windows 10, that's on https://www.runzero.com/blog/fingerprinting-windows-smb/.
// Over SNMP, it says its own.
var sameCore = map[int][]int{
	18362: {18363},
	19041: {19042, 19043, 19044, 19045},
	22621: {22631},
	26100: {26200, 26300},
}

// CanHaveBuild reports whether a Windows can have a build if it says another one, or the same, in the challenge of a login.
func CanHaveBuild(says, build int) bool {
	return says == build || slices.Contains(sameCore[says], build)
}

// either is between the last two of the releases that it can be, and also is between the others. Whoever has no room for all says none.
const (
	either = " or "
	also   = ", "
)

// windowsRelease returns the release of a version such as 10.0.22631 or a bare build number such as 17763: "11 23H2".
// It's "11 24H2 or Server 2025" if both have that build, and empty if nobody here knows it.
func windowsRelease(v string) string {
	n, ok := windowsBuild(v)
	if !ok {
		return ""
	}
	return oneOf(n)
}

// releaseByChallenge returns the release by what a Windows says before a login: all that have that build or are built on it, such as
// "11 24H2, 11 25H2, 11 26H2 or Server 2025".
func releaseByChallenge(v string) string {
	n, ok := windowsBuild(v)
	if !ok {
		return ""
	}
	return oneOf(append([]int{n}, sameCore[n]...)...)
}

func windowsBuild(v string) (int, bool) {
	parts := strings.Split(v, ".")
	if len(parts) != 1 && len(parts) != 3 {
		return 0, false
	}
	n, err := strconv.Atoi(parts[len(parts)-1])
	return n, err == nil
}

// oneOf puts the releases of some builds together, the servers' last.
func oneOf(builds ...int) string {
	var clients, servers []string
	for _, n := range builds {
		if r := windowsBuilds[n]; r.client != "" {
			clients = append(clients, r.client)
		}
		if r := windowsBuilds[n]; r.server != "" {
			servers = append(servers, r.server)
		}
	}
	all := slices.Concat(clients, servers)
	if len(all) < 2 {
		return strings.Join(all, "")
	}
	return strings.Join(all[:len(all)-1], also) + either + all[len(all)-1]
}

// releases are all that a version of Windows can be.
func releases(version string) []string {
	return strings.Split(strings.ReplaceAll(version, either, also), also)
}

// vaguer reports whether one version of Windows leaves open what another one says: all of that, and more.
func vaguer(version, than string) bool {
	all, some := releases(version), releases(than)
	return len(all) > len(some) && !slices.ContainsFunc(some, func(v string) bool { return !slices.Contains(all, v) })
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

// release returns which Windows a computer has by the directory alone. It's empty if nobody here knows the build, or if the build isn't one of
// the system that's named.
func (d *Directory) release() string {
	release := oneOf(d.Build)
	if one := inDirectory(release, d.System); one != "" {
		return one
	}
	name := strings.ToLower(d.System)
	if release == "" || strings.Contains(release, either) || !strings.HasPrefix(name, "windows") || strings.Contains(name, "server") != strings.HasPrefix(release, "Server ") {
		return ""
	}
	return release
}

// fitsInto reports whether a release is one of those that a version leaves open. A server's can have its edition behind it, but R2 is another one.
func fitsInto(release, version string) bool {
	return slices.ContainsFunc(releases(version), func(v string) bool {
		return v == release || v != "" && strings.HasPrefix(release, v+" ") && !strings.HasPrefix(release, v+" R2")
	})
}

// oneWindows says more about which Windows it is, if something knows that for certain. polledRelease is what it has said over SNMP.
func (m matcher) oneWindows(f *Fact, polledRelease string) {
	release := f.Version
	if release == polledRelease { // or else it's another one by now, and hasn't been asked again
		f.Version = whichWindows(release, m.SNMP.ObjectID)
	}
	if d := m.Directory; d != nil && !f.Probably {
		one := d.release()
		if one == "" || one == f.Version || !fitsInto(one, f.Version) {
			return // it knows no more, or the device says another one itself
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
