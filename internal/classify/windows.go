package classify

import (
	"fmt"
	"regexp"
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

// windows returns the release that something says it is. All but SNMP go by what it says before a login.
func (x said) windows() string {
	if x.from.Clue == ClueSNMP {
		return windowsRelease(x.says[version])
	}
	return releaseByChallenge(x.says[version])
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

// release returns which Windows a computer has by the directory alone, with its edition: "11 24H2 Enterprise". It's empty if nobody here knows the
// build, or if the build isn't one of the system that's named.
func (d *Directory) release() string {
	release := oneOf(d.Build)
	one := inDirectory(release, d.System)
	if one == "" {
		name := strings.ToLower(d.System)
		if release == "" || strings.Contains(release, either) || !strings.HasPrefix(name, "windows") || strings.Contains(name, "server") != strings.HasPrefix(release, "Server ") {
			return ""
		}
		one = release
	}
	if strings.HasPrefix(one, "Server ") {
		return one
	}
	return strings.TrimSpace(one + " " + editionOf(d.System))
}

var (
	// editionBehind is the edition in the name that a computer has written into the directory. That can still be "Windows 10" for an 11.
	editionBehind = regexp.MustCompile(`^Windows (?:Vista|7|8|8\.1|10|11) (.+)$`)
	// inEditions are all the words in Microsoft's names for them. The computer writes that text itself, so any other word makes it none.
	inEditions = map[string]bool{
		"Home": true, "Single": true, "Language": true, "Basic": true, "Premium": true, "Starter": true, "Ultimate": true, "Business": true, "Pro": true, "Professional": true, "Education": true,
		"Enterprise": true, "IoT": true, "for": true, "Workstations": true, "multi-session": true, "Virtual": true, "Desktops": true, "N": true, "KN": true, "K": true, "S": true, "SE": true,
		"LTSB": true, "LTSC": true, "2015": true, "2016": true, "2019": true, "2021": true, "2024": true, "Evaluation": true,
	}
)

// editionOf returns the edition of a client by its name in a directory, or nothing: "Enterprise LTSC" of "Windows 11 Enterprise LTSC".
func editionOf(system string) string {
	m := editionBehind.FindStringSubmatch(strings.Join(strings.Fields(strings.NewReplacer("®", "", "™", "").Replace(system)), " "))
	if m == nil || len(m[1]) > 40 || slices.ContainsFunc(strings.Fields(m[1]), func(word string) bool { return !inEditions[word] }) {
		return ""
	}
	return m[1]
}

// fitsInto reports whether a release is one of those that a version leaves open. It can have its edition behind it. But R2 is another release, and
// so is 22H2 behind a bare 10, which was the first one.
func fitsInto(release, version string) bool {
	return slices.ContainsFunc(releases(version), func(v string) bool {
		edition, ok := strings.CutPrefix(release, v+" ")
		return v != "" && (v == release || ok && edition != "" && !strings.HasPrefix(edition, "R2") && !strings.ContainsRune("0123456789", rune(edition[0])))
	})
}

// oneWindows says more about which Windows it is, if something knows that for certain. polledRelease is what it has said over SNMP.
func (m matcher) oneWindows(f *Fact, polledRelease string) {
	release := f.Version
	if release == polledRelease { // or else it's another one by now, and hasn't been asked again
		f.Version = whichWindows(release, m.SNMP.ObjectID)
	}
	if d := m.Directory; d != nil && d.SignedInAt.IsZero() && !f.Probably {
		one := d.release()
		if one == "" || one == f.Version || !fitsInto(one, f.Version) {
			return // it knows no more, or the device says another one itself
		}
		f.Version, f.Rule, f.Clue = one, ByDirectory, ClueDirectory
		f.Reasons = append(f.Reasons, FactReason{Rule: ByDirectory, Says: "windows", Strength: strengths["certain"], Because: []string{fmt.Sprintf("active directory %q", d.System)}})
	}
}

// bySignIn takes a directory's word for a device that has signed in to the network with the account of one of its computers. The device needn't
// say anything itself, and most laptops don't. But if it certainly says that it runs something else, it knows better, and so it does if it only
// probably says so and that's newer than the sign-in. counts are the rules that are about the system it has.
func (m matcher) bySignIn(f *Fact, all []said, counts []bool) *Fact {
	d := m.Directory
	if d == nil || d.SignedInAt.IsZero() {
		return f
	}
	release := d.release()
	if release == "" {
		return f
	}
	fitting := func(version string) bool { return version == "" || fitsInto(release, version) }
	if f != nil && f.Confidence >= Certainly && f.Version == release {
		return f // it says all of that itself
	}
	if f != nil && (f.Value != "windows" || !fitting(f.Version)) {
		if f.Confidence >= Certainly { // if there are two, neither is certain
			return f
		}
		for i, x := range all {
			if key := x.says[OS]; counts[i] && key != "" && x.from.At.After(d.SignedInAt) && (key != "windows" || !fitting(x.windows())) {
				return f
			}
		}
	}
	is := &Fact{Fact: OS, Value: "windows", Confidence: strengths["certain"], Version: release, Clue: ClueDirectory, Rule: BySignIn}
	is.Reasons = []FactReason{{Rule: BySignIn, Says: "windows", Strength: strengths["certain"], Version: release,
		Because: []string{fmt.Sprintf("active directory %q", d.System), "signed in with the computer's own account"}}}
	if f != nil {
		for _, r := range f.Reasons {
			r.Overruled = r.Overruled || r.Says != "windows"
			is.Reasons = append(is.Reasons, r)
		}
	}
	for i, x := range all {
		if key := x.says[OS]; key != "" && key != "windows" {
			counts[i] = false // so what it said along with that isn't about this one either
		}
	}
	return is
}

// OneVersion returns a system's version if there's only one that it can be, and otherwise nothing.
func OneVersion(v string) string {
	if strings.Contains(v, either) {
		return ""
	}
	return v
}
