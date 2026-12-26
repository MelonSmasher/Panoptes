package classify

import (
	"strconv"
	"strings"
)

// windowsBuilds are the releases of Windows by their build, as Microsoft lists them. Some builds are a client's and a
// server's.
var windowsBuilds = map[int]struct{ client, server string }{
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

// OneVersion returns a system's version if there's only one that it can be, and otherwise nothing.
func OneVersion(v string) string {
	if strings.Contains(v, either) {
		return ""
	}
	return v
}
