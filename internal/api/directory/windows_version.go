package directory

import (
	"strconv"
	"strings"
)

// adWindowsBuilds maps Windows NT build numbers to their client and server releases, matching
// internal/classify/windows.go. Active Directory carries both operatingSystem (which distinguishes
// Client from Server) and operatingSystemVersion ("10.0 (26100)"), so shared builds resolve cleanly.
var adWindowsBuilds = map[int]struct{ client, server string }{
	6002:  {"Windows Vista", "Windows Server 2008"},
	6003:  {"", "Windows Server 2008"},
	7601:  {"Windows 7", "Windows Server 2008 R2"},
	9200:  {"Windows 8", "Windows Server 2012"},
	9600:  {"Windows 8.1", "Windows Server 2012 R2"},
	10240: {"Windows 10", ""},
	10586: {"Windows 10 1511", ""},
	14393: {"Windows 10 1607", "Windows Server 2016"},
	15063: {"Windows 10 1703", ""},
	16299: {"Windows 10 1709", "Windows Server 1709"},
	17134: {"Windows 10 1803", "Windows Server 1803"},
	17763: {"Windows 10 1809", "Windows Server 2019"},
	18362: {"Windows 10 1903", "Windows Server 1903"},
	18363: {"Windows 10 1909", "Windows Server 1909"},
	19041: {"Windows 10 2004", "Windows Server 2004"},
	19042: {"Windows 10 20H2", "Windows Server 20H2"},
	19043: {"Windows 10 21H1", ""},
	19044: {"Windows 10 21H2", ""},
	19045: {"Windows 10 22H2", ""},
	20348: {"", "Windows Server 2022"},
	22000: {"Windows 11 21H2", ""},
	22621: {"Windows 11 22H2", ""},
	22631: {"Windows 11 23H2", ""},
	25398: {"", "Windows Server 23H2"},
	26100: {"Windows 11 24H2", "Windows Server 2025"},
	26200: {"Windows 11 25H2", ""},
	26300: {"Windows 11 26H2", ""},
	28000: {"Windows 11 26H1", ""},
}

// ParseADWindowsRelease turns Active Directory's operatingSystem and operatingSystemVersion
// (for example "Windows 10 Pro" and "10.0 (26100)") into a release name such as "Windows 11 24H2"
// or "Windows Server 2025".
//
// Build numbers >= 22000 on non-server editions are Windows 11 regardless of whether operatingSystem
// still says "Windows 10" (unknown builds >= 22000 return "Windows 11"). Only entries whose
// operatingSystem starts with "Windows" return isWindows = true.
func ParseADWindowsRelease(osName, osVersion string) (release string, isWindows bool) {
	lower := strings.ToLower(strings.TrimSpace(osName))
	if !strings.HasPrefix(lower, "windows") {
		return "", false
	}
	isServer := strings.Contains(lower, "server")
	build := parseADBuild(osVersion)
	if build == 0 {
		return "", true
	}
	row := adWindowsBuilds[build]
	if isServer {
		return row.server, true
	}
	if row.client != "" {
		return row.client, true
	}
	if build >= 22000 {
		return "Windows 11", true
	}
	return "", true
}

// parseADBuild extracts the build number from Active Directory's "10.0 (26100)",
// "10.0 (26100.1742)", or dotted "10.0.26100", checking the major.minor prefix.
func parseADBuild(v string) int {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	var prefix, buildPart string
	if before, after, ok := strings.Cut(v, "("); ok {
		inside, rest, closed := strings.Cut(after, ")")
		if !closed || strings.TrimSpace(rest) != "" {
			return 0
		}
		prefix = strings.TrimSpace(before)
		buildPart, _, _ = strings.Cut(strings.TrimSpace(inside), ".")
	} else {
		parts := strings.Split(v, ".")
		if len(parts) < 3 {
			return 0
		}
		prefix = strings.TrimSpace(parts[0]) + "." + strings.TrimSpace(parts[1])
		buildPart = strings.TrimSpace(parts[2])
	}
	switch prefix {
	case "6.0", "6.1", "6.2", "6.3", "10.0":
	default:
		return 0
	}
	n, err := strconv.Atoi(buildPart)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}
