package vulns

import "strings"

// maxEvidence is how much of a banner goes with a match, in characters.
const maxEvidence = 200

// Evidence returns what a service says now that a name of its software comes from: the line of its banner
// that has the version in it.
func Evidence(product, version, banner, cpe string) string {
	line := strings.TrimSpace(product + " " + version)
	if fields := strings.Split(cpe, ":"); len(fields) > 5 && !strings.HasPrefix(version, strings.ReplaceAll(fields[5], `\`, "")) {
		version = strings.ReplaceAll(fields[5], `\`, "") // it's another one of the names in the banner
	}
	if version != "" {
		for l := range strings.Lines(banner) {
			if strings.Contains(strings.ToLower(l), strings.ToLower(version)) {
				line = strings.TrimSpace(l)
				break
			}
		}
	}
	if r := []rune(line); len(r) > maxEvidence {
		line = string(r[:maxEvidence-1]) + "…"
	}
	return line
}
