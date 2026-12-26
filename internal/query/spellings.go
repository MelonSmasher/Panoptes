package query

import "github.com/melonsmasher/panoptes/internal/classify/proxies"

// These are the words that people have for the values of some filters. The first is what the pages show. The pages have the same words in
// web/src/pages/search/parts/spellings.ts, and its test compares them with these. Package classify has those for types, systems and protocols.

var ofStatus = map[string][]string{
	"active":      {"here, as far as known", "here"},
	"stale":       {"not seen lately"},
	"provisional": {"known only by address"},
}

var ofSource = map[string][]string{
	"active":  {"open", "probed"},
	"passive": {"announced", "overheard"},
}

func statusSpellings(status string) []string { return ofStatus[status] }
func sourceSpellings(source string) []string { return ofSource[source] }

// proxySpellings has nothing for yes and no. The pages have sentences for them.
func proxySpellings(key string) []string {
	if name := proxies.Name(key); name != "" {
		return []string{name}
	}
	return nil
}
