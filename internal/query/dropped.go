package query

const (
	placeHint   = "LAN equivalents are site:, vlan: and vendor:"
	trackerHint = "ad and analytics IDs aren't collected; http.html: searches a page's HTML"
	cloudHint   = "nothing here is in a public cloud; try site: or vendor:"
)

// droppedFilters are the Shodan filters that describe the Internet rather than a network
// you own. They get an answer instead of silently matching nothing.
var droppedFilters = []Dropped{
	{Name: "org", Hint: placeHint},
	{Name: "country", Hint: placeHint},
	{Name: "asn", Hint: placeHint},
	{Name: "isp", Hint: placeHint},
	{Name: "city", Hint: placeHint},
	{Name: "region", Hint: placeHint},
	{Name: "state", Hint: placeHint},
	{Name: "postal", Hint: placeHint},
	{Name: "geo", Hint: placeHint},
	{Name: "cloud.*", Hint: cloudHint},
	{Name: "google_ads", Hint: trackerHint},
	{Name: "google_analytics", Hint: trackerHint},
	{Name: "google_tag_manager", Hint: trackerHint},
	{Name: "meta_pixel", Hint: trackerHint},
	{Name: "tiktok_pixel", Hint: trackerHint},
	{Name: "x_pixel", Hint: trackerHint},
	{Name: "bitcoin.*", Hint: "Bitcoin peer lists aren't collected; try port:8333"},
	{Name: "ntp.*", Hint: "NTP peer lists aren't collected; try protocol:ntp"},
	{Name: "telnet.*", Hint: "Telnet options aren't collected; try protocol:telnet"},
	{Name: "http.robots_hash", Hint: "robots.txt isn't fetched; try http.html_hash: or http.favicon.hash:"},
	{Name: "http.dom_hash", Hint: "try http.html_hash: or http.favicon.hash:"},
	{Name: "http.securitytxt", Hint: "security.txt isn't fetched"},
	{Name: "http.waf", Hint: "firewalls in front of websites aren't detected; try http.component:"},
	{Name: "category", Hint: "try device.type:"},
	{Name: "vuln.verified", Hint: "vulnerabilities aren't tried out; try vuln.confidence:likely"},
	{Name: "asset", Hint: "use tag: to group devices"},
	{Name: "link", Hint: "Shodan doesn't say what it does"},
	{Name: "scan", Hint: "scans aren't searchable; try last_seen: or source:active"},
}
