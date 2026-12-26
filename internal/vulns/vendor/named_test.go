package vendor

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// What a statement names, and Read can't make anything of, is kept with its own words.
func TestUnread(t *testing.T) {
	t.Parallel()
	nginx := func(more string) string { return `{"vendor":"F5","product":"NGINX Open Source"` + more + `}` }
	for name, tt := range map[string]struct{ statements, want string }{
		"no version at all":         {nginx(``), `f5:nginx ""`},
		"words":                     {nginx(`,"versions":[{"version":"1.2 build 3 and earlier","status":"affected"}]`), `f5:nginx "1.2 build 3 and earlier"`},
		"something in the end":      {nginx(`,"versions":[{"version":"0","lessThan":"1.27.3 build 2","status":"affected"}]`), `f5:nginx "before 1.27.3 build 2"`},
		"both ends":                 {nginx(`,"versions":[{"version":"1.2 beta x","lessThanOrEqual":"1.27.3 build 2","status":"affected"}]`), `f5:nginx "from 1.2 beta x up to 1.27.3 build 2"`},
		"without an end":            {nginx(`,"versions":[{"version":"1.2 build 3","lessThan":"*","status":"affected"}]`), `f5:nginx "1.2 build 3 and later"`},
		"only what isn't":           {nginx(`,"defaultStatus":"affected","versions":[{"version":"2.5 build 8","lessThan":"*","status":"unaffected"}]`), `f5:nginx "not 2.5 build 8 and later"`},
		"commits":                   {nginx(`,"versions":[{"version":"1da177e4","lessThan":"0a1b2c","status":"affected","versionType":"git"}]`), `f5:nginx "from 1da177e4 before 0a1b2c"`},
		"commits that weren't kept": {nginx(`,"versions":[{"version":"commit","status":"affected","versionType":"git"},{"version":"some","status":"affected"}]`), `f5:nginx "some"`},
		"everything":                {nginx(`,"versions":[{"version":"*","status":"affected"}]`), `f5:nginx ""`},
		"several statements":        {nginx(`,"versions":[{"version":"one","status":"affected"}]`) + "," + nginx(`,"versions":[{"version":"one","status":"affected"},{"version":"two","status":"affected"}]`), `f5:nginx "one, two"`},
		"with a repair":             {nginx(`,"versions":[{"version":"1.0 build 1","lessThan":"*","status":"affected","changes":[{"at":"1.4","status":"unaffected"},{"at":"1.6","status":"affected"},{"at":"1.8","status":"unknown"},{"at":"","status":"affected"}]}]`), `f5:nginx "1.0 build 1 and later (repaired in 1.4, affected again from 1.6, not known from 1.8)"`},
		"only a repair":             {nginx(`,"versions":[{"version":"0","lessThan":"*","status":"affected","changes":[{"at":"1.4 build 2","status":"unaffected"}]}]`), `f5:nginx "repaired in 1.4 build 2"`},
		"affected since a version":  {nginx(`,"defaultStatus":"affected","versions":[{"version":"1.0 build 1","lessThan":"*","status":"unaffected","changes":[{"at":"1.4","status":"affected"}]}]`), `f5:nginx "not 1.0 build 1 and later (affected from 1.4)"`},
		"later than nothing":        {nginx(`,"versions":[{"version":"0","lessThan":"*","status":"affected"},{"version":"n/a","lessThan":"*","status":"affected"}]`), `f5:nginx ""`},
		"two products":              {nginx(``) + `,{"vendor":"OpenBSD","product":"OpenSSH","versions":[{"version":"some","status":"affected"}]}`, `f5:nginx "", openbsd:openssh "some"`},
		"a package":                 {`{"packageName":"openssh","versions":[{"version":"some","status":"affected"}]}`, `openbsd:openssh "some"`},
		"it can be read":            {nginx(`,"versions":[{"version":"1.25.0","lessThan":"1.25.3","status":"affected"}]`), ``},
		"words that can be read":    {nginx(`,"versions":[{"version":"1.2 and earlier","status":"affected"}]`), ``},
		"a part can be read":        {nginx(`,"versions":[{"version":"1.25.0","lessThan":"1.25.3","status":"affected"},{"version":"some","status":"affected"}]`), ``},
		"another one can":           {nginx(`,"versions":[{"version":"some","status":"affected"}]`) + "," + nginx(`,"versions":[{"version":"1.25.0","lessThan":"1.25.3","status":"affected"}]`), ``},
		"none is affected":          {nginx(`,"defaultStatus":"unaffected"`), ``},
		"those named aren't":        {nginx(`,"defaultStatus":"unaffected","versions":[{"version":"1.2 build 3","status":"unaffected"}]`), ``},
		"nobody has looked":         {nginx(`,"defaultStatus":"unknown"`), `f5:nginx ""`},
		"another edition":           {`{"vendor":"F5","product":"NGINX Plus"}`, ``},
		"nobody knows whose":        {`{"vendor":"n/a","product":"HTTP Server"}`, ``},
		"more than anybody reads":   {nginx(`,"versions":[` + strings.TrimSuffix(strings.Repeat(`{"version":"build #","status":"affected"},`, 12), ",") + `]`), `f5:nginx "build 0, build 1, build 2, build 3, build 4, build 5, build 6, build 7, build 8, build 9, and more"`},
	} {
		raw := "[" + tt.statements + "]"
		for i := 0; strings.Contains(raw, "#"); i++ {
			raw = strings.Replace(raw, "#", fmt.Sprint(i), 1)
		}
		var s []Statement
		if err := json.Unmarshal([]byte(raw), &s); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var got []string
		for _, n := range Unread(s) {
			got = append(got, fmt.Sprintf("%s:%s %q", n.Vendor, n.Product, n.Says))
		}
		if got := strings.Join(got, ", "); got != tt.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, tt.want)
		}
	}
}
