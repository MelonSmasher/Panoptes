package probe

import (
	"bytes"
	"io"
	"net/http"
	"regexp"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/charset"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

// decode turns a page into UTF-8, or as much of it as anyone looks at.
func decode(body []byte, contentType string) string {
	encoding, _, _ := charset.DetermineEncoding(body, contentType)
	text, err := io.ReadAll(io.LimitReader(encoding.NewDecoder().Reader(bytes.NewReader(body)), maxBody))
	if err != nil {
		return string(body)
	}
	return string(text)
}

// tags calls f for every tag that opens, until f returns false.
func tags(page string, f func(tag string, attrs map[string]string, z *html.Tokenizer) bool) {
	z := html.NewTokenizer(io.LimitReader(strings.NewReader(page), maxBody))
	for {
		switch z.Next() {
		case html.ErrorToken:
			return
		case html.StartTagToken, html.SelfClosingTagToken:
			name, more := z.TagName()
			tag, attrs := string(name), map[string]string{}
			for n := 0; more && n < 50; n++ {
				var k, v []byte
				k, v, more = z.TagAttr()
				attrs[string(k)] = string(v)
			}
			if !f(tag, attrs, z) {
				return
			}
		}
	}
}

func titleOf(page string) (title string, ok bool) {
	tags(page, func(tag string, _ map[string]string, z *html.Tokenizer) bool {
		if tag != "title" {
			return true
		}
		if z.Next() == html.TextToken {
			title = strings.Join(strings.Fields(string(z.Text())), " ")
		}
		ok = title != ""
		return false
	})
	if !ok && strings.Contains(page, esxiTitle) {
		return "VMware ESXi", true
	}
	return title, ok
}

// esxiTitle is in the page of ESXi. A script writes the title there: document.write("<title>" + ID_EESX_Welcome + "</title>").
const esxiTitle = `<title>" + ID_EESX_Welcome + "`

// iconOf returns where a page says that its icon is.
func iconOf(page string) (href string) {
	tags(page, func(tag string, attrs map[string]string, _ *html.Tokenizer) bool {
		if tag == "link" && attrs["href"] != "" && !strings.HasPrefix(attrs["href"], "data:") {
			for _, rel := range strings.Fields(strings.ToLower(attrs["rel"])) {
				if rel == "icon" {
					href = attrs["href"]
				}
			}
		}
		return href == "" && tag != "body"
	})
	return href
}

// component is a web technology, and how to tell that a page uses it. The list is our own.
type component struct {
	name, category string
	// header and value: a header that has it. generator: in the page's generator tag. script: in
	// the address of a script or a style sheet.
	header    string
	value     *regexp.Regexp
	generator *regexp.Regexp
	script    *regexp.Regexp
}

func re(s string) *regexp.Regexp { return regexp.MustCompile(`(?i)` + s) }

var components = []component{
	{name: "PHP", category: "Programming languages", header: "X-Powered-By", value: re(`\bphp\b`)},
	{name: "PHP", category: "Programming languages", header: "Set-Cookie", value: re(`^phpsessid=`)},
	{name: "Express", category: "Web frameworks", header: "X-Powered-By", value: re(`^express`)},
	{name: "Next.js", category: "Web frameworks", header: "X-Powered-By", value: re(`^next\.js`), script: re(`/_next/`)},
	{name: "ASP.NET", category: "Web frameworks", header: "X-Powered-By", value: re(`^asp\.net`)},
	{name: "ASP.NET", category: "Web frameworks", header: "X-AspNet-Version", value: re(`.`)},
	{name: "Java", category: "Programming languages", header: "Set-Cookie", value: re(`^jsessionid=`)},
	{name: "Laravel", category: "Web frameworks", header: "Set-Cookie", value: re(`^laravel_session=`)},
	{name: "Django", category: "Web frameworks", header: "Set-Cookie", value: re(`^csrftoken=`)},
	{name: "Varnish", category: "Caching", header: "X-Varnish", value: re(`.`)},
	{name: "Basic", category: "Authentication", header: "WWW-Authenticate", value: re(`^basic`)},
	{name: "Digest", category: "Authentication", header: "WWW-Authenticate", value: re(`^digest`)},
	{name: "WordPress", category: "CMS", generator: re(`^wordpress`), script: re(`/wp-(content|includes)/`)},
	{name: "Drupal", category: "CMS", generator: re(`^drupal`), header: "X-Generator", value: re(`^drupal`)},
	{name: "Joomla", category: "CMS", generator: re(`^joomla`)},
	{name: "Ghost", category: "CMS", generator: re(`^ghost`)},
	{name: "Hugo", category: "Static site generator", generator: re(`^hugo`)},
	{name: "Jekyll", category: "Static site generator", generator: re(`^jekyll`)},
	{name: "MediaWiki", category: "Wikis", generator: re(`^mediawiki`)},
	{name: "DokuWiki", category: "Wikis", generator: re(`^dokuwiki`)},
	{name: "jQuery", category: "JavaScript libraries", script: re(`jquery[.-]`)},
	{name: "Bootstrap", category: "UI frameworks", script: re(`bootstrap(\.bundle)?(\.min)?[.-]`)},
	{name: "React", category: "JavaScript frameworks", script: re(`\breact(-dom)?[./-]`)},
	{name: "Vue.js", category: "JavaScript frameworks", script: re(`\bvue(\.runtime)?[.@-]`)},
	{name: "Angular", category: "JavaScript frameworks", script: re(`\bangular[./-]`)},
	{name: "Font Awesome", category: "Font scripts", script: re(`font-?awesome`)},
}

// componentsOf returns the web technologies that a page uses, as far as it shows.
func componentsOf(header http.Header, page string) []*enrichv1.HttpComponent {
	var generator string
	var scripts []string
	tags(page, func(tag string, attrs map[string]string, _ *html.Tokenizer) bool {
		switch {
		case tag == "meta" && strings.EqualFold(attrs["name"], "generator"):
			generator = attrs["content"]
		case tag == "script" && attrs["src"] != "" && len(scripts) < 200:
			scripts = append(scripts, attrs["src"])
		case tag == "link" && attrs["href"] != "" && len(scripts) < 200:
			scripts = append(scripts, attrs["href"])
		}
		return true
	})
	matches := func(p *regexp.Regexp, values ...string) bool {
		for _, v := range values {
			if p != nil && v != "" && p.MatchString(v) {
				return true
			}
		}
		return false
	}
	var list []*enrichv1.HttpComponent
	seen := map[string]bool{}
	for _, c := range components {
		if !seen[c.name] && (matches(c.value, header.Values(c.header)...) || matches(c.generator, generator) || matches(c.script, scripts...)) {
			seen[c.name] = true
			list = append(list, &enrichv1.HttpComponent{Name: c.name, Categories: []string{c.category}})
		}
	}
	return list
}
