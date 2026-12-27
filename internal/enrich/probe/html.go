package probe

import (
	"bytes"
	"io"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/charset"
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
