package feed

import (
	"net/http"
	"strings"
	"testing"
)

const supportDump = `{"schema_version":"1.2.1","generated_at":"2026-12-24T00:08:06+00:00","total":2,"result":[
{"name":"sample-os","category":"os","labels":{"eol":"End of life"},"releases":[
{"name":"12","codename":null,"label":"12","releaseDate":"2023-06-10","isLts":true,"ltsFrom":null,"isEol":false,"eolFrom":"2028-06-30","isEoes":false,"eoesFrom":"2033-06-30","isMaintained":true,"latest":null,"custom":{}},
{"name":"13","isEol":false,"eolFrom":null},{"name":"14","isEol":null,"eolFrom":null}]},
{"name":"sample-app","category":"app","releases":[{"name":"2","isEol":true,"eolFrom":"2000-01-01"}]}]}`

func TestSupportDump(t *testing.T) {
	s, err := readSupport(strings.NewReader(supportDump))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Cycles) != 3 || *s.Cycles[0].Extended != "2033-06-30" || s.Cycles[1].IsEOL == nil || s.Cycles[2].IsEOL != nil {
		t.Fatalf("%+v", s.Cycles)
	}
	for _, change := range [][2]string{{"1.2.1", "2.0.0"}, {`"total":2`, `"total":3`}, {"2033-06-30", "2033-06-31"}, {"2033-06-30", "2020-06-30"}, {"2028-06-30", "0000-06-30"}, {`"13"`, `"12"`}, {`"eolFrom"`, `"anotherField"`}, {`"eoesFrom"`, `"renamed"`}, {`"2033-06-30"`, `null`}} {
		if _, err := readSupport(strings.NewReader(strings.Replace(supportDump, change[0], change[1], 1))); err == nil {
			t.Errorf("accepted %q", change)
		}
	}
}

func TestSupportRequest(t *testing.T) {
	for _, answer := range []string{"ok", "broken", "oversize", "gone"} {
		t.Run(answer, func(t *testing.T) {
			c := against(t, "private", func(w http.ResponseWriter, r *http.Request) {
				if r.RequestURI != "/full" || r.UserAgent() != userAgent || r.Header.Get("apiKey") != "" {
					t.Errorf("unexpected request %v", r)
				}
				switch answer {
				case "ok":
					_, _ = w.Write([]byte(supportDump))
				case "broken":
					_, _ = w.Write([]byte(supportDump + "!"))
				case "oversize":
					w.(http.Flusher).Flush()
					_, _ = w.Write([]byte(supportDump + strings.Repeat(" ", 16<<20)))
				case "gone":
					w.WriteHeader(http.StatusNotFound)
				}
			})
			c.support = strings.TrimSuffix(c.kev, "/kev") + "/full"
			if _, err := c.Support(t.Context()); (err == nil) != (answer == "ok") {
				t.Fatalf("%s: %v", answer, err)
			}
		})
	}
}
