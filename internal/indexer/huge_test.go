package indexer

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// hostile is a device that serves the worst page that it can on as many ports as a scan looks at, each with
// a certificate for a hundred names.
func hostile(ports int) Device {
	at := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	d := Device{State: State{Key: Key{"acme", "d1"}, Version: 1}, FirstSeen: at, LastSeen: at}
	var names []string
	for range 100 {
		names = append(names, strings.Repeat("&", 1<<10))
	}
	yes := true
	for port := range ports {
		d.Services = append(d.Services, Service{
			Port: port + 1, Transport: "tcp", Source: "active", IP: "192.0.2.7", Data: strings.Repeat("<", 16<<10), LastSeen: at, HasSSL: &yes,
			HTTP: &HTTP{Status: 200, Title: strings.Repeat("<", 1<<10), HTML: strings.Repeat("<", maxHTML), Redirects: names},
			SSL:  &SSL{Text: strings.Join(names, "\n"), Cert: &Certificate{Subject: Subject{Names: names}, Extensions: names}},
		})
	}
	return d
}

// OpenSearch takes documents of up to 100 MB, and a device mustn't be able to keep itself out of the searches.
func TestDocumentsHaveALimit(t *testing.T) {
	t.Parallel()
	d := hostile(256)
	d.Services[7].HTTP, d.Services[7].SSL, d.Services[7].Data = &HTTP{Title: "Front desk", HTML: "<p>Welcome</p>"}, nil, "HTTP/1.1 200 OK"
	html := d.Services[0].HTTP.HTML
	doc := Project(d)
	raw, err := doc.encode()
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 3*maxTexts || !doc.Truncated || len(doc.Services) != 256 {
		t.Errorf("a document of %d MB, truncated %v, with %d services", len(raw)>>20, doc.Truncated, len(doc.Services))
	}
	for i, s := range doc.Services {
		if s.Port != i+1 || s.HTTP == nil || i != 7 && s.HTTP.Title != d.Services[i].HTTP.Title {
			t.Fatalf("service %d is %d, with the page %v", i, s.Port, s.HTTP)
		}
	}
	if s := doc.Services[7]; s.HTTP.HTML != "<p>Welcome</p>" || s.Data != "HTTP/1.1 200 OK" {
		t.Errorf("the one that says little lost some of it: %+v", s)
	}
	// Others may be reading what it was made from.
	if d.Services[0].HTTP.HTML != html || len(d.Services[0].SSL.Cert.Subject.Names) != 100 {
		t.Error("the device itself lost something")
	}

	// As many as a document has at all.
	d = hostile(maxServices)
	if raw, err := Project(d).encode(); err != nil || len(raw) > 5*maxTexts {
		t.Errorf("with %d services, it's a document of %d MB, %v", maxServices, len(raw)>>20, err)
	}
	// An honest one with a lot to say isn't touched.
	d = hostile(8)
	if doc := Project(d); doc.Truncated || doc.Services[3].HTTP.HTML != html {
		t.Error("eight services are too many")
	}
}

// Not everybody may know what's in pictures, or about vulnerabilities. So however much there is of that, everything else in
// a document is the same, and so is what it says about that.
func TestWhatsCutDoesntTellWhatsHidden(t *testing.T) {
	t.Parallel()
	for name, ports := range map[string]int{"little": 3, "nearly too much": 12, "too much": 256} {
		plain := hostile(ports)
		for i := range plain.Services {
			plain.Services[i].SSL, plain.Services[i].HTTP.Redirects = nil, nil
			plain.Services[i].HTTP.HTML = strings.Repeat("<", 300<<10)
		}
		full := plain
		full.Services = slices.Clone(plain.Services)
		for i := range full.Services {
			full.Services[i].Screenshot = &Screenshot{ID: "shot", Text: strings.Repeat("x", 16<<10+2<<20/ports)}
			for n := range 12_000 / ports {
				full.Services[i].Vulns = append(full.Services[i].Vulns, Vulnerability{ID: fmt.Sprintf("CVE-2024-%05d", n), Severity: "high", Confidence: "likely"})
			}
		}
		a, b := Project(plain), Project(full)
		if !b.Truncated || !b.VulnsCut || b.Incomplete != (ports > 12) || a.Incomplete != b.Incomplete || a.VulnsCut {
			t.Errorf("%s: without, it's cut %v, %v, %v, and with them %v, %v, %v", name, a.Truncated, a.Incomplete, a.VulnsCut, b.Truncated, b.Incomplete, b.VulnsCut)
		}
		pictures := 0
		for i := range b.Services {
			pictures += len(b.Services[i].Screenshot.Text)
			b.Services[i].Vulns, b.Services[i].Screenshot = nil, nil
		}
		if pictures > maxPictureTexts || pictures == 0 {
			t.Errorf("%s: there are %d bytes from pictures", name, pictures)
		}
		if len(b.Vulns) == 0 {
			t.Errorf("%s: no vulnerabilities on the device", name)
		}
		b.Vulns = nil
		b.Truncated, b.VulnsCut, b.HasVuln, b.WorstVuln, a.Truncated = false, false, false, nil, false
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%s: what else is in the document isn't the same", name)
		}
	}
}
