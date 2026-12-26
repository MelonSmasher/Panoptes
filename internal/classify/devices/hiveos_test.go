package devices

import (
	"testing"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/enrich/about"
)

func TestHiveOSManagementPage(t *testing.T) {
	t.Parallel()
	const cert = "CN=HiveAP,OU=Example,O=Aerohive,ST=California,C=US"
	for name, tc := range map[string]struct {
		product, form, want string
	}{
		"release":           {"", "99.8r7a", "99.8r7a"},
		"no release":        {"", "Engine", ""},
		"proxy":             {"nginx", "99.8r7a", ""},
		"malformed release": {"", "99.8r7a..", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			page := &about.Page{Title: "Extreme NetConfig UI", HTML: `<form action="login.php5?version=` + tc.form + `"><input type="hidden" name="miniHiveUI" value="1"></form>`}
			s := &enrichv1.Service{Port: 443, Protocol: "http", Product: tc.product, Ssl: &enrichv1.Ssl{Cert: &enrichv1.Certificate{Subject: cert}}, About: about.Default().Page(page)}
			var e classify.Evidence
			addService(&e, s, classify.Origin{})
			d := classify.Default().Classify(e)
			os, fw, maker := d.Fact(classify.OS), d.Fact(classify.Firmware), d.Fact(classify.Maker)
			if d.Type != "WAP" || maker == nil || maker.Value != "Extreme Networks" || os == nil || os.Value != "hiveos" || os.Version != tc.want || tc.want == "" && fw != nil || tc.want != "" && (fw == nil || fw.Value != tc.want) {
				t.Errorf("got %+v, want HiveOS %q", d, tc.want)
			}
		})
	}
}
