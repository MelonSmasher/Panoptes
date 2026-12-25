//go:build integration

package results

import (
	"fmt"
	"strings"
	"testing"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

// A job says what was open the last time and what that was, and what an eye has heard, and none of it about anybody
// else.
func TestIntegrationAJobKnowsItsPorts(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	for _, d := range []string{"nas", "other"} {
		w.device(d)
	}
	w.bind("nas", "lan", "192.0.2.10")
	w.bind("nas", "lan", "192.0.2.11")
	w.bind("other", "lan", "192.0.2.20")
	w.announces("nas", "lan", "_Hue._tcp", "a", 443)
	w.announces("nas", "lan", "_http._tcp", "b", 80)
	w.announces("nas", "lan", "_http._tcp", "c", 81)
	w.announces("nas", "lan", "_no kind of service", "d", 82)
	w.announces("other", "lan", "_ipp._tcp", "e", 80)

	says := func(j *enrichv1.Job) string {
		t.Helper()
		if err := contract.CheckJob(j); err != nil {
			t.Errorf("no worker takes the job: %v", err)
		}
		var list []string
		for _, k := range j.GetKnownPorts() {
			list = append(list, fmt.Sprintf("%s/%d %s", strings.ToLower(strings.TrimPrefix(k.GetTransport().String(), "TRANSPORT_")), k.GetPort(), k.GetProtocol()))
		}
		return strings.Join(list, ", ") + "; " + strings.Join(j.GetHeard(), " ")
	}
	first := w.ask("nas", "lan")
	if got := says(first); got != "; _http._tcp _hue._tcp" {
		t.Errorf("before the first scan, the job knows %q", got)
	}
	web := &enrichv1.Service{Protocol: "http", Data: "HTTP/1.1 200 OK"}
	w.apply(w.found(first, 0, more, map[uint16]*enrichv1.Service{22: ssh("9"), 8080: {}, 8443: web, 9100: {}}, nil, nil))
	res := w.found(first, 1, complete, map[uint16]*enrichv1.Service{8080: web, 9100: {}}, nil, nil)
	w.apply(res)
	other := w.ask("other", "lan")
	w.apply(w.found(other, 0, complete, map[uint16]*enrichv1.Service{25: {Protocol: "smtp", Data: "220"}}, nil, nil))
	w.exec(`UPDATE active_services SET transport = 'udp' WHERE port = 9100 AND ip = '192.0.2.10'`)

	// 8080 is a web server at one of its addresses, and 9100 has said nothing at either. Which address it is doesn't
	// matter.
	if got, want := says(w.ask("nas", "lan")), "tcp/22 ssh, tcp/8080 http, tcp/8443 http, tcp/9100 , udp/9100 ; _http._tcp _hue._tcp"; got != want {
		t.Errorf("after it, the job knows\n%q, want\n%q", got, want)
	}
	if got := says(w.ask("other", "lan")); got != "tcp/25 smtp; _ipp._tcp" {
		t.Errorf("the other device's job knows %q", got)
	}
}
