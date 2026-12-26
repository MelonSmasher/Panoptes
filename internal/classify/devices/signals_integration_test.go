//go:build integration

package devices

import (
	"strings"
	"testing"
	"time"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

func TestIntegrationSystemSignals(t *testing.T) {
	t.Parallel()
	w := newWorld(t)

	// Dual-stack Windows host: DHCPv6 enterprise 311 settles Windows, and DHCPv6 does not evict DHCPv4 requests.
	w.device("win6", 1, "")
	for _, options := range []string{"1,3,6,250", "1,3,6,251"} {
		w.says(1, "dhcp", "", Said{Options: options})
	}
	for _, options := range []string{"24,23,17,39", "24,23", "24,23,17"} {
		w.now = w.now.Add(time.Minute)
		w.says(1, "dhcp", "", Said{V6Enterprise: "311", V6Class: "MSFT 5.0", V6Options: options})
	}
	if got := w.facts("win6"); got != "os windows? (announcement)" {
		t.Errorf("win6: got %q, want %q", got, "os windows? (announcement)")
	}
	for v, is := range map[string]string{"DHCP": "said ? 'options'", "DHCPv6": "said ? 'v6_options'"} {
		if n := w.count(`SELECT count(*) FROM device_announcements WHERE mac = $1::text::macaddr AND `+is, macOf(1).String()); n != maxAsked {
			t.Errorf("a host that uses both has %d requests over %s, want %d", n, v, maxAsked)
		}
	}

	// Which Hue Bridge it is, only its answer says.
	hue := func(id string, n int, about ...*enrichv1.About) {
		w.device(id, n, "Signify B.V.")
		w.service(id, n, &enrichv1.Service{Port: 443, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "http", Product: "nginx", About: about})
	}
	bridge := func(model string) *enrichv1.About {
		return &enrichv1.About{Subject: enrichv1.AboutSubject_ABOUT_SUBJECT_DEVICE, Rule: "hue-bridge", Maker: "Signify", Model: model}
	}
	hue("hue", 2, bridge("BSB002"))
	hue("hue-pro", 3, bridge("BSB003"))
	for id, want := range map[string]string{"hue": "openwrt", "hue-pro": ""} {
		if got := w.facts(id); strings.Contains(got, "os ") != (want != "") || !strings.Contains(got, want) {
			t.Errorf("%s: got %q, want the system %q", id, got, want)
		}
	}

	// Dropbear SSH on port 22 yields to specific OS, settles standalone embedded Linux.
	w.device("embedded", 4, "")
	w.service("embedded", 4, &enrichv1.Service{
		Port: 22, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "ssh",
		Product: "Dropbear sshd",
		Data:    "SSH-2.0-dropbear_2020.99",
		Ssh: &enrichv1.Ssh{
			Type:          "ssh-ed25519",
			Hassh:         "0123456789abcdef0123456789abcdef",
			KexAlgorithms: []string{"curve25519-sha256"},
		},
	})
	if got := w.facts("embedded"); got != "os linux? (port)" {
		t.Errorf("embedded: got %q, want %q", got, "os linux? (port)")
	}
}
