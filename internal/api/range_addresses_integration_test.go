//go:build integration

package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	"github.com/melonsmasher/panoptes/internal/api/ownresolver"
)

// hostBits are 256 addresses in the daily record, with some of them set.
func hostBits(hosts ...int) string {
	bits := []byte(strings.Repeat("0", 256))
	for _, n := range hosts {
		bits[n] = '1'
	}
	return string(bits)
}

func TestIntegrationAddressesOfARange(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.viewer()
	date := func(ago int) string { return daysAgo(float64(ago)).UTC().Format(dayLayout) }
	for _, org := range []string{"other", "acme"} {
		f.ranged(org, "servers", "lan", "192.0.2.0/27", "eth0")
		f.ranged(org, "wide", "lan", "10.1.0.0/23", "eth1")
		f.ranged(org, "huge", "lan", "10.128.0.0/15", "eth2")
		f.ranged(org, "six", "lan", "2001:db8::/64", "eth0")
		for id, status := range map[string]string{"nas": "active", "old": "retired", "moved": "active", "asker": "active", "scanner": "active"} {
			f.device(org, id, status)
			f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ($1, $2, 'dhcp', $1 || '-' || $2, $3, $3)`, org, id, noon)
		}
		f.merged(org, "before", "moved")
		f.bind(org, "nas", "lan", "192.0.2.3", daysAgo(200), "", time.Time{})
		f.bind(org, "old", "lan", "192.0.2.4", daysAgo(400), "absent", daysAgo(100))
		f.bind(org, "nas", "lan", "192.0.2.4", daysAgo(90), "contested", daysAgo(90)) // it never had it
		f.bind(org, "before", "lan", "192.0.2.5", daysAgo(300), "taken", daysAgo(200))
		f.bind(org, "nas", "lab", "192.0.2.9", daysAgo(200), "", time.Time{}) // another address space
		f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES
			($1, 'east', 'eth0', '192.0.2.2', 27, true, false, $2), ($1, 'east', 'eth0', '192.0.2.20', 27, true, true, $2), ($1, 'east', 'eth9', '192.0.2.21', 27, true, false, $2)`, org, noon)
		f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES ($1, 'core', $1 || '-core', '192.0.2.1', 'hq', 'lan')`, org)
		f.exec(`INSERT INTO router_answers (org_id, address_space_id, net, infrastructure_device_id, how, day, hosts) VALUES
			($1, 'lan', '192.0.2.0/24', 'core', 'own', $2::text::date, $3::text::bit(256)), ($1, 'lan', '192.0.2.0/24', 'core', 'own', $4::text::date, $5::text::bit(256))`,
			org, date(1), hostBits(1, 30, 200), date(100), hostBits(29))
		f.exec(`INSERT INTO virtual_gateways (org_id, address_space_id, ip, protocol, group_number, mac, eye_id, segment, baseline, first_seen, last_seen) VALUES ($1, 'lan', '192.0.2.10', 'vrrp', 1, '00:00:5e:00:01:01', 'east', 'eth0', true, $2, $2)`, org, noon)
		f.exec(`INSERT INTO address_signs (org_id, address_space_id, ip, seen_on, listed_on, entered_on, entered_mac, dhcp_on, spoken_for_on) VALUES
			($1, 'lan', '192.0.2.3', $2::text::date, NULL, NULL, NULL, NULL, NULL), ($1, 'lan', '192.0.2.11', $2::text::date, NULL, NULL, NULL, NULL, NULL), ($1, 'lan', '192.0.2.12', NULL, $2::text::date, NULL, NULL, NULL, NULL),
			($1, 'lan', '192.0.2.13', NULL, $2::text::date, $2::text::date, '00:00:5e:00:53:99', NULL, NULL), ($1, 'lan', '192.0.2.14', NULL, NULL, NULL, NULL, $2::text::date, NULL),
			($1, 'lan', '192.0.2.15', NULL, NULL, NULL, NULL, NULL, $2::text::date), ($1, 'lab', '192.0.2.9', $2::text::date, NULL, NULL, NULL, NULL, NULL)`, org, date(2))
		f.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES ($1, '00:00:5e:00:53:42', '', 'moved'), ($1, '00:00:5e:00:53:42', 'lan', 'asker'), ($1, '00:00:5e:00:53:42', 'lab', 'nas'), ($1, '00:00:5e:00:53:43', '', 'scanner')`, org)
		f.exec(`INSERT INTO address_askers (org_id, address_space_id, ip, mac, asked_on) VALUES ($1, 'lan', '192.0.2.16', '00:00:5e:00:53:42', $2::text::date), ($1, 'lan', '192.0.2.17', '00:00:5e:00:53:43', $2::text::date)`, org, date(1))
		f.exec(`INSERT INTO address_askers (org_id, address_space_id, ip, mac, asked_on) SELECT $1, 'lan', '198.51.100.0'::inet + n, '00:00:5e:00:53:43', $2::text::date FROM generate_series(1, 20) n`, org, date(1))
		f.exec(`INSERT INTO range_days (org_id, address_space_id, cidr, eye_id, method, day, hours, answered, skipped)
			SELECT $1, 'lan', '192.0.2.0/27', 'east', 'arp_sweep', $2::text::date - n, 1, 3, '{192.0.2.24/31}' FROM generate_series(0, 9) n`, org, date(0))
	}

	resp := call(t, f.as("acme-viewer").addresses().ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: "servers"})
	var got []string
	for _, a := range resp.GetStretches() {
		got = append(got, stretchText(a))
	}
	since := "since " + date(9) + " days 10 gap 0"
	want := []string{
		"192.0.2.0 silent " + since,
		"192.0.2.1 in_use router acme-core",
		"192.0.2.2 in_use eye acme East",
		"192.0.2.3 in_use device nas acme-nas 00:00:5e:00:53:01 seen " + when(noon),
		"192.0.2.4 had old acme-old 00:00:5e:00:53:01 seen " + when(daysAgo(100)),
		"192.0.2.5 had moved acme-moved 00:00:5e:00:53:01 seen " + when(daysAgo(200)),
		"192.0.2.6-9 silent " + since,
		"192.0.2.10 in_use virtual_gateway",
		"192.0.2.11 in_use somebody on " + date(2),
		"192.0.2.12 unsure listed on " + date(2),
		"192.0.2.13 unsure entered on " + date(2) + " 00:00:5e:00:53:99",
		"192.0.2.14 unsure leased on " + date(2),
		"192.0.2.15 unsure spoken_for on " + date(2),
		"192.0.2.16 unsure asked_for on " + date(1) + " asker acme-asker 00:00:5e:00:53:42",
		"192.0.2.17-23 silent " + since, // somebody asks for .17 who asks for everybody
		"192.0.2.24-25 unsure left_out",
		"192.0.2.26-29 silent " + since,
		"192.0.2.30 in_use router acme-core",
		"192.0.2.31 silent " + since,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if b := resp.GetBlocks(); len(b) != 1 || b[0].GetCidr() != "192.0.2.0/27" || b[0].GetInUse() != 6 || b[0].GetHad() != 2 || b[0].GetUnsure() != 7 || b[0].GetSilent() != 17 {
		t.Errorf("the block is %v", b)
	}
	if resp.GetCidr() != "192.0.2.0/27" || resp.GetSite().GetName() != "acme HQ" || resp.GetAddressSpace().GetName() != "acme LAN" || resp.GetWindowDays() != 30 {
		t.Errorf("the range is %v", resp)
	}

	t.Run("a larger one comes in parts", func(t *testing.T) {
		resp := call(t, f.as("acme-viewer").addresses().ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: "wide"})
		if len(resp.GetBlocks()) != 2 || resp.GetBlock() != "10.1.0.0/24" || len(resp.GetStretches()) != 1 || stretchText(resp.GetStretches()[0]) != "10.1.0.0-255 unsure not_looked_at" {
			t.Errorf("it has %v", resp)
		}
		resp = call(t, f.as("acme-viewer").addresses().ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: "wide", Block: "10.1.1.0/24"})
		if resp.GetBlock() != "10.1.1.0/24" || resp.GetStretches()[0].GetFirst() != "10.1.1.0" {
			t.Errorf("the second part is %v", resp)
		}
	})

	t.Run("what can't be listed", func(t *testing.T) {
		for _, c := range []struct {
			rng, block string
			want       connect.Code
		}{
			{"huge", "", connect.CodeInvalidArgument}, {"six", "", connect.CodeInvalidArgument}, {"nowhere", "", connect.CodeNotFound}, {"wide", "192.0.2.0/24", connect.CodeInvalidArgument},
		} {
			_, err := f.as("acme-viewer").addresses().ListRangeAddresses(t.Context(), connect.NewRequest(&apiv1.ListRangeAddressesRequest{RangeId: c.rng, Block: c.block}))
			if connect.CodeOf(err) != c.want {
				t.Errorf("%s %s: %v, want %v", c.rng, c.block, err, c.want)
			}
		}
	})

	file := func(b *browser, id string) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.web.URL+"/api/v1/export/addresses?range_id="+id, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := b.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(raw)
	}
	t.Run("the file has a line for each address", func(t *testing.T) {
		f.exec(`UPDATE device_names SET name = '=cmd()' WHERE org_id = 'acme' AND device_id = 'old'`)
		status, text := file(f.as("acme-viewer"), "servers")
		lines := strings.Split(strings.TrimSpace(text), "\n")
		if status != http.StatusOK || len(lines) != 33 || lines[0] != strings.Join(addressColumns, ",") {
			t.Fatalf("%d %s", status, text)
		}
		for n, want := range map[int]string{
			1:  "192.0.2.0,silent,,,," + date(9) + ",10,0,,,,,,,,,",
			5:  "192.0.2.4,had,,,,,,,old,'=cmd(),00:00:5e:00:53:01," + when(daysAgo(100)) + ",,,,,",
			13: "192.0.2.12,unsure,,listed," + date(2) + ",,,,,,,,,,,,",
			32: "192.0.2.31,silent,,,," + date(9) + ",10,0,,,,,,,,,",
		} {
			if lines[n] != want {
				t.Errorf("line %d is %s, want %s", n, lines[n], want)
			}
		}
		if status, text := file(f.browser(), "servers"); status != http.StatusUnauthorized {
			t.Errorf("without signing in: %d %s", status, text)
		}
		if status, _ := file(f.as("acme-viewer"), "nowhere"); status != http.StatusNotFound {
			t.Errorf("a range that isn't there: %d", status)
		}
	})
}

func TestIntegrationReservingAddresses(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(c *Config) {
		c.lookUp = func(_ context.Context, ip netip.Addr) ([]string, error) {
			switch ip.String() {
			case "192.0.2.7":
				return []string{"old-server.example.com.", "x\u202ey."}, nil
			case "192.0.2.9":
				return nil, errors.New("no answer")
			case "192.0.2.10":
				return nil, ownresolver.ErrNone
			}
			return nil, nil
		}
	})
	f.networks()
	f.viewer()
	for _, org := range []string{"other", "acme"} {
		f.ranged(org, "servers-"+org, "lan", "192.0.2.0/27", "eth0")
		f.device(org, "nas", "active")
		f.device(org, "old", "retired")
		f.bind(org, "nas", "lan", "192.0.2.3", daysAgo(200), "", time.Time{})
		f.bind(org, "old", "lan", "192.0.2.4", daysAgo(400), "absent", daysAgo(100))
		f.exec(`INSERT INTO range_days (org_id, address_space_id, cidr, eye_id, method, day, hours, answered) SELECT $1, 'lan', '192.0.2.0/27', 'east', 'arp_sweep', $2::text::date - n, 1, 3 FROM generate_series(0, 9) n`, org, noon.UTC().Format(dayLayout))
		f.exec(`INSERT INTO address_signs (org_id, address_space_id, ip, dhcp_on) SELECT $1, 'lan', '192.0.2.16'::inet + n, $2::text::date FROM generate_series(0, 3) n`, org, noon.UTC().Format(dayLayout))
	}
	kim, viewer, others := f.as("acme-member").addresses(), f.as("acme-viewer").addresses(), f.as("other-admin").addresses()
	list := func() (*apiv1.ListRangeAddressesResponse, string) {
		t.Helper()
		resp := call(t, viewer.ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: "servers-acme"})
		var out []string
		for _, a := range resp.GetStretches() {
			out = append(out, strings.TrimPrefix(stretchText(a), "192.0.2."))
		}
		return resp, strings.Join(out, "\n")
	}
	wants := func(what string, lines ...string) {
		t.Helper()
		_, got := list()
		for _, l := range lines {
			if !strings.Contains("\n"+got+"\n", "\n"+l+"\n") {
				t.Errorf("%s: there's no line %q in\n%s", what, l, got)
			}
		}
	}
	refused := func(what string, code connect.Code, says string, err error) {
		t.Helper()
		if connect.CodeOf(err) != code || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v, want %v with %q", what, err, code, says)
		}
	}
	reserve := func(c apiv1connect.AddressServiceClient, first, last, purpose string) (*apiv1.Reservation, error) {
		resp, err := c.ReserveAddresses(t.Context(), connect.NewRequest(&apiv1.ReserveAddressesRequest{RangeId: "servers-acme", First: first, Last: last, Purpose: purpose}))
		if err != nil {
			return nil, err
		}
		return resp.Msg.GetReservation(), nil
	}

	made, err := reserve(kim, "192.0.2.6", "192.0.2.8", " Rack 4 ")
	if err != nil || made.GetPurpose() != "Rack 4" || made.GetBy().GetName() != "acme-member" || made.GetFirst() != "192.0.2.6" || made.GetLast() != "192.0.2.8" {
		t.Fatalf("it's %v, %v", made, err)
	}
	wants("reserved", "6-8 reserved Rack 4 acme-member", "5 silent since "+daysAgo(9).UTC().Format(dayLayout)+" days 10 gap 0")
	for _, c := range []struct {
		first, last, purpose string
		code                 connect.Code
		says                 string
	}{
		{"192.0.2.8", "192.0.2.12", "x", connect.CodeAlreadyExists, "192.0.2.8 is reserved already, for Rack 4, by acme-member since "},
		{"192.0.2.1", "192.0.2.5", "x", connect.CodeFailedPrecondition, "192.0.2.3 is in use"},
		{"192.0.2.12", "192.0.2.10", "x", connect.CodeInvalidArgument, "comes after"},
		{"192.0.2.32", "", "x", connect.CodeInvalidArgument, "isn't an address in 192.0.2.0/27"},
		{"192.0.2.10", "", " ", connect.CodeInvalidArgument, "what it's for"},
		{"192.0.2.10", "", strings.Repeat("x", 201), connect.CodeInvalidArgument, "what it's for"},
	} {
		_, err := reserve(kim, c.first, c.last, c.purpose)
		refused(c.first+" "+c.last, c.code, c.says, err)
	}
	_, err = reserve(viewer, "192.0.2.10", "", "x")
	refused("a viewer", connect.CodePermissionDenied, "", err)
	_, err = reserve(others, "192.0.2.10", "", "x")
	refused("somebody else's range", connect.CodeNotFound, "", err)
	_, err = others.CancelReservation(t.Context(), connect.NewRequest(&apiv1.CancelReservationRequest{ReservationId: made.GetReservationId()}))
	refused("somebody else's reservation", connect.CodeNotFound, "", err)

	// One that somebody had can be reserved, and the page goes on saying who that was.
	if _, err := reserve(kim, "192.0.2.4", "", "New server"); err != nil {
		t.Fatal(err)
	}
	wants("had and reserved", "4 had old 192.0.2.4 00:00:5e:00:53:01 seen "+when(daysAgo(100))+" New server acme-member")
	letGo := func(ip string) error {
		_, err := kim.LetGoOfAddress(t.Context(), connect.NewRequest(&apiv1.LetGoOfAddressRequest{RangeId: "servers-acme", Ip: ip}))
		return err
	}
	if err := letGo("192.0.2.4"); err != nil {
		t.Fatal(err)
	}
	wants("let go of", "4 reserved New server acme-member")
	refused("it was let go of", connect.CodeFailedPrecondition, "nobody had", letGo("192.0.2.4"))
	refused("somebody has it", connect.CodeFailedPrecondition, "somebody has it", letGo("192.0.2.3"))

	call(t, kim.CancelReservation, &apiv1.CancelReservationRequest{ReservationId: made.GetReservationId()})
	_, err = kim.CancelReservation(t.Context(), connect.NewRequest(&apiv1.CancelReservationRequest{ReservationId: made.GetReservationId()}))
	refused("again", connect.CodeNotFound, "", err)
	wants("canceled", "5-15 silent since "+daysAgo(9).UTC().Format(dayLayout)+" days 10 gap 0")

	// DHCP's part.
	resp, _ := list()
	if h := resp.GetDhcpHeard(); resp.GetDhcpPart() != nil || h.GetFirst() != "192.0.2.16" || h.GetLast() != "192.0.2.19" {
		t.Errorf("nobody has said anything about DHCP, and it has %v and %v", resp.GetDhcpPart(), h)
	}
	set := func(unknown bool, spans ...string) error {
		r := &apiv1.SetDhcpPartRequest{RangeId: "servers-acme", Unknown: unknown}
		for i := 0; i < len(spans); i += 2 {
			r.Spans = append(r.Spans, &apiv1.AddressSpan{First: spans[i], Last: spans[i+1]})
		}
		_, err := kim.SetDhcpPart(t.Context(), connect.NewRequest(r))
		return err
	}
	if err := set(false, "192.0.2.24", "192.0.2.30", "192.0.2.16", "192.0.2.20"); err != nil {
		t.Fatal(err)
	}
	wants("DHCP", "16-20 dhcp", "24-30 dhcp")
	if resp, _ = list(); len(resp.GetDhcpPart().GetSpans()) != 2 || resp.GetDhcpPart().GetSpans()[0].GetFirst() != "192.0.2.16" || resp.GetDhcpPart().GetBy().GetName() != "acme-member" || resp.GetBlocks()[0].GetDhcp() != 12 {
		t.Errorf("DHCP's part is %v, and the block %v", resp.GetDhcpPart(), resp.GetBlocks())
	}
	refused("in two parts", connect.CodeInvalidArgument, "192.0.2.18 is in two parts", set(false, "192.0.2.16", "192.0.2.20", "192.0.2.18", "192.0.2.22"))
	refused("both", connect.CodeInvalidArgument, "", set(true, "192.0.2.16", "192.0.2.20"))
	if err := set(false); err != nil {
		t.Fatal(err)
	}
	if resp, _ = list(); resp.GetDhcpPart() == nil || len(resp.GetDhcpPart().GetSpans()) != 0 {
		t.Errorf("there's no DHCP, and it has %v", resp.GetDhcpPart())
	}
	wants("no DHCP", "16-19 unsure leased on "+noon.UTC().Format(dayLayout))
	if err := set(true); err != nil {
		t.Fatal(err)
	}
	if resp, _ = list(); resp.GetDhcpPart() != nil {
		t.Errorf("nobody has said anything any more, and it has %v", resp.GetDhcpPart())
	}

	// Names in DNS, for one address at a time.
	for ip, want := range map[string]string{"192.0.2.6": `[] false false`, "192.0.2.7": `["old-server.example.com"] false false`, "192.0.2.9": `[] true false`, "192.0.2.10": `[] false true`} {
		got := call(t, kim.LookUpNames, &apiv1.LookUpNamesRequest{RangeId: "servers-acme", Ip: ip})
		if text := fmt.Sprintf("%q %v %v", got.GetNames(), got.GetUnanswered(), got.GetNobodyToAsk()); text != want {
			t.Errorf("DNS about %s: %s, want %s", ip, text, want)
		}
	}
	// Nobody asks about an address that isn't in the range, and viewers don't have the server ask anything.
	_, err = kim.LookUpNames(t.Context(), connect.NewRequest(&apiv1.LookUpNamesRequest{RangeId: "servers-acme", Ip: "203.0.113.7"}))
	refused("another network", connect.CodeInvalidArgument, "isn't an address in", err)
	_, err = viewer.LookUpNames(t.Context(), connect.NewRequest(&apiv1.LookUpNamesRequest{RangeId: "servers-acme", Ip: "192.0.2.7"}))
	refused("a viewer asks", connect.CodePermissionDenied, "", err)
}

// Two people who want the same address at the same moment don't both get it.
func TestIntegrationReservingAtOnce(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.ranged("acme", "servers", "lan", "192.0.2.0/27", "eth0")
	clients := []apiv1connect.AddressServiceClient{f.as("acme-member").addresses(), f.as("acme-admin").addresses()}
	for host := range 10 {
		errs := make(chan error)
		for _, c := range clients {
			go func() {
				_, err := c.ReserveAddresses(t.Context(), connect.NewRequest(&apiv1.ReserveAddressesRequest{RangeId: "servers", First: fmt.Sprintf("192.0.2.%d", host), Purpose: "x"}))
				errs <- err
			}()
		}
		a, b := <-errs, <-errs
		if (a == nil) == (b == nil) || connect.CodeOf(errors.Join(a, b)) != connect.CodeAlreadyExists {
			t.Errorf("192.0.2.%d: %v and %v", host, a, b)
		}
	}
}

// Everything that it takes until an address looks free, and one thing after the other that takes it back.
func TestIntegrationWhenAddressesLookFree(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.viewer()
	day := func(ago int) string { return daysAgo(float64(ago)).UTC().Format(dayLayout) }
	for _, org := range []string{"other", "acme"} {
		f.ranged(org, "servers-"+org, "lan", "192.0.2.0/28", "eth0")
		f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ($1, 'east', 'eth0', '192.0.2.2', 28, true, false, $2)`, org, noon)
		f.exec(`INSERT INTO eye_gateways (org_id, eye_id, interface, ip, mac, said_at) VALUES ($1, 'east', 'eth0', '192.0.2.1', '00:00:5e:00:53:01', $2)`, org, noon)
		f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) VALUES ($1, 'core', $1 || '-core', '192.0.2.1', 'hq', 'lan', 'east')`, org)
		f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES ($1, 'core', 'lan', '192.0.2.1', 1, 28), ($1, 'core', 'lan', '198.51.100.1', 2, 24)`, org)
		f.exec(`INSERT INTO infrastructure_starts (org_id, infrastructure_device_id, started_at) VALUES ($1, 'core', $2)`, org, daysAgo(300))
		f.exec(`INSERT INTO range_days (org_id, address_space_id, cidr, eye_id, method, day, hours, named, answered, places, sample)
			SELECT $1, 'lan', '192.0.2.0/28', 'east', 'arp_sweep', $2::text::date - n, 16777215, 16777215, 4, '{hq/eth0}', '{1,2,3,4}' FROM generate_series(0, 40) n`, org, day(0))
		f.exec(`INSERT INTO router_days (org_id, infrastructure_device_id, context, day, hours, named, told) SELECT $1, 'core', '', $2::text::date - n, 16777215, 16777215, 16777215 FROM generate_series(0, 40) n`, org, day(0))
		f.exec(`INSERT INTO address_signs (org_id, address_space_id, ip, seen_on) VALUES ($1, 'lan', '192.0.2.5', $2::text::date), ($1, 'lan', '192.0.2.6', $3::text::date)`, org, day(35), day(29))
	}
	kim, viewer := f.as("acme-member").addresses(), f.as("acme-viewer").addresses()
	// says is which addresses look free, and what's missing for the others.
	says := func() string {
		t.Helper()
		resp := call(t, viewer.ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: "servers-acme"})
		var free, missing []string
		for _, a := range resp.GetStretches() {
			if a.GetLooksFree() {
				free = append(free, strings.ReplaceAll(a.GetFirst()+"-"+a.GetLast(), "192.0.2.", "."))
				if a.GetFreeSince() != day(29) {
					t.Errorf("%s looks free since %s", a.GetFirst(), a.GetFreeSince())
				}
			}
		}
		for _, l := range resp.GetLacks() {
			missing = append(missing, strings.ToLower(strings.TrimPrefix(l.String(), "LACK_")))
		}
		return strings.Join(append(append(free, missing...), fmt.Sprint(resp.GetDaysLeft())), " ")
	}
	want := func(what, want string) {
		t.Helper()
		if got := says(); got != want {
			t.Errorf("%s: %s, want %s", what, got, want)
		}
	}
	// undone tries something, and takes it back.
	undone := func(what, wants, do, undo string) {
		t.Helper()
		f.exec(do)
		want(what, wants)
		f.exec(undo)
	}
	want("nobody has said what DHCP gives out", "dhcp_unknown 0")
	call(t, kim.SetDhcpPart, &apiv1.SetDhcpPartRequest{RangeId: "servers-acme", Spans: []*apiv1.AddressSpan{{First: "192.0.2.12", Last: "192.0.2.13"}}})
	// .1 is the router's and .2 the eye's. .6 had somebody on the first of the days, and .0 and .15 are the network's.
	const good = ".3-.4 .5-.5 .7-.11 .14-.14 0"
	want("everything is known", good)

	// The first and the last address of the network are nobody's to reserve.
	for ip, refused := range map[string]bool{"192.0.2.0": true, "192.0.2.15": true, "192.0.2.14": false} {
		made, err := kim.ReserveAddresses(t.Context(), connect.NewRequest(&apiv1.ReserveAddressesRequest{RangeId: "servers-acme", First: ip, Purpose: "x"}))
		if (connect.CodeOf(err) == connect.CodeFailedPrecondition) != refused {
			t.Errorf("reserving %s: %v", ip, err)
		}
		if err == nil {
			call(t, kim.CancelReservation, &apiv1.CancelReservationRequest{ReservationId: made.Msg.GetReservation().GetReservationId()})
		}
	}

	undone("the router isn't read for a month", "too_few_days 30", `UPDATE router_days SET named = 0 WHERE org_id = 'acme'`, `UPDATE router_days SET named = hours WHERE org_id = 'acme'`)
	undone("another router isn't read", "nobody_says_reach 0", `INSERT INTO dhcp_gateways (org_id, eye_id, interface, ip, named_on) VALUES ('acme', 'east', 'eth0', '192.0.2.14', now())`, `DELETE FROM dhcp_gateways WHERE org_id = 'acme'`)
	undone("a non-gateway VRRP VIP (e.g. keepalived) doesn't block a single-router range", ".3-.4 .5-.5 .7-.11 0",
		`INSERT INTO virtual_gateways (org_id, address_space_id, ip, protocol, group_number, mac, eye_id, segment, baseline, first_seen, last_seen) VALUES ('acme', 'lan', '192.0.2.14', 'vrrp', 1, '00:00:5e:00:01:01', 'east', 'eth0', true, now(), now())`,
		`DELETE FROM virtual_gateways WHERE org_id = 'acme'`)
	staleAt := daysAgo(40).UTC().Format(time.RFC3339)
	undone("a stale virtual gateway (>30d) doesn't block", good,
		`INSERT INTO virtual_gateways (org_id, address_space_id, ip, protocol, group_number, mac, eye_id, segment, baseline, first_seen, last_seen) VALUES ('acme', 'lan', '192.0.2.1', 'vrrp', 1, '00:00:5e:00:01:01', 'east', 'eth0', true, '`+staleAt+`', '`+staleAt+`')`,
		`DELETE FROM virtual_gateways WHERE org_id = 'acme'`)
	undone("a second one behind a virtual gateway isn't", "nobody_says_reach 0",
		`INSERT INTO virtual_gateways (org_id, address_space_id, ip, protocol, group_number, mac, eye_id, segment, baseline, first_seen, last_seen) VALUES ('acme', 'lan', '192.0.2.1', 'vrrp', 1, '00:00:5e:00:01:01', 'east', 'eth0', true, now(), now())`,
		`DELETE FROM virtual_gateways WHERE org_id = 'acme'`)
	undone("three are hidden from the eye", "kept_apart 0",
		`INSERT INTO hidden_hosts (org_id, address_space_id, ip, eye_id, mac, hidden_on) SELECT 'acme', 'lan', '192.0.2.8'::inet + n, 'east', '00:00:5e:00:53:09', '`+day(1)+`' FROM generate_series(0, 2) n`, `DELETE FROM hidden_hosts WHERE org_id = 'acme'`)
	undone("an unknown DHCP server", "dhcp_outdated 0",
		`WITH s AS (INSERT INTO dhcp_segments (org_id, eye_id, interface) VALUES ('acme', 'east', 'eth0')) INSERT INTO dhcp_servers (org_id, eye_id, interface, server, allowed, first_seen, last_seen) VALUES ('acme', 'east', 'eth0', '192.0.2.99', false, now() + interval '10 years', now() + interval '10 years')`,
		`DELETE FROM dhcp_servers WHERE org_id = 'acme'`)
	undone("a returning rogue DHCP server (old first_seen, recent last_seen)", "dhcp_outdated 0",
		`INSERT INTO dhcp_servers (org_id, eye_id, interface, server, allowed, first_seen, last_seen) VALUES ('acme', 'east', 'eth0', '192.0.2.98', false, now() - interval '100 days', now() + interval '10 years')`,
		`DELETE FROM dhcp_servers WHERE org_id = 'acme'`)
	undone("a second configured eye with zero sweeps blocks", "not_looked_at too_few_days 30",
		`WITH e AS (INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'acme West', 'lan') ON CONFLICT DO NOTHING)
		 INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'servers-west', 'hq', 'lan', 'west', 'attached', '192.0.2.0/28', 'eth0')`,
		`DELETE FROM ranges WHERE org_id = 'acme' AND range_id = 'servers-west'`)
	undone("a missing router VRF context row blocks", "nobody_says_reach too_few_days 30",
		`INSERT INTO infrastructure_vrfs (org_id, infrastructure_device_id, vrf, address_space_id) VALUES ('acme', 'core', 'prod', 'lan')`,
		`DELETE FROM infrastructure_vrfs WHERE org_id = 'acme' AND vrf = 'prod'`)
	undone("excluded until last week", "too_few_days 23", `UPDATE range_days SET skipped = '{192.0.2.0/28}' WHERE org_id = 'acme' AND day <= '`+day(7)+`'`, `UPDATE range_days SET skipped = '{}' WHERE org_id = 'acme'`)
	undone("a router lists one of them", ".3-.4 .5-.5 .7-.7 .9-.11 .14-.14 0", `INSERT INTO address_signs (org_id, address_space_id, ip, listed_on) VALUES ('acme', 'lan', '192.0.2.8', '`+day(0)+`')`, `DELETE FROM address_signs WHERE org_id = 'acme' AND ip = '192.0.2.8'`)
	undone("nobody knows the network, nor whose the router is", "no_network nobody_says_reach 0", `WITH e AS (DELETE FROM eye_addresses WHERE org_id = 'acme') UPDATE infrastructure_addresses SET prefix_length = NULL WHERE org_id = 'acme'`,
		`WITH e AS (INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'east', 'eth0', '192.0.2.2', 28, true, false, now()))
		UPDATE infrastructure_addresses SET prefix_length = CASE host(ip) WHEN '192.0.2.1' THEN 28 ELSE 24 END WHERE org_id = 'acme'`)
	want("all of that is over", good)

	// The router stops telling whom it reaches, and somebody says it instead.
	f.exec(`UPDATE router_days SET told = 0 WHERE org_id = 'acme'`)
	want("the router can't tell", "nobody_says_reach 0")
	call(t, kim.SetAllReachable, &apiv1.SetAllReachableRequest{RangeId: "servers-acme", Reachable: true})
	want("somebody says it", good)
	gotReach := call(t, viewer.ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: "servers-acme"})
	if by := gotReach.GetAllReachable().GetBy().GetName(); by != "acme-member" {
		t.Errorf("%q has said it", by)
	}
	if !gotReach.GetReliedOnReach() || gotReach.GetRouted() {
		t.Errorf("attached with all_reachable: relied_on_reach=%v routed=%v, want true/false", gotReach.GetReliedOnReach(), gotReach.GetRouted())
	}
	call(t, kim.SetAllReachable, &apiv1.SetAllReachableRequest{RangeId: "servers-acme"})
	want("and takes it back", "nobody_says_reach 0")
	if _, err := viewer.SetAllReachable(t.Context(), connect.NewRequest(&apiv1.SetAllReachableRequest{RangeId: "servers-acme", Reachable: true})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a viewer says it: %v", err)
	}
}

// Covers the DB/cache/SQL edge cases: /31+/32 quiet-cache isolation, overlapping /23+/24 edge,
// sub-range and multi-VIP virtual gateways, per-network routed coverage, and >100-day network move lookback.
func TestIntegrationLooksFreeEdgeCases(t *testing.T) {
	t.Parallel()
	day := func(ago int) string { return daysAgo(float64(ago)).UTC().Format(dayLayout) }

	t.Run("quiet cache does not leak LooksFree to /31, /32, or overlapping /24 broadcast", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)
		f.networks()
		f.viewer()
		f.ranged("acme", "wide", "lan", "10.0.0.0/23", "eth0")
		f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES
			('acme', 'east', 'eth0', '10.0.0.2', 23, true, false, $1)`, noon)
		f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) VALUES
			('acme', 'r1', 'r1', '10.0.0.1', 'hq', 'lan', 'east')`)
		f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES
			('acme', 'r1', 'lan', '10.0.0.1', 1, 24),
			('acme', 'r1', 'lan', '10.0.1.252', 2, 31),
			('acme', 'r1', 'lan', '10.0.1.254', 3, 32),
			('acme', 'r1', 'lan', '198.51.100.1', 4, 24)`)
		f.exec(`INSERT INTO infrastructure_starts (org_id, infrastructure_device_id, started_at) VALUES ('acme', 'r1', $1)`, daysAgo(300))
		f.exec(`INSERT INTO range_days (org_id, address_space_id, cidr, eye_id, method, day, hours, named, answered, places, sample)
			SELECT 'acme', 'lan', '10.0.0.0/23', 'east', 'arp_sweep', $1::text::date - n, 16777215, 16777215, 4, '{hq/eth0}', '{1,2,3,4}' FROM generate_series(0, 40) n`, day(0))
		f.exec(`INSERT INTO router_days (org_id, infrastructure_device_id, context, day, hours, named, told)
			SELECT 'acme', 'r1', '', $1::text::date - n, 16777215, 16777215, 16777215 FROM generate_series(0, 40) n`, day(0))
		call(t, f.as("acme-member").addresses().SetDhcpPart, &apiv1.SetDhcpPartRequest{RangeId: "wide"})

		// Block 10.0.0.0/24: .10 looks free; .255 is the /24 broadcast edge inside the /23 so NoHost=true and LooksFree=false.
		resp0 := call(t, f.as("acme-viewer").addresses().ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: "wide", Block: "10.0.0.0/24"})
		find := func(resp *apiv1.ListRangeAddressesResponse, ip string) *apiv1.AddressStretch {
			target := netip.MustParseAddr(ip)
			for _, s := range resp.GetStretches() {
				if netip.MustParseAddr(s.GetFirst()).Compare(target) <= 0 && target.Compare(netip.MustParseAddr(s.GetLast())) <= 0 {
					return s
				}
			}
			t.Fatalf("missing %s", ip)
			return nil
		}
		if s := find(resp0, "10.0.0.10"); !s.GetLooksFree() || s.GetNoHost() {
			t.Errorf("10.0.0.10: looks_free=%v no_host=%v", s.GetLooksFree(), s.GetNoHost())
		}
		if s := find(resp0, "10.0.0.255"); !s.GetNoHost() || s.GetLooksFree() {
			t.Errorf("10.0.0.255 (overlapping /24 broadcast in /23): looks_free=%v no_host=%v, want false/true", s.GetLooksFree(), s.GetNoHost())
		}

		// Now narrow eye_addresses to 10.0.1.0/25 so 10.0.1.252/31 and 10.0.1.254/32 are outside any <= /30 network.
		f.exec(`DELETE FROM eye_addresses WHERE org_id = 'acme'`)
		f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'east', 'eth0', '10.0.1.2', 25, true, false, $1)`, noon)
		resp1 := call(t, f.as("acme-viewer").addresses().ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: "wide", Block: "10.0.1.0/24"})
		if s := find(resp1, "10.0.1.10"); !s.GetLooksFree() {
			t.Errorf("10.0.1.10 should look free: %v", s)
		}
		for _, ip := range []string{"10.0.1.252", "10.0.1.253", "10.0.1.254"} {
			if s := find(resp1, ip); s.GetLooksFree() {
				t.Errorf("%s (/31 or /32) leaked LooksFree=true through quiet cache", ip)
			}
		}
	})

	t.Run("sub-range VRRP and multi-VIP virtual gateways", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)
		f.networks()
		f.viewer()
		// Sub-range 192.0.2.128/25 inside enclosing 192.0.2.0/24; VRRP gateway is 192.0.2.1 (outside the /25, inside the /24),
		// and r1 currently owns 192.0.2.1 while its standby is unpolled.
		f.ranged("acme", "sub", "lan", "192.0.2.128/25", "eth0")
		f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'east', 'eth0', '192.0.2.2', 24, true, false, $1)`, noon)
		f.exec(`INSERT INTO eye_gateways (org_id, eye_id, interface, ip, mac, said_at) VALUES ('acme', 'east', 'eth0', '192.0.2.1', '00:00:5e:00:01:01', $1)`, noon)
		f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) VALUES
			('acme', 'r1', 'r1', '192.0.2.1', 'hq', 'lan', 'east'),
			('acme', 'r2', 'r2', '192.0.2.4', 'hq', 'lan', 'east')`)
		f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES
			('acme', 'r1', 'lan', '192.0.2.1', 1, 24), ('acme', 'r1', 'lan', '198.51.100.1', 2, 24)`)
		f.exec(`INSERT INTO infrastructure_starts (org_id, infrastructure_device_id, started_at) VALUES ('acme', 'r1', $1), ('acme', 'r2', $1)`, daysAgo(300))
		f.exec(`INSERT INTO range_days (org_id, address_space_id, cidr, eye_id, method, day, hours, named, answered, places, sample)
			SELECT 'acme', 'lan', '192.0.2.128/25', 'east', 'arp_sweep', $1::text::date - n, 16777215, 16777215, 4, '{hq/eth0}', '{1,2,3,4}' FROM generate_series(0, 40) n`, day(0))
		f.exec(`INSERT INTO router_days (org_id, infrastructure_device_id, context, day, hours, named, told)
			SELECT 'acme', id, '', $1::text::date - n, 16777215, 16777215, 16777215 FROM (VALUES ('r1'), ('r2')) v(id), generate_series(0, 40) n`, day(0))
		f.exec(`INSERT INTO virtual_gateways (org_id, address_space_id, ip, protocol, group_number, mac, eye_id, segment, baseline, first_seen, last_seen) VALUES
			('acme', 'lan', '192.0.2.1', 'vrrp', 1, '00:00:5e:00:01:01', 'east', 'eth0', true, $1, $1)`, noon)
		call(t, f.as("acme-member").addresses().SetDhcpPart, &apiv1.SetDhcpPartRequest{RangeId: "sub"})

		// Only r1 is polled (even though it owns 192.0.2.1): sub-range must catch VRRP at enclosing 192.0.2.1 and refuse.
		resp := call(t, f.as("acme-viewer").addresses().ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: "sub"})
		if !slices.Contains(resp.GetLacks(), apiv1.ListRangeAddressesResponse_LACK_NOBODY_SAYS_REACH) {
			t.Errorf("sub-range missed VRRP at enclosing 192.0.2.1: lacks=%v", resp.GetLacks())
		}

		// Adding r2 on 192.0.2.0/24 satisfies the 2-router requirement for VIP 1.
		f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES
			('acme', 'r2', 'lan', '192.0.2.4', 1, 24), ('acme', 'r2', 'lan', '198.51.100.2', 2, 24)`)
		resp = call(t, f.as("acme-viewer").addresses().ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: "sub"})
		if len(resp.GetLacks()) != 0 {
			t.Errorf("with both routers behind VIP 1, lacks=%v", resp.GetLacks())
		}

		// A second VRRP gateway (VIP 2 inside the /25, active-active pair on the same two read routers) still qualifies.
		f.exec(`INSERT INTO dhcp_gateways (org_id, eye_id, interface, ip, named_on) VALUES ('acme', 'east', 'eth0', '192.0.2.130', $1::text::date)`, day(0))
		f.exec(`INSERT INTO virtual_gateways (org_id, address_space_id, ip, protocol, group_number, mac, eye_id, segment, baseline, first_seen, last_seen) VALUES
			('acme', 'lan', '192.0.2.130', 'vrrp', 2, '00:00:5e:00:01:02', 'east', 'eth0', true, $1, $1)`, noon)
		resp = call(t, f.as("acme-viewer").addresses().ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: "sub"})
		if len(resp.GetLacks()) != 0 {
			t.Errorf("active-active 2-router 2-VIP pair should qualify: lacks=%v", resp.GetLacks())
		}
	})

	t.Run("per-network routed coverage and >100-day network move lookback", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)
		f.networks()
		f.viewer()
		f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, anchor) VALUES
			('acme', 'routed24', 'hq', 'lan', 'east', 'routed', '10.20.0.0/24', '10.20.0.1')`)
		f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) VALUES
			('acme', 'r1', 'r1', '10.20.0.1', 'hq', 'lan', 'east')`)
		f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES
			('acme', 'r1', 'lan', '10.20.0.1', 1, 25),
			('acme', 'r1', 'lan', '10.20.0.129', 2, 25),
			('acme', 'r1', 'lan', '198.51.100.1', 3, 24)`)
		f.exec(`INSERT INTO infrastructure_starts (org_id, infrastructure_device_id, started_at) VALUES ('acme', 'r1', $1)`, daysAgo(300))
		f.exec(`INSERT INTO range_days (org_id, address_space_id, cidr, eye_id, method, day, hours, named, answered, places)
			SELECT 'acme', 'lan', '10.20.0.0/24', 'east', 'ip_sweep', $1::text::date - n, 16777215, 16777215, 30, '{hq/}' FROM generate_series(0, 40) n`, day(0))
		f.exec(`INSERT INTO router_days (org_id, infrastructure_device_id, context, day, hours, named, told)
			SELECT 'acme', 'r1', '', $1::text::date - n, 16777215, 16777215, 0 FROM generate_series(0, 40) n`, day(0))
		// First /25 has 20 responders all known by r1; second /25 has 10 responders, 0 known by r1 (pooled = 20/30 < 80% — use 40 known vs 5 unknown => pooled 40/45 = 88.9% >= 80%!).
		var firstHalf, secondHalf []int
		for i := 10; i < 50; i++ {
			firstHalf = append(firstHalf, i)
		}
		for i := 140; i < 145; i++ {
			secondHalf = append(secondHalf, i)
		}
		both := append(slices.Clone(firstHalf), secondHalf...)
		f.exec(`INSERT INTO eye_answers (org_id, address_space_id, net, eye_id, how, day, hosts)
			SELECT 'acme', 'lan', '10.20.0.0/24', 'east', 'ip_sweep', $1::text::date - n, $2::text::bit(256) FROM generate_series(0, 40) n`, day(0), hostBits(both...))
		f.exec(`INSERT INTO router_answers (org_id, address_space_id, net, infrastructure_device_id, context, how, day, hosts)
			SELECT 'acme', 'lan', '10.20.0.0/24', 'r1', '', 'learned', $1::text::date - n, $2::text::bit(256) FROM generate_series(0, 40) n`, day(0), hostBits(firstHalf...))
		call(t, f.as("acme-member").addresses().SetDhcpPart, &apiv1.SetDhcpPartRequest{RangeId: "routed24"})

		resp := call(t, f.as("acme-viewer").addresses().ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: "routed24"})
		if !resp.GetRouted() || resp.GetReliedOnReach() {
			t.Errorf("routed24: routed=%v relied_on_reach=%v, want true/false", resp.GetRouted(), resp.GetReliedOnReach())
		}
		find := func(ip string) *apiv1.AddressStretch {
			target := netip.MustParseAddr(ip)
			for _, s := range resp.GetStretches() {
				if netip.MustParseAddr(s.GetFirst()).Compare(target) <= 0 && target.Compare(netip.MustParseAddr(s.GetLast())) <= 0 {
					return s
				}
			}
			t.Fatalf("missing %s", ip)
			return nil
		}
		if !find("10.20.0.80").GetLooksFree() {
			t.Error("10.20.0.80 in well-observed /25 should look free")
		}
		if find("10.20.0.200").GetLooksFree() {
			t.Error("10.20.0.200 in unobserved /25 leaked LooksFree=true via pooled coverage")
		}

		// Network move 115 days ago (> 100-day freeDays) after DHCP declaration 130 days ago must still invalidate DHCP.
		f.exec(`UPDATE dhcp_parts SET said_at = $1 WHERE org_id = 'acme' AND cidr = '10.20.0.0/24'`, daysAgo(130))
		f.exec(`INSERT INTO range_days (org_id, address_space_id, cidr, eye_id, method, day, hours, named, answered, places) VALUES
			('acme', 'lan', '10.20.0.0/24', 'east', 'ip_sweep', $1::text::date, 16777215, 16777215, 30, '{branch/}')`, day(115))
		resp = call(t, f.as("acme-viewer").addresses().ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: "routed24"})
		if !slices.Contains(resp.GetLacks(), apiv1.ListRangeAddressesResponse_LACK_DHCP_OUTDATED) {
			t.Errorf("move 115 days ago after DHCP declared 130 days ago: lacks=%v", resp.GetLacks())
		}
	})

	t.Run("router whose last router_days row expires stays expected", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)
		f.networks()
		f.viewer()
		f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, anchor) VALUES
			('acme', 'dualrtr', 'hq', 'lan', 'east', 'routed', '10.21.0.0/24', '10.21.0.1')`)
		f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) VALUES
			('acme', 'r1', 'r1', '10.21.0.1', 'hq', 'lan', 'east'),
			('acme', 'r2', 'r2', '10.21.0.2', 'hq', 'lan', 'east')`)
		// r1 and r2 are both multi-interface polled routers on 10.21.0.0/24; r2 is not named as an eye/DHCP gateway.
		f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES
			('acme', 'r1', 'lan', '10.21.0.1', 1, 24), ('acme', 'r1', 'lan', '198.51.100.1', 2, 24),
			('acme', 'r2', 'lan', '10.21.0.2', 1, 24), ('acme', 'r2', 'lan', '198.51.100.2', 2, 24)`)
		f.exec(`INSERT INTO infrastructure_starts (org_id, infrastructure_device_id, started_at) VALUES ('acme', 'r1', $1), ('acme', 'r2', $1)`, daysAgo(300))
		f.exec(`INSERT INTO range_days (org_id, address_space_id, cidr, eye_id, method, day, hours, named, answered, places)
			SELECT 'acme', 'lan', '10.21.0.0/24', 'east', 'ip_sweep', $1::text::date - n, 16777215, 16777215, 10, '{hq/}' FROM generate_series(0, 40) n`, day(0))
		f.exec(`INSERT INTO router_days (org_id, infrastructure_device_id, context, day, hours, named, told)
			SELECT 'acme', id, '', $1::text::date - n, 16777215, 16777215, 0 FROM (VALUES ('r1'), ('r2')) v(id), generate_series(0, 40) n`, day(0))
		hosts := hostBits(10, 11, 12, 13, 14, 15, 16, 17, 18, 19)
		f.exec(`INSERT INTO eye_answers (org_id, address_space_id, net, eye_id, how, day, hosts)
			SELECT 'acme', 'lan', '10.21.0.0/24', 'east', 'ip_sweep', $1::text::date - n, $2::text::bit(256) FROM generate_series(0, 40) n`, day(0), hosts)
		f.exec(`INSERT INTO router_answers (org_id, address_space_id, net, infrastructure_device_id, context, how, day, hosts)
			SELECT 'acme', 'lan', '10.21.0.0/24', 'r1', '', 'learned', $1::text::date - n, $2::text::bit(256) FROM generate_series(0, 40) n`, day(0), hosts)
		call(t, f.as("acme-member").addresses().SetDhcpPart, &apiv1.SetDhcpPartRequest{RangeId: "dualrtr"})

		// Baseline: both routers report, so the range qualifies.
		resp := call(t, f.as("acme-viewer").addresses().ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: "dualrtr"})
		if len(resp.GetLacks()) != 0 {
			t.Fatalf("baseline with both routers reporting: lacks=%v", resp.GetLacks())
		}

		// Delete all router_days for r2 (simulating r2 stopping and its last historical row expiring).
		// r2 must stay expected, blocking qualification rather than letting r1 qualify alone.
		f.exec(`DELETE FROM router_days WHERE org_id = 'acme' AND infrastructure_device_id = 'r2'`)
		resp = call(t, f.as("acme-viewer").addresses().ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: "dualrtr"})
		if !slices.Contains(resp.GetLacks(), apiv1.ListRangeAddressesResponse_LACK_TOO_FEW_DAYS) {
			t.Errorf("after deleting r2's last router_days row: lacks=%v, want too_few_days", resp.GetLacks())
		}
		for _, s := range resp.GetStretches() {
			if s.GetLooksFree() {
				t.Errorf("address %s..%s looked free after r2's last router_days row expired", s.GetFirst(), s.GetLast())
			}
		}
	})

	t.Run("network A, two empty days, declaration, network B on days 99, 101, and 300; unanchored declaration", func(t *testing.T) {
		t.Parallel()
		for _, age := range []int{99, 101, 300} {
			t.Run(fmt.Sprintf("day_%d", age), func(t *testing.T) {
				t.Parallel()
				f := newFixture(t)
				f.networks()
				f.viewer()
				f.ranged("acme", "moved", "lan", "10.22.0.0/28", "eth0")
				f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'east', 'eth0', '10.22.0.2', 28, true, false, $1)`, noon)
				f.exec(`INSERT INTO eye_gateways (org_id, eye_id, interface, ip, mac, said_at) VALUES ('acme', 'east', 'eth0', '10.22.0.1', '00:00:5e:00:53:01', $1)`, noon)
				f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) VALUES ('acme', 'r1', 'r1', '10.22.0.1', 'hq', 'lan', 'east')`)
				f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES ('acme', 'r1', 'lan', '10.22.0.1', 1, 28), ('acme', 'r1', 'lan', '198.51.100.1', 2, 24)`)
				f.exec(`INSERT INTO infrastructure_starts (org_id, infrastructure_device_id, started_at) VALUES ('acme', 'r1', $1)`, daysAgo(350))
				// Network A on day(-age), two empty days on day(-(age-1)) and day(-(age-2)), DHCP declared on day(-(age-2)).
				f.exec(`INSERT INTO range_days (org_id, address_space_id, cidr, eye_id, method, day, hours, named, answered, places, sample) VALUES
					('acme', 'lan', '10.22.0.0/28', 'east', 'arp_sweep', $1::text::date, 16777215, 16777215, 4, '{hq/eth0}', '{1,2,3,4}'),
					('acme', 'lan', '10.22.0.0/28', 'east', 'arp_sweep', $2::text::date, 16777215, 16777215, 0, '{}', '{}'),
					('acme', 'lan', '10.22.0.0/28', 'east', 'arp_sweep', $3::text::date, 16777215, 16777215, 0, '{}', '{}')`, day(age), day(age-1), day(age-2))
				f.exec(`INSERT INTO range_days (org_id, address_space_id, cidr, eye_id, method, day, hours, named, answered, places, sample)
					SELECT 'acme', 'lan', '10.22.0.0/28', 'east', 'arp_sweep', $1::text::date - n, 16777215, 16777215, 4, '{hq/eth0}', '{1,2,3,4}' FROM generate_series(0, 40) n`, day(0))
				f.exec(`INSERT INTO router_days (org_id, infrastructure_device_id, context, day, hours, named, told)
					SELECT 'acme', 'r1', '', $1::text::date - n, 16777215, 16777215, 16777215 FROM generate_series(0, 40) n`, day(0))
				call(t, f.as("acme-member").addresses().SetDhcpPart, &apiv1.SetDhcpPartRequest{RangeId: "moved"})
				f.exec(`UPDATE dhcp_parts SET said_at = $1 WHERE org_id = 'acme' AND cidr = '10.22.0.0/28'`, daysAgo(float64(age-2)))

				// While recent sweeps are still on network A, reading all kept history anchors the declaration across the 2-day gap.
				resp := call(t, f.as("acme-viewer").addresses().ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: "moved"})
				if len(resp.GetLacks()) != 0 {
					t.Errorf("day %d on unchanged network A across 2-day gap: lacks=%v, want none", age, resp.GetLacks())
				}

				// Switching recent sweeps to network B must invalidate DHCP across the 2-day gap on days 99, 101, and 300.
				f.exec(`UPDATE range_days SET sample = '{7,8,9,10}' WHERE org_id = 'acme' AND cidr = '10.22.0.0/28' AND day >= $1::text::date`, day(40))
				resp = call(t, f.as("acme-viewer").addresses().ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: "moved"})
				if !slices.Contains(resp.GetLacks(), apiv1.ListRangeAddressesResponse_LACK_DHCP_OUTDATED) {
					t.Errorf("day %d: move across 2-day empty gap must invalidate DHCP: lacks=%v", age, resp.GetLacks())
				}

				// Even if network A aged out of kept history, leaving no comparable sweep before the declaration,
				// the declaration still does not count until somebody confirms it.
				f.exec(`DELETE FROM range_days WHERE org_id = 'acme' AND cidr = '10.22.0.0/28' AND day = $1::text::date`, day(age))
				resp = call(t, f.as("acme-viewer").addresses().ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: "moved"})
				if !slices.Contains(resp.GetLacks(), apiv1.ListRangeAddressesResponse_LACK_DHCP_OUTDATED) {
					t.Errorf("day %d without pre-declaration comparable sweep: lacks=%v, want dhcp_outdated", age, resp.GetLacks())
				}

				// Once somebody confirms DHCP now, the recent network B sweeps before today anchor it and addresses look free.
				call(t, f.as("acme-member").addresses().SetDhcpPart, &apiv1.SetDhcpPartRequest{RangeId: "moved"})
				resp = call(t, f.as("acme-viewer").addresses().ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: "moved"})
				if len(resp.GetLacks()) != 0 {
					t.Errorf("day %d after re-confirming DHCP: lacks=%v, want none", age, resp.GetLacks())
				}
			})
		}
	})
}
