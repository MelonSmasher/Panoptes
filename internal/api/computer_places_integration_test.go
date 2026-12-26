//go:build integration

package api

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/api/directory"
)

// madeUpDNS answers for names, and says how often it was asked.
type madeUpDNS struct {
	mu    sync.Mutex
	names map[string][]string
	asked map[string]int
	down  bool
}

func (d *madeUpDNS) addressesOf(_ context.Context, name string) (out []netip.Addr, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.asked[name]++
	if d.down {
		return nil, errors.New("it doesn't answer")
	}
	for _, ip := range d.names[name] {
		out = append(out, netip.MustParseAddr(ip))
	}
	return out, nil
}

// at puts a device at an address, with a MAC address that ends like the address. It returns that.
func (f *fixture) at(id, ip string) string {
	f.t.Helper()
	mac := fmt.Sprintf("02:00:5e:00:54:%02x", netip.MustParseAddr(ip).As4()[3])
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', $1, 1, 'mac', 'active', $2, false, 'hq', $2, $2, $2, $2) ON CONFLICT DO NOTHING`, id, noon)
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1, $2)`, mac, id)
	f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', $1, 'lan', $2, $3, $4, 1, $5, $5, $5, '15 minutes')`, "at "+ip, ip, mac, id, noon.Add(-time.Hour))
	return mac
}

// smb is what a device says about its name before a login.
func (f *fixture) smb(id, ip, computer, full string) {
	f.t.Helper()
	f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, data, service, worker_id, first_seen, since, last_seen)
		VALUES ('acme', 'lan', $1, 'tcp', 445, 1, $2, 'smb', $3, '', 'w1', $4, $4, $4)
		ON CONFLICT (org_id, address_space_id, ip, transport, port) DO UPDATE SET data = EXCLUDED.data`, ip, id, "SMB 3.1.1\ncomputer: "+computer+"\ndomain: EXAMPLE\ndns name: "+full+"\nversion: 10.0.26100", noon)
}

func (f *fixture) dhcp(id, name string, last time.Time) {
	f.t.Helper()
	f.exec(`INSERT INTO device_names (org_id, device_id, source, name, reporter, first_seen, last_seen) VALUES ('acme', $1, 'dhcp', $2, 'east', $3, $3)`, id, name, last)
}

// A computer's name leads to the device that DNS has for it, if that one says the same name itself. Otherwise, there's only the address.
func TestIntegrationComputersThroughDNS(t *testing.T) {
	t.Parallel()
	dns := &madeUpDNS{asked: map[string]int{}, names: map[string][]string{}}
	names := []string{"smb", "lease", "old-lease", "another", "silent", "two-devices", "two-addresses", "unseen", "linux", "router", "renamed", "was-renamed", "unknown"}
	var list []mockADComputer
	for i, name := range names {
		list = append(list, mockADComputer{guid: i + 1, rid: uint32(1101 + i), cn: strings.ToUpper(name), host: name + ".example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"}) //nolint:gosec // test
	}
	ad := startPagedMockAD(t, "reader-secret", list)
	f := newFixture(t, keepsSecrets(t), localOutbound(t), func(c *Config) { c.addressesOf = dns.addressesOf })
	f.networks()
	call(t, f.as("acme-admin").directoryComputers().CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Secret:   "reader-secret",
		Settings: &apiv1.DirectoryComputerSourceSettings{Name: "Office AD", Servers: []string{ad.server}, Ca: ad.ca, ServiceAccount: "CN=computers,DC=example,DC=test"},
	})
	ad.readDue(t, f)

	ip := func(n int) string { return fmt.Sprintf("192.0.2.%d", 10+n) }
	for i, name := range names[:12] {
		if name != "unseen" {
			f.at(name, ip(i))
		}
		dns.names[name+".example.test"] = []string{ip(i)}
	}
	f.smb("smb", ip(0), "SMB", "smb.example.test")
	f.dhcp("lease", "LEASE", noon)
	// Anybody can write such a line into a web page.
	f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, data, service, worker_id, first_seen, since, last_seen)
		VALUES ('acme', 'lan', $1, 'tcp', 80, 1, 'silent', 'http', E'HTTP/1.1 200 OK\ncomputer: SILENT\ndns name: silent.example.test', '', 'w1', $2, $2, $2)`, ip(4), noon)
	f.dhcp("old-lease", "old-lease", noon.Add(-2*time.Hour)) // from before it got this address
	f.smb("another", ip(3), "KITCHEN", "kitchen.example.test")
	f.at("second", "192.0.2.50")
	dns.names["two-devices.example.test"] = []string{ip(5), "192.0.2.50"}
	f.dhcp("two-devices", "two-devices", noon)
	f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		SELECT org_id, 'v6', address_space_id, '2001:db8::6', mac, device_id, 1, opened_at, last_bound, last_observed, source_interval FROM bindings WHERE device_id = 'two-addresses'`)
	dns.names["two-addresses.example.test"] = []string{ip(6), "2001:db8::6"}
	f.smb("two-addresses", ip(6), "TWO-ADDRESSES", "two-addresses.example.test")
	f.dhcp("linux", "linux", noon)
	f.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES ('acme', 'linux', 'os', 'debian', 0.95, false, '', '', '[]')`)
	f.dhcp("router", "router", noon)
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES ('acme', 'gw', 'Gateway', $1, 'hq', 'lan', 'router')`, ip(9))
	// The device has been renamed, and DNS still has its old name, too.
	f.smb("renamed", ip(10), "RENAMED", "renamed.example.test")
	dns.names["was-renamed.example.test"] = []string{ip(10)}
	// The login may not read whether this one is disabled. That doesn't make it so.
	f.exec(`UPDATE directory_computers SET disabled = NULL WHERE cn = 'LEASE'`)

	look := func() map[string]string {
		t.Helper()
		if err := f.srv.lookForComputers(t.Context()); err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, c := range call(t, f.as("acme-admin").directoryComputers().ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{}).GetComputers() {
			said := c.GetDeviceId()
			switch {
			case c.GetDeviceProbably():
				said = "probably " + said
			case c.GetDnsIp() != "":
				said = "DNS: " + strings.TrimSpace(c.GetDnsIp()+" "+c.GetDnsDeviceId())
			}
			out[strings.ToLower(c.GetCn())] = said
		}
		return out
	}
	got := look()
	for name, want := range map[string]string{
		"smb": "probably smb", "lease": "probably lease", "old-lease": "DNS: 192.0.2.12 old-lease", "another": "DNS: 192.0.2.13 another", "silent": "DNS: 192.0.2.14 silent",
		"two-devices": "DNS: 192.0.2.15", "two-addresses": "probably two-addresses", "unseen": "DNS: 192.0.2.17", "linux": "DNS: 192.0.2.18 linux", "router": "DNS: 192.0.2.19 router",
		"renamed": "probably renamed", "was-renamed": "DNS: 192.0.2.20 renamed", "unknown": "",
	} {
		if got[name] != want {
			t.Errorf("%s leads to %q, want %q", name, got[name], want)
		}
	}
	// The device's page says the same, and has nothing for one that only DNS knows.
	of := func(device string) *apiv1.DirectoryComputer {
		t.Helper()
		return call(t, f.as("acme-admin").directoryComputers().GetComputerOfDevice, &apiv1.GetComputerOfDeviceRequest{DeviceId: device}).GetComputer()
	}
	if c := of("smb"); c.GetCn() != "SMB" || !c.GetDeviceProbably() || c.GetRelease() != "Windows 11 24H2" {
		t.Errorf("the page of a device that says its name: %v", c)
	}
	for _, id := range []string{"another", "silent", "linux", "router", "second"} {
		if c := of(id); c != nil {
			t.Errorf("the page of %s says that it's %s", id, c.GetCn())
		}
	}
	// Nothing about a device changes with that, and nothing is asked again right away.
	var facts int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM device_facts WHERE device_id <> 'linux'`).Scan(&facts); err != nil || facts != 0 {
		t.Errorf("%d facts about devices came of it, %v", facts, err)
	}
	look()
	if dns.asked["smb.example.test"] != 1 {
		t.Errorf("DNS was asked %d times within a minute", dns.asked["smb.example.test"])
	}
	// Last at two devices, and nobody can tell which was later.
	f.exec(`INSERT INTO directory_computer_places (org_id, object_id, mac, first_at, last_at)
		SELECT p.org_id, p.object_id, '02:00:5e:00:54:0e', p.first_at, p.last_at FROM directory_computer_places p JOIN directory_computers c USING (org_id, object_id) WHERE c.cn = 'TWO-ADDRESSES'`)
	if got := look()["two-addresses"]; strings.HasPrefix(got, "probably") {
		t.Errorf("at two devices at once, it leads to %q", got)
	}
	f.exec(`DELETE FROM directory_computer_places WHERE mac = '02:00:5e:00:54:0e'`)
	// After a few hours, it's asked again only for those whose name a device says.
	f.clock.advance(5 * time.Hour)
	look()
	if dns.asked["smb.example.test"] != 2 || dns.asked["silent.example.test"] != 1 {
		t.Errorf("after five hours, DNS was asked %d and %d times", dns.asked["smb.example.test"], dns.asked["silent.example.test"])
	}

	// Switched off, it's still that device, also once DNS doesn't answer.
	f.exec(`UPDATE bindings SET closed_at = $1, close_reason = 'silence', relevant_until = $1 WHERE device_id = 'smb'`, f.clock.now())
	dns.down = true
	f.clock.advance(25 * time.Hour)
	if got := look(); got["smb"] != "probably smb" || got["lease"] != "probably lease" {
		t.Errorf("while it's off: %q, %q", got["smb"], got["lease"])
	}
	dns.down = false
	// It says another name now.
	f.smb("lease", ip(1), "KIOSK", "kiosk.example.test")
	f.clock.advance(5 * time.Hour)
	if got := look(); got["lease"] != "DNS: 192.0.2.11 lease" {
		t.Errorf("with another name, it leads to %q", got["lease"])
	}
	// The computer itself has signed in elsewhere. That's certain.
	f.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'east', 'East', 'east')`)
	f.exec(`INSERT INTO signin_seen (org_id, server_id, mac, kind, identity_key, account, first_at, last_at, whole, policies)
		VALUES ('acme', 'east', '02:00:5e:00:54:32', 'computer', 'S-1-5-21-100-200-300-1101', 'EXAMPLE\SMB$', $1, $1, true, '{}')`, f.clock.now())
	if got := look(); got["smb"] != "second" {
		t.Errorf("after signing in elsewhere, it leads to %q", got["smb"])
	}
	if c, before := of("second"), of("smb"); c.GetCn() != "SMB" || c.GetDeviceProbably() || before != nil {
		t.Errorf("after signing in elsewhere, the pages say %v and %v", c, before)
	}
	// Disabled in the directory, it's forgotten.
	f.exec(`UPDATE directory_computers SET disabled = true WHERE cn = 'RENAMED'`)
	f.clock.advance(5 * time.Hour)
	look()
	var left int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM directory_computer_places p JOIN directory_computers c USING (org_id, object_id) WHERE c.cn = 'RENAMED'`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d places of a disabled computer are left, %v", left, err)
	}
}

// Two laptops take turns at one dock. Neither of them is the dock.
func TestIntegrationComputersThroughDNSAtADock(t *testing.T) {
	t.Parallel()
	dns := &madeUpDNS{asked: map[string]int{}, names: map[string][]string{"one.example.test": {"192.0.2.10"}}}
	ad := startPagedMockAD(t, "reader-secret", []mockADComputer{
		{guid: 1, rid: 1101, cn: "ONE", host: "one.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
		{guid: 2, rid: 1102, cn: "TWO", host: "two.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
	})
	f := newFixture(t, keepsSecrets(t), localOutbound(t), func(c *Config) { c.addressesOf = dns.addressesOf })
	f.networks()
	src := call(t, f.as("acme-admin").directoryComputers().CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Secret:   "reader-secret",
		Settings: &apiv1.DirectoryComputerSourceSettings{Name: "Office AD", Servers: []string{ad.server}, Ca: ad.ca, ServiceAccount: "CN=computers,DC=example,DC=test"},
	}).GetSource()
	if _, err := f.srv.syncComputerSource(t.Context(), f.computerSource(src.GetSourceId()), directory.ComputerOptions{}); err != nil {
		t.Fatal(err)
	}
	f.at("dock", "192.0.2.10")
	leads := func() string {
		t.Helper()
		if err := f.srv.lookForComputers(t.Context()); err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, c := range call(t, f.as("acme-admin").directoryComputers().ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{}).GetComputers() {
			out = append(out, c.GetCn()+":"+c.GetDeviceId())
		}
		return strings.Join(out, " ")
	}
	f.smb("dock", "192.0.2.10", "ONE", "one.example.test")
	if got := leads(); got != "ONE:dock TWO:" {
		t.Errorf("with one laptop: %s", got)
	}
	f.clock.advance(5 * time.Hour)
	dns.names = map[string][]string{"two.example.test": {"192.0.2.10"}}
	f.smb("dock", "192.0.2.10", "TWO", "two.example.test")
	if got := leads(); got != "ONE: TWO:" {
		t.Errorf("with the other one a few hours later: %s", got)
	}
	// Nobody else comes for two weeks: it was handed on.
	f.clock.advance(15 * 24 * time.Hour)
	if got := leads(); got != "ONE: TWO:dock" {
		t.Errorf("two weeks later: %s", got)
	}
}

// If this server's DNS doesn't know the domain, no name leads anywhere, and the page has to say why.
func TestIntegrationDNSKnowsNoComputers(t *testing.T) {
	t.Parallel()
	dns := &madeUpDNS{asked: map[string]int{}, names: map[string][]string{}}
	var list []mockADComputer
	for i := range 12 {
		list = append(list, mockADComputer{guid: i + 1, rid: uint32(1101 + i), cn: fmt.Sprintf("PC-%02d", i), host: fmt.Sprintf("pc-%02d.example.test", i), os: "Windows 11 Pro", osVer: "10.0 (26100)"}) //nolint:gosec // test
	}
	ad := startPagedMockAD(t, "reader-secret", list)
	f := newFixture(t, keepsSecrets(t), localOutbound(t), func(c *Config) { c.addressesOf = dns.addressesOf })
	f.networks()
	call(t, f.as("acme-admin").directoryComputers().CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Secret:   "reader-secret",
		Settings: &apiv1.DirectoryComputerSourceSettings{Name: "Office AD", Servers: []string{ad.server}, Ca: ad.ca, ServiceAccount: "CN=computers,DC=example,DC=test"},
	})
	ad.readDue(t, f)
	none := func() bool {
		t.Helper()
		if err := f.srv.lookForComputers(t.Context()); err != nil {
			t.Fatal(err)
		}
		return call(t, f.as("acme-admin").directoryComputers().ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{}).GetDnsKnowsNone()
	}
	if !none() {
		t.Error("it doesn't say that DNS knows none of them")
	}
	dns.names["pc-03.example.test"] = []string{"192.0.2.3"}
	f.clock.advance(25 * time.Hour)
	if none() {
		t.Error("it says so though DNS knows one")
	}
	// Without an answer, nobody can say that, and it isn't asked for all of them.
	dns.down = true
	before := len(dns.asked)
	for _, n := range dns.asked {
		before += n
	}
	f.clock.advance(25 * time.Hour)
	if none() {
		t.Error("it says so though DNS doesn't answer")
	}
	after := len(dns.asked)
	for _, n := range dns.asked {
		after += n
	}
	if after-before != placesGiveUp {
		t.Errorf("a DNS server that doesn't answer was asked %d times", after-before)
	}
}
