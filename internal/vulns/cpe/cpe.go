// Package cpe reads the names that the NVD has for software and hardware (CPE 2.3), and
// compares versions the way that the makers of the software count them.
package cpe

import (
	"fmt"
	"slices"
	"strings"
)

// The two values that aren't text. In a Name, text that happens to be one of these has a
// backslash in front.
const (
	Any = "*" // anything, or not known
	NA  = "-" // there is none
)

// Name is a CPE name. Its values are in lower case and without the backslashes that a CPE has
// in front of punctuation.
type Name struct {
	// Part is a for an application, o for an operating system and h for hardware.
	Part                                                                      string
	Vendor, Product, Version, Update                                          string
	Edition, Language, SoftwareEdition, TargetSoftware, TargetHardware, Other string
}

const (
	prefix = "cpe:2.3:"
	// maxLength is far more than any name in the NVD has.
	maxLength = 1024
	// wildcard stands for an unquoted * within a longer value, such as 2.4.*.
	wildcard = '\x00'
)

func (n *Name) values() []*string {
	return []*string{&n.Part, &n.Vendor, &n.Product, &n.Version, &n.Update, &n.Edition, &n.Language,
		&n.SoftwareEdition, &n.TargetSoftware, &n.TargetHardware, &n.Other}
}

// Parse reads a CPE 2.3 name in its formatted form, which starts with "cpe:2.3:".
func Parse(s string) (Name, error) {
	bad := func(why string) (Name, error) {
		if len(s) > 200 {
			s = s[:200]
		}
		return Name{}, fmt.Errorf("cpe: %q %s", s, why)
	}
	if !strings.HasPrefix(s, prefix) || len(s) > maxLength {
		return bad("isn't a CPE 2.3 name")
	}
	var fields []string
	var field strings.Builder
	escaped := false
	for _, r := range s[len(prefix):] {
		switch {
		case r < ' ' || r == 0x7f || r == '\uFFFD':
			return bad("has something in it that's no text")
		case escaped:
			field.WriteString("\\" + string(r))
			escaped = false
		case r == '\\':
			escaped = true
		case r == ':':
			fields = append(fields, field.String())
			field.Reset()
		default:
			field.WriteRune(r)
		}
	}
	if escaped {
		return bad("ends in a backslash")
	}
	fields = append(fields, field.String())
	var n Name
	values := n.values()
	if len(fields) != len(values) {
		return bad(fmt.Sprintf("has %d fields, not %d", len(fields), len(values)))
	}
	for i, f := range fields {
		if f == "" {
			return bad("has an empty field")
		}
		*values[i] = plain(strings.ToLower(f))
	}
	if n.Part != "a" && n.Part != "o" && n.Part != "h" {
		return bad("is about something that's no software and no hardware")
	}
	if n.Vendor == Any || n.Vendor == NA || n.Product == Any || n.Product == NA {
		return bad("doesn't name a product")
	}
	// What comes back from String has to be a name too, and quoting makes it longer.
	if len(s) > maxLength/4 && len(n.String()) > maxLength {
		return bad("is too long once it's quoted")
	}
	return n, nil
}

// plain takes the backslashes out of a value.
func plain(s string) string {
	switch s {
	case Any, NA, `\*`, `\-`:
		return s
	}
	var b strings.Builder
	quoted := false
	for _, r := range s {
		switch {
		case quoted:
			b.WriteRune(r)
			quoted = false
		case r == '\\':
			quoted = true
		case r == '*':
			b.WriteRune(wildcard)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// String returns the formatted form, which Parse reads.
func (n Name) String() string {
	var b strings.Builder
	b.WriteString("cpe:2.3")
	for _, v := range n.values() {
		b.WriteByte(':')
		switch *v {
		case "":
			b.WriteString(Any)
			continue
		case Any, NA, `\*`, `\-`:
			b.WriteString(*v)
			continue
		}
		for _, r := range *v {
			switch {
			case r == wildcard:
				b.WriteByte('*')
				continue
			case r > 0x7e, r >= '0' && r <= '9', r >= 'a' && r <= 'z', r == '.', r == '-', r == '_':
			default:
				b.WriteByte('\\')
			}
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Product names a product without its version.
type Product struct{ Vendor, Name string }

// Key returns the product that the name is about.
func (n Name) Key() Product { return Product{n.Vendor, n.Product} }

// Pattern reports whether the name stands for several products, because its maker's name or its own
// has a wildcard in it. The NVD has a few of those, by mistake. No software is called that, so
// nothing matches them.
func (p Product) Pattern() bool { return strings.ContainsRune(p.Vendor+p.Name, wildcard) }

// HasVersion reports whether the name says which version it is.
func (n Name) HasVersion() bool { return n.Version != Any && n.Version != NA && n.Version != "" }

// same are products that the NVD has under several names, because their maker was bought or
// renamed, or because analysts didn't agree. The first one is what Panoptes calls it. Whoever adds
// one has to read its CVEs first: mpd_project:mpd isn't the Music Player Daemon, and
// caddy_project:caddy isn't a web server.
var same = [][]Product{
	{{"f5", "nginx"}, {"nginx", "nginx"}, {"f5", "nginx_open_source"}, {"igor_sysoev", "nginx"}},
	{{"microsoft", "internet_information_services"}, {"microsoft", "internet_information_server"}, {"microsoft", "iis"}},
	{{"openprinting", "cups"}, {"apple", "cups"}, {"cups", "cups"}, {"easy_software_products", "cups"}},
	{{"squid-cache", "squid"}, {"squid", "squid"}},
	{{"acme", "mini-httpd"}, {"acme", "mini_httpd"}},
	{{"acme", "thttpd"}, {"acme_labs", "thttpd"}},
	{{"readymedia_project", "readymedia"}, {"readymedia_project", "minidlna"}, {"minidlna_project", "minidlna"}},
	{{"dropbear_ssh_project", "dropbear_ssh"}, {"matt_johnston", "dropbear_ssh_server"}},
	{{"vsftpd_project", "vsftpd"}, {"beasts", "vsftpd"}},
	{{"proftpd", "proftpd"}, {"proftpd_project", "proftpd"}},
	{{"exim", "exim"}, {"university_of_cambridge", "exim"}},
	{{"eclipse", "jetty"}, {"mortbay", "jetty"}, {"mortbay_jetty", "jetty"}, {"jetty", "jetty"}, {"jetty", "jetty_http_server"}},
	{{"miniupnp_project", "miniupnpd"}, {"miniupnp.free", "miniupnpd"}},
	{{"pupnp_project", "pupnp"}, {"libupnp_project", "libupnp"}, {"portable_sdk_for_upnp_project", "portable_sdk_for_upnp"}},
	{{"oracle", "mysql"}, {"oracle", "mysql_server"}, {"mysql", "mysql"}, {"mysql", "mysql_server"}, {"sun", "mysql"}},
	{{"redis", "redis"}, {"redislabs", "redis"}, {"pivotal_software", "redis"}},
	{{"elastic", "elasticsearch"}, {"elasticsearch", "elasticsearch"}},
	{{"net-snmp", "net-snmp"}, {"net-snmp", "net_snmp"}, {"sourceforge", "net-snmp"}},
	{
		{"microsoft", "sql_server"}, {"microsoft", "sql_server_2000"}, {"microsoft", "sql_server_2005"}, {"microsoft", "sql_server_2008"},
		{"microsoft", "sql_server_2016"}, {"microsoft", "sql_server_2017"}, {"microsoft", "sql_server_2019"}, {"microsoft", "sql_server_2022"},
		{"microsoft", "sql_server_2025"},
	},
	{{"dovecot", "dovecot"}, {"open-xchange", "dovecot"}, {"timo_sirainen", "dovecot"}},
	{{"postfix", "postfix"}, {"wietse_venema", "postfix"}},
	{{"sendmail", "sendmail"}, {"eric_allman", "sendmail"}},
	{{"pureftpd", "pure-ftpd"}, {"pureftpd", "pureftpd"}},
	{{"cyrus", "imap"}, {"cyrusimap", "cyrus_imap"}, {"cmu", "cyrus_imap_server"}, {"carnegie_mellon_university", "cyrus_imap_server"}},
	{{"thekelleys", "dnsmasq"}, {"dnsmasq", "dnsmasq"}, {"the_kelleys", "dnsmasq"}},
	{{"nlnetlabs", "unbound"}, {"unbound", "unbound"}},
	{{"powerdns", "recursor"}, {"powerdns", "powerdns_recursor"}},
	{{"powerdns", "authoritative"}, {"powerdns", "authoritative_server"}, {"powerdns", "pdns"}},
	{{"nic", "knot_dns"}, {"knot-dns", "knot_dns"}},
	{{"embedthis", "goahead"}, {"embedthis", "goahead_web_server"}, {"goahead", "goahead_webserver"}, {"goahead_software", "goahead_webserver"}},
	{{"boa", "boa"}, {"boa", "boa_webserver"}},
	{{"litespeedtech", "litespeed_web_server"}, {"litespeed_technologies", "litespeed_web_server"}},
	{{"apache", "sshd"}, {"apache", "mina_sshd"}},
	{{"memcached", "memcached"}, {"memcachedb", "memcached"}},
	{{"elastic", "kibana"}, {"elasticsearch", "kibana"}},
	{{"busybox", "busybox"}, {"rob_landley", "busybox"}},
	{EXOS, {"extremenetworks", "extremexos"}},
	{ESXi, {"vmware", "vsphere_esxi"}},
	{ // All of them run the same. The NVD has one for each model, and says as well which machine it's for.
		{"cisco", "meraki_mx_firmware"}, {"cisco", "meraki_mx100_firmware"}, {"cisco", "meraki_mx105_firmware"}, {"cisco", "meraki_mx250_firmware"}, {"cisco", "meraki_mx400_firmware"},
		{"cisco", "meraki_mx450_firmware"}, {"cisco", "meraki_mx600_firmware"}, {"cisco", "meraki_mx64_firmware"}, {"cisco", "meraki_mx64w_firmware"}, {"cisco", "meraki_mx65_firmware"},
		{"cisco", "meraki_mx65w_firmware"}, {"cisco", "meraki_mx67_firmware"}, {"cisco", "meraki_mx67c_firmware"}, {"cisco", "meraki_mx67w_firmware"}, {"cisco", "meraki_mx68_firmware"},
		{"cisco", "meraki_mx68cw_firmware"}, {"cisco", "meraki_mx68w_firmware"}, {"cisco", "meraki_mx75_firmware"}, {"cisco", "meraki_mx84_firmware"}, {"cisco", "meraki_mx85_firmware"},
		{"cisco", "meraki_mx95_firmware"}, {"cisco", "meraki_vmx_firmware"}, {"cisco", "meraki_z3_firmware"}, {"cisco", "meraki_z3c_firmware"}, {"cisco", "meraki_z4_firmware"},
		{"cisco", "meraki_z4c_firmware"},
	},
	{{"polycom", "unified_communications_software"}, {"polycom", "united_communications_software"}},
	{
		{"axis", "axis_os"}, {"axis", "axis_os_2016"}, {"axis", "axis_os_2018"}, {"axis", "axis_os_2020"}, {"axis", "axis_os_2022"},
		{"axis", "axis_os_2024"},
	},
	{{"hpe", "integrated_lights-out_4_firmware"}, {"hp", "integrated_lights-out_4_firmware"}, {"hp", "integrated_lights-out_4"}},
	{{"hpe", "integrated_lights-out_5_firmware"}, {"hp", "integrated_lights-out_5_firmware"}, {"hp", "integrated_lights-out_5"}},
	{{"hpe", "integrated_lights-out_6_firmware"}, {"hp", "integrated_lights-out_6_firmware"}, {"hp", "integrated_lights-out_6"}},
	{{"dell", "idrac9_firmware"}, {"dell", "emc_idrac9_firmware"}, {"dell", "integrated_dell_remote_access_controller_9_firmware"}, {"dell", "idrac9"}},
}

// ofSystems are the products that the NVD has as an operating system, besides everything that's called "firmware".
var ofSystems = []Product{
	EXOS, ESXi,
	{"adtran", "sdg_smartos"}, {"arubanetworks", "arubaos"}, {"hp", "instantos"}, {"hpe", "arubaos-cx"}, {"hpe", "arubaos-switch"}, {"fortinet", "fortios"},
	{"hp", "futuresmart_3"}, {"hp", "futuresmart_4"}, {"hp", "futuresmart_5"},
	{"mikrotik", "routeros"}, //nolint:misspell // its name
	{"sonicwall", "sonicos"}, {"watchguard", "fireware"}, {"paloaltonetworks", "pan-os"},
	{"juniper", "junos"}, {"juniper", "junos_os_evolved"}, {"arista", "eos"},
	{"synology", "diskstation_manager"}, {"synology", "router_manager"}, {"synology", "beestation_os"},
	{"qnap", "qts"}, {"qnap", "quts_hero"}, {"qnap", "qutscloud"}, {"qnap", "qurouter"},
	{"netapp", "clustered_data_ontap"}, {"dell", "powerstoreos"}, {"dell", "powerscale_onefs"}, {"dell", "data_domain_operating_system"},
	{"ixsystems", "truenas_scale"}, {"ui", "unifi_os_gateway"}, {"ui", "unifi_os_console"},
	{"extremenetworks", "iq_engine"}, {"polycom", "unified_communications_software"}, {"axis", "axis_os"},
	// In some records, these don't end in "firmware".
	{"dell", "idrac9_firmware"}, {"hpe", "integrated_lights-out_4_firmware"}, {"hpe", "integrated_lights-out_5_firmware"}, {"hpe", "integrated_lights-out_6_firmware"},
	{"hpe", "integrated_lights-out_7_firmware"},
}

// Part returns what the NVD has a product as: o for an operating system, and a for everything else.
func (p Product) Part() string {
	if strings.HasSuffix(p.Name, "_firmware") || slices.Contains(ofSystems, p.Canonical()) {
		return "o"
	}
	return "a"
}

var aliases = func() map[Product][]Product {
	m := map[Product][]Product{}
	for _, group := range same {
		for _, p := range group {
			m[p] = group
		}
	}
	return m
}()

// Canonical returns the one name for a product that has several.
func (p Product) Canonical() Product {
	if group := aliases[p]; group != nil {
		return group[0]
	}
	return p
}

// Aliases returns every name of a product, this one included.
func (p Product) Aliases() []Product {
	if group := aliases[p]; group != nil {
		return group
	}
	return []Product{p}
}
