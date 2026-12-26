package classify

import (
	"strings"

	"github.com/melonsmasher/panoptes/internal/oui"
)

// Example is a device in a file: an example of a rule, or one to measure the rules with.
type Example struct {
	// What is a word about it for people, and Type what it is.
	What string `yaml:"what"`
	Type string `yaml:"type"`

	Vendor     string `yaml:"vendor"`
	Randomized bool   `yaml:"randomized"`
	Guest      string `yaml:"guest"` // the hypervisor that gives its guests an address like that
	Given      string `yaml:"given"`
	DHCP       struct {
		Name    string `yaml:"name"`
		Class   string `yaml:"class"`
		Options string `yaml:"options"`
	} `yaml:"dhcp"`
	DHCPv6 struct {
		Enterprise string `yaml:"enterprise"`
		Class      string `yaml:"class"`
		Options    string `yaml:"options"`
	} `yaml:"dhcpv6"`
	NetBIOS struct {
		Name      string `yaml:"name"`
		Workgroup string `yaml:"workgroup"`
	} `yaml:"netbios"`
	MDNS []struct {
		Service string            `yaml:"service"`
		Name    string            `yaml:"name"`
		Port    int               `yaml:"port"`
		Text    map[string]string `yaml:"txt"`
	} `yaml:"mdns"`
	UPnP []struct {
		Type         string `yaml:"type"`
		Server       string `yaml:"server"`
		Manufacturer string `yaml:"manufacturer"`
		Model        string `yaml:"model"`
	} `yaml:"upnp"`
	Services []struct {
		Port        int      `yaml:"port"`
		UDP         bool     `yaml:"udp"`
		Protocol    string   `yaml:"protocol"`
		Product     string   `yaml:"product"`
		OS          string   `yaml:"os"`
		App         string   `yaml:"app"`
		Version     string   `yaml:"version"`
		Title       string   `yaml:"title"`
		Server      string   `yaml:"server"`
		Cert        string   `yaml:"cert"`
		Issuer      string   `yaml:"issuer"`
		Text        string   `yaml:"data"`
		Hassh       string   `yaml:"hassh"`
		KeyType     string   `yaml:"key_type"`
		Kex         []string `yaml:"kex"`
		HostKeys    []string `yaml:"host_keys"`
		Ciphers     []string `yaml:"ciphers"`
		MACs        []string `yaml:"macs"`
		SMBVersions []string `yaml:"smb_versions"`
		SMBSigning  string   `yaml:"smb_signing"`
	} `yaml:"services"`
	Answers []struct {
		Rule     string `yaml:"rule"`
		Version  string `yaml:"version"`
		Maker    string `yaml:"maker"`
		Model    string `yaml:"model"`
		Firmware string `yaml:"firmware"`
		Proxied  bool   `yaml:"proxied"`
	} `yaml:"answers"`
	LLDP struct {
		Capabilities []string `yaml:"capabilities"`
		Name         string   `yaml:"name"`
		Description  string   `yaml:"description"`
	} `yaml:"lldp"`
	MED struct {
		Class    int    `yaml:"class"`
		Maker    string `yaml:"maker"`
		Model    string `yaml:"model"`
		Firmware string `yaml:"firmware"`
		Serial   string `yaml:"serial"`
		Asset    string `yaml:"asset"`
	} `yaml:"med"`
	SNMP struct {
		Name        string `yaml:"name"`
		OID         string `yaml:"oid"`
		Description string `yaml:"description"`
		Interfaces  list   `yaml:"interfaces"`
	} `yaml:"snmp"`
	Units []struct {
		Model    string `yaml:"model"`
		Software string `yaml:"software"`
	} `yaml:"units"`
	AnswersAs string `yaml:"answers_as"`
	// Acts can have what rules know as does, and proxy_arp, which nobody passes on yet: others can
	// make it look as if a device did that.
	Acts list `yaml:"acts"`
}

// Evidence returns what the device shows.
func (x *Example) Evidence() Evidence {
	e := Evidence{
		Randomized: x.Randomized, Given: x.Given, AnswersAs: x.AnswersAs,
		SNMP: SNMP{Name: x.SNMP.Name, Description: x.SNMP.Description, ObjectID: x.SNMP.OID}, Interfaces: x.SNMP.Interfaces,
		Forwards: x.Acts.has("forwards"), Routes: x.Acts.has("routes"), Radios: x.Acts.has("radios"), Ports: x.Acts.has("ports"), Gateway: x.Acts.has("gateway"),
	}
	if x.DHCP.Class != "" || x.DHCP.Options != "" {
		e.DHCP = []DHCP{{Class: x.DHCP.Class, Options: x.DHCP.Options}}
	}
	if x.DHCPv6.Enterprise != "" || x.DHCPv6.Class != "" || x.DHCPv6.Options != "" {
		e.DHCPv6 = []DHCPv6{{Enterprise: x.DHCPv6.Enterprise, Class: x.DHCPv6.Class, Options: x.DHCPv6.Options}}
	}
	if x.Guest != "" {
		e.Guests = []string{x.Guest}
	}
	if x.Vendor != "" {
		e.Vendors = []string{oui.Clean(x.Vendor)} // as ingest stores it
	}
	for _, n := range []string{x.DHCP.Name, x.NetBIOS.Name, x.SNMP.Name} {
		if n != "" {
			e.Names = append(e.Names, n)
		}
	}
	for _, m := range x.MDNS {
		text := map[string]string{}
		for k, v := range m.Text {
			text[strings.ToLower(k)] = v
		}
		e.MDNS = append(e.MDNS, MDNS{Service: m.Service, Name: m.Name, Text: text})
	}
	for _, u := range x.UPnP {
		e.UPnP = append(e.UPnP, UPnP{Type: u.Type, Server: u.Server, Manufacturer: u.Manufacturer, Model: u.Model})
	}
	for _, s := range x.Services {
		e.Services = append(e.Services, Service{
			Port: s.Port, UDP: s.UDP, Protocol: s.Protocol, Product: s.Product, OS: s.OS, App: s.App, Version: s.Version, Title: s.Title, Server: s.Server, Cert: s.Cert, Issuer: s.Issuer, Text: s.Text,
			Hassh: s.Hassh, KeyType: s.KeyType, Kex: s.Kex, HostKeys: s.HostKeys, Ciphers: s.Ciphers, MACs: s.MACs, SMBVersions: s.SMBVersions, SMBSigning: s.SMBSigning,
		})
	}
	for _, a := range x.Answers {
		e.Answers = append(e.Answers, Answer{Rule: a.Rule, Version: a.Version, Maker: a.Maker, Model: a.Model, Firmware: a.Firmware, Proxied: a.Proxied})
	}
	if x.LLDP.Name != "" || x.LLDP.Description != "" || len(x.LLDP.Capabilities) > 0 {
		e.Neighbors = []Neighbor{{Name: x.LLDP.Name, Description: x.LLDP.Description, Capabilities: x.LLDP.Capabilities}}
	}
	if m := x.MED; m.Class != 0 || m.Maker+m.Model+m.Firmware+m.Serial+m.Asset != "" {
		e.MED = []MED{{Class: m.Class, Maker: m.Maker, Model: m.Model, Firmware: m.Firmware, Serial: m.Serial, Asset: m.Asset}}
	}
	for _, u := range x.Units {
		e.Units = append(e.Units, Unit{Model: u.Model, Software: u.Software})
	}
	return e
}
