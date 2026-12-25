package classify

import (
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

func TestVirtualMachines(t *testing.T) {
	t.Parallel()
	windows := SNMP{Description: "Hardware: Intel64 Family 6 Model 1 Stepping 1 AT/AT COMPATIBLE - Software: Windows Version 6.3 (Build 12345 Multiprocessor Free)"}
	page := func(port int, title string) []Service { return []Service{{Port: port, Protocol: "http", Title: title}} }
	for name, tc := range map[string]struct {
		of   Evidence
		want string // ? is probably one, and ~ is one, but only probably on that
	}{
		"nothing speaks for it":                {Evidence{SNMP: windows}, ""},
		"only its address":                     {Evidence{Guests: []string{"vmware"}}, "vmware?"},
		"an address that several give":         {Evidence{Guests: []string{"other"}}, "other?"},
		"addresses of Hyper-V and another":     {Evidence{Guests: []string{"vmware", "hyper-v"}}, ""},
		"the same the other way round":         {Evidence{Guests: []string{"hyper-v", "proxmox"}}, ""},
		"addresses of two hypervisors":         {Evidence{Guests: []string{"vmware", "proxmox"}}, ""},
		"its address and its network card":     {Evidence{Guests: []string{"vmware"}, SNMP: windows, Interfaces: []string{"vmxnet3 Ethernet Adapter"}}, "vmware"},
		"only its network card":                {Evidence{SNMP: windows, Interfaces: []string{"Microsoft Hyper-V Network Adapter #2"}}, "hyper-v"},
		"the host's own network card":          {Evidence{SNMP: windows, Interfaces: []string{"Hyper-V Virtual Ethernet Adapter", "Intel(R) I210 Gigabit Network Connection"}}, ""},
		"a network card that several have":     {Evidence{Guests: []string{"proxmox"}, SNMP: windows, Interfaces: []string{"Red Hat VirtIO Ethernet Adapter"}}, "proxmox~"},
		"nobody knows on what, but it is one":  {Evidence{SNMP: windows, Interfaces: []string{"Red Hat VirtIO Ethernet Adapter"}}, "other"},
		"only its kernel":                      {Evidence{SNMP: SNMP{Description: "Linux attic 5.15.0-1034-kvm #39-Ubuntu SMP x86_64"}}, "other?"},
		"its kernel and its address":           {Evidence{Guests: []string{"nutanix"}, SNMP: SNMP{Description: "Linux attic 6.1.0-18-cloud-amd64 #1 SMP x86_64"}}, "nutanix~"},
		"a virtual router":                     {Evidence{Guests: []string{"vmware"}, SNMP: SNMP{Description: "RouterOS CHR"}}, "vmware~"},
		"a Mac":                                {Evidence{MDNS: []MDNS{{Service: "_device-info._tcp", Text: map[string]string{"model": "VMware7,1"}}}}, "vmware"},
		"ESXi, polled":                         {Evidence{Guests: []string{"vmware"}, SNMP: SNMP{Description: "VMware ESXi 7.0.3 build-12345678 VMware, Inc. x86_64"}}, ""},
		"ESXi, by its page":                    {Evidence{Guests: []string{"vmware"}, Services: page(443, `" + ID_EESX_Welcome + "`)}, ""},
		"ESXi, by what its switch heard":       {Evidence{Guests: []string{"vmware"}, Neighbors: []Neighbor{{Description: "VMware ESX Releasebuild-12345678"}}}, ""},
		"Proxmox VE":                           {Evidence{Guests: []string{"proxmox"}, Services: page(8006, "pve - Proxmox Virtual Environment")}, ""},
		"Proxmox' backups in a machine of its": {Evidence{Guests: []string{"proxmox"}, Services: page(8007, "Proxmox Backup Server")}, "proxmox?"},
		"one that runs ESXi, says a user":      {Evidence{Guests: []string{"vmware"}, Chosen: map[string]string{OS: "esxi"}}, ""},
		"ESXi's page, passed on":               {Evidence{Guests: []string{"vmware"}, Services: []Service{{Port: 443, Protocol: "http", Title: "VMware ESXi", Server: "nginx/1.24.0"}}}, "vmware?"},
		"a page about Proxmox VE elsewhere":    {Evidence{Guests: []string{"proxmox"}, Services: page(3001, "Proxmox Virtual Environment is up")}, "proxmox?"},
		"ESXi's page, and only guests' cards":  {Evidence{Guests: []string{"vmware"}, SNMP: windows, Interfaces: []string{"vmxnet3 Ethernet Adapter"}, Services: page(443, "VMware ESXi")}, "vmware"},
		"a server that runs Hyper-V":           {Evidence{Guests: []string{"hyper-v"}, SNMP: windows, Interfaces: []string{"Hyper-V Virtual Ethernet Adapter #2", "Hyper-V Virtual Switch Extension Adapter"}}, ""},
		"Hyper-V inside of Hyper-V":            {Evidence{Guests: []string{"hyper-v"}, SNMP: windows, Interfaces: []string{"Hyper-V Virtual Ethernet Adapter", "Microsoft Hyper-V Network Adapter"}}, "hyper-v"},
		"a container's kernel is its host's":   {Evidence{Guests: []string{"other"}, SNMP: SNMP{Description: "Linux attic 6.1.0-18-cloud-amd64 #1 SMP x86_64"}}, "other?"},
		"the same on Proxmox":                  {Evidence{Guests: []string{"proxmox"}, SNMP: SNMP{Description: "Linux attic 6.1.0-18-cloud-amd64 #1 SMP x86_64"}}, "proxmox?"},
		"one that has moved":                   {Evidence{Guests: []string{"proxmox"}, SNMP: windows, Interfaces: []string{"vmxnet3 Ethernet Adapter"}}, "vmware"},
		"a Mac in Parallels":                   {Evidence{MDNS: []MDNS{{Service: "_device-info._tcp", Text: map[string]string{"model": "Parallels18,1"}}}}, "parallels"},
		"a server that's called VirtualMac":    {Evidence{MDNS: []MDNS{{Service: "_device-info._tcp", Text: map[string]string{"model": "VirtualMac"}}}}, ""},
		"none, says a user":                    {Evidence{Guests: []string{"vmware"}, Chosen: map[string]string{Virtual: NotVirtual}}, "no"},
		"one, says a user":                     {Evidence{Chosen: map[string]string{Virtual: "xen"}}, "xen"},
		"a user knows better on what":          {Evidence{Guests: []string{"other"}, Chosen: map[string]string{Virtual: "kvm"}}, "kvm"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := ""
			d := Default().Classify(tc.of)
			if f := d.Fact(Virtual); f != nil {
				if got = f.Value; f.Probably {
					got += "?"
				}
				if f.Version == HypervisorProbably {
					got += "~"
				}
				if f.Clue != ClueUser && len(f.Reasons) == 0 {
					t.Error("it has no reasons")
				}
			}
			if got != tc.want {
				t.Errorf("it's %q, want %q", got, tc.want)
			}
		})
	}
}

// It's no type, so it changes none.
func TestAVirtualFirewallIsAFirewall(t *testing.T) {
	t.Parallel()
	e := Evidence{Services: []Service{{Port: 443, Title: "pfSense - Login"}}}
	plain := Default().Classify(e)
	e.Guests = []string{"proxmox"}
	d := Default().Classify(e)
	if d.Type != "firewall" || d.Type != plain.Type || d.Confidence != plain.Confidence || d.Fact(Virtual) == nil {
		t.Errorf("it's a %q (%v), and %+v", d.Type, d.Confidence, d.Fact(Virtual))
	}
}

func TestHypervisors(t *testing.T) {
	t.Parallel()
	for _, v := range append(Hypervisors(), OtherHypervisor, NotVirtual) {
		if got, ok := ParseChoice(Virtual, v); !ok || got != v {
			t.Errorf("a user can't say %q", v)
		}
	}
	for _, v := range []string{"", "VMware", "toaster"} {
		if _, ok := ParseChoice(Virtual, v); ok {
			t.Errorf("a user can say %q", v)
		}
	}
	if HypervisorName("hyper-v") != "Hyper-V" || HypervisorName(OtherHypervisor) != "" || !slices.IsSorted(Hypervisors()) {
		t.Error("the names are wrong")
	}
	for bad, why := range map[string]string{
		`if: {guest: "*"}, says: {virtual: toaster}`:                            "no hypervisor",
		`if: {guest: toaster}, says: {virtual: $virtual}`:                       "has guests",
		`if: {guest: "no"}, says: {virtual: $virtual}`:                          "has guests",
		`if: {guest: "*"}, unless: {guest: toaster}, says: {virtual: $virtual}`: "has guests",
	} {
		rule := `- {id: x, strength: certain, why: x, ` + bad + `, yes: [{guest: vmware}]}`
		if _, err := Load(fstest.MapFS{"r/a.yaml": {Data: []byte(rule)}}, "r"); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("a rule can say %s, or it's refused for something else: %v", bad, err)
		}
	}
}
