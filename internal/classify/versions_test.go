package classify

import (
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func TestSystemVersions(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		e    Evidence
		want string
	}{
		"Apple TV over AirPlay and companion-link": {
			Evidence{MDNS: []MDNS{
				{Service: "_companion-link._tcp", Name: "Den", Text: map[string]string{"rpmd": "AppleTV0,1"}},
				{Service: "_airplay._tcp", Name: "Den", Text: map[string]string{"model": "AppleTV0,1", "osvers": "98.7.6"}},
			}},
			"Apple, AppleTV0,1, -, tvos 98.7.6",
		},
		"Apple TV over RAOP only stays probably": {
			Evidence{MDNS: []MDNS{
				{Service: "_raop._tcp", Name: "Den", Text: map[string]string{"am": "AppleTV0,2", "ov": "98.7"}},
			}},
			"Apple?, AppleTV0,2?, -, tvos? 98.7",
		},
		"Mac over AirPlay with osvers": {
			Evidence{MDNS: []MDNS{
				{Service: "_airplay._tcp", Name: "Desk", Text: map[string]string{"model": "Mac10,1", "osvers": "98.7"}},
			}},
			"Apple, Mac10,1, -, macos 98.7",
		},
		"Mac over RAOP with ov": {
			Evidence{MDNS: []MDNS{
				{Service: "_raop._tcp", Name: "Desk", Text: map[string]string{"am": "MacBookPro0,1", "ov": "98.7"}},
			}},
			"Apple, MacBookPro0,1, -, macos 98.7",
		},
		"Mac with major-only osvers keeps no version": {
			Evidence{MDNS: []MDNS{
				{Service: "_airplay._tcp", Name: "Desk", Text: map[string]string{"model": "Mac10,1", "osvers": "98"}},
			}},
			"Apple, Mac10,1, -, macos",
		},
		"HomePod over companion-link and AirPlay": {
			Evidence{MDNS: []MDNS{
				{Service: "_companion-link._tcp", Name: "Kitchen", Text: map[string]string{"rpmd": "AudioAccessory0,1"}},
				{Service: "_airplay._tcp", Name: "Kitchen", Text: map[string]string{"model": "AudioAccessory0,1", "osvers": "98.7"}},
			}},
			"Apple, AudioAccessory0,1, -, apple 98.7",
		},
		"Apple adapter with AirPlay TV osvers stays probably": {
			Evidence{
				Vendors: []string{"Apple"},
				MDNS:    []MDNS{{Service: "_airplay._tcp", Name: "Box", Text: map[string]string{"model": "AppleTV0,2", "osvers": "98.7"}}},
			},
			"Apple?, AppleTV0,2?, -, tvos? 98.7",
		},
		"Debian 12 by SSH banner": {
			Evidence{Services: []Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Debian", Text: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u99\nKey type: ssh-ed25519"}}},
			"-, -, -, debian? 12",
		},
		"Debian 13 by SSH banner": {
			Evidence{Services: []Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Debian", Text: "SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u99"}}},
			"-, -, -, debian? 13",
		},
		"Debian without +debNu keeps no version": {
			Evidence{Services: []Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Debian", Text: "SSH-2.0-OpenSSH_10.0p2 Debian-7"}}},
			"-, -, -, debian?",
		},
		"Raspbian 12 by SSH banner": {
			Evidence{Services: []Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Raspbian", Text: "SSH-2.0-OpenSSH_9.2p1 Raspbian-2+deb12u99"}}},
			"-, -, -, raspbian? 12",
		},
		"Ubuntu 24.04 by SSH banner": {
			Evidence{Services: []Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Ubuntu", Text: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.99"}}},
			"-, -, -, ubuntu? 24.04",
		},
		"Ubuntu 22.04 by SSH banner": {
			Evidence{Services: []Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Ubuntu", Text: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.99"}}},
			"-, -, -, ubuntu? 22.04",
		},
		"Ubuntu 26.04 by SSH banner": {
			Evidence{Services: []Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Ubuntu", Text: "SSH-2.0-OpenSSH_10.2p1 Ubuntu-2ubuntu3.99"}}},
			"-, -, -, ubuntu? 26.04",
		},
		"gateway with Debian SSH keeps UniFi": {
			Evidence{
				Gateway:  true,
				SNMP:     SNMP{Description: "Ubiquiti UniFi UDM-Example 1.2.3 Linux 4.19.0 al000"},
				Services: []Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Debian", Text: "SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u99"}},
			},
			"Ubiquiti, UDM-Example?, 1.2.3, unifi 1.2.3 on linux 4.19.0",
		},
		"AOS-CX strips platform letters from OS version only": {
			Evidence{SNMP: SNMP{Description: "Aruba JL000A 8325 GL.10.98.7654"}},
			"Aruba, 8325?, GL.10.98.7654, arubaos-cx 10.98.7654",
		},
		"AOS-Switch keeps platform letters": {
			Evidence{SNMP: SNMP{Description: "Aruba JL000A 2930F-48G-PoE+-4SFP+ Switch, revision WC.98.76.0005, ROM WC.98.01.0006"}},
			"Aruba, 2930F-48G-PoE+-4SFP+?, WC.98.76.0005, aos-switch WC.98.76.0005",
		},
		"EdgeOS strips v and build timestamp, keeps hotfix": {
			Evidence{SNMP: SNMP{Description: "EdgeOS v1.2.3-hotfix.9.0123456.200105.1000"}},
			"Ubiquiti, -, v1.2.3-hotfix.9.0123456.200105.1000, edgeos 1.2.3-hotfix.9",
		},
		"EdgeOS without hotfix": {
			Evidence{SNMP: SNMP{Description: "EdgeOS v1.2.3.0123456.200105.1000"}},
			"Ubiquiti, -, v1.2.3.0123456.200105.1000, edgeos 1.2.3",
		},
		"Comware keeps Release+Patch code": {
			Evidence{SNMP: SNMP{Description: "HPE Comware Platform Software, Software Version 9.8.765, Release 4321P09"}},
			"-, -, 9.8.765, comware 9.8.765-R4321P09",
		},
		"Comware with hardware suffix after Release": {
			Evidence{SNMP: SNMP{Description: "HPE Comware Platform Software, Software Version 9.8.765, Release 4321P09 HPE FF 0000-48G-4XG-2QSFP+ Switch"}},
			"-, -, 9.8.765, comware 9.8.765-R4321P09",
		},
		"FreeBSD with patch level strips -RELEASE": {
			Evidence{SNMP: SNMP{Description: "FreeBSD fw01 13.2-RELEASE-p9 amd64"}},
			"-, -, -, freebsd 13.2-p9",
		},
		"pfSense with patch level on FreeBSD": {
			Evidence{SNMP: SNMP{Description: "pfSense fw.example.org 2.7.2-RELEASE-p9 FreeBSD 14.0-RELEASE-p9 amd64"}},
			"-, -, 2.7.2-RELEASE-p9, pfsense 2.7.2-p9 on freebsd 14.0-p9",
		},
		"Windows by SNMP build without SMB or RDP": {
			Evidence{SNMP: SNMP{Description: "Hardware: Intel64 Family 6 Model 1 Stepping 1 AT/AT COMPATIBLE - Software: Windows Version 6.3 (Build 17763 Multiprocessor Free)"}},
			"-, -, -, windows 10 1809 or Server 2019",
		},
		"RouterOS version from ENTITY-MIB chassis unit": {
			Evidence{
				SNMP:  SNMP{Description: "RouterOS CRS000-24G-2S+", ObjectID: "1.3.6.1.4.1.14988.1"},
				Units: []Unit{{Model: "CRS000-24G-2S+", Software: "7.98.7"}},
			},
			"MikroTik, CRS000-24G-2S+, 7.98.7, routeros 7.98.7", //nolint:misspell // its name
		},
		"unpolled UniFi switch over LLDP": {
			Evidence{Neighbors: []Neighbor{{Description: "USW-Example-24-PoE, 1.2.3.4, Linux 3.9.8", Capabilities: []string{"bridge"}}}},
			"Ubiquiti, USW-Example-24-PoE?, 1.2.3.4, unifi 1.2.3.4 on linux 3.9.8",
		},
		"unpolled ExtremeXOS switch over LLDP with patch": {
			Evidence{Neighbors: []Neighbor{{Description: "ExtremeXOS (X000-48t) version 30.9.8.7 30.9.8.7-patch1-2 by release-manager on Sun Jan 5 10:00:00 EST 2020", Capabilities: []string{"bridge"}}}},
			"Extreme Networks, X000-48t?, 30.9.8.7, exos 30.9.8.7-patch1-2",
		},
		"unpolled MikroTik RouterOS over LLDP": {
			Evidence{Neighbors: []Neighbor{{Description: "MikroTik RouterOS 7.98.7 (stable) CRS000-24G-2S+", Capabilities: []string{"bridge", "router"}}}},
			"MikroTik, -, 7.98.7, routeros 7.98.7", //nolint:misspell // its name
		},
		"Proxmox VE version from page": {
			Evidence{Services: []Service{
				{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Debian", Text: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u99"},
				{Port: 8006, Protocol: "http", Title: "pve - Proxmox Virtual Environment", App: "proxmox-ve", Version: "9.8.7"},
			}},
			"-, -, -, proxmox? 9.8.7 on debian 12",
		},
		"yielding SSH banner does not promote version onto user-chosen OS": {
			Evidence{
				Chosen: map[string]string{OS: "debian"},
				Services: []Service{
					{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Debian", Text: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u99"},
				},
			},
			"-, -, -, debian",
		},
		"Rocky Linux over LLDP takes kernel version, not distro release": {
			Evidence{Neighbors: []Neighbor{{Description: "Rocky Linux 9.8 (Example) Linux 5.98.7-100.el9.x86_64 #1 SMP x86_64", Capabilities: []string{"station_only"}}}},
			"-, -, -, linux 5.98.7-100.el9.x86_64",
		},
		"Ubuntu over LLDP separates the series from the kernel": {
			Evidence{Neighbors: []Neighbor{{Description: "Ubuntu 20.04.99 LTS Linux 5.98.7-101-generic #111~20.04.1-Ubuntu SMP x86_64", Capabilities: []string{"station_only"}}}},
			"-, -, -, ubuntu 20.04 on linux 5.98.7-101-generic",
		},
		"Alpine over LLDP does not take distro release as kernel version": {
			Evidence{Neighbors: []Neighbor{{Description: "Alpine Linux v3.98 Linux 6.98.7-0-virt #1-Alpine SMP x86_64", Capabilities: []string{"station_only"}}}},
			"-, -, -, -",
		},
		"Cumulus over LLDP does not take distro version as kernel version": {
			Evidence{Neighbors: []Neighbor{{Description: "Cumulus Linux version 4.98.7 running on Example Switch", Capabilities: []string{"bridge", "router"}}}},
			"-, -, -, -",
		},
		"disagreeing container ports drop Debian SSH version on plain Linux": {
			Evidence{Services: []Service{
				{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Debian", Text: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u99"},
				{Port: 80, Protocol: "http", OS: "Alpine Linux"},
			}},
			"-, -, -, linux?",
		},
		"SNMP version beats stale patched version from LLDP neighbor": {
			Evidence{
				SNMP:      SNMP{Description: "ExtremeXOS (X000-48t) version 31.9.8.7 31.9.8.7 by release-manager on Sun Jan 5 10:00:00 EST 2020"},
				Neighbors: []Neighbor{{Description: "ExtremeXOS (X000-48t) version 30.9.8.7 30.9.8.7-patch1-2 by release-manager on Sun Jan 5 10:00:00 EST 2020", Capabilities: []string{"bridge"}}},
			},
			"Extreme Networks, X000-48t?, 31.9.8.7, exos 31.9.8.7",
		},
		"Proxmox behind headerless proxy on 443 does not override Ubuntu": {
			Evidence{Services: []Service{
				{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Ubuntu", Text: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.99"},
				{Port: 443, Protocol: "http", Title: "pve - Proxmox Virtual Environment", App: "proxmox-ve", Version: "9.8.7"},
			}},
			"-, -, -, ubuntu? 24.04",
		},
		"non-Ubiquiti LLDP with E7 does not claim Ubiquiti or UniFi": {
			Evidence{Neighbors: []Neighbor{{Description: "Dell Latitude E7450, A28", Capabilities: []string{"station_only"}}}},
			"-, -, -, -",
		},
		"Calix E7 over LLDP without Ubiquiti vendor does not claim UniFi": {
			Evidence{Neighbors: []Neighbor{{Description: "Calix E7-2, 3.9.8.7", Capabilities: []string{"bridge"}}}},
			"-, -, -, -",
		},
		"RouterOS CHR over LLDP has no MikroTik maker": {
			Evidence{Neighbors: []Neighbor{{Description: "MikroTik RouterOS 7.98.7 (stable) CHR", Capabilities: []string{"bridge", "router"}}}},
			"-, -, 7.98.7, routeros 7.98.7", //nolint:misspell // its name
		},
		"RouterOS x86 over LLDP has no MikroTik maker": {
			Evidence{Neighbors: []Neighbor{{Description: "MikroTik RouterOS 7.98.7 (stable) x86", Capabilities: []string{"bridge", "router"}}}},
			"-, -, 7.98.7, routeros 7.98.7", //nolint:misspell // its name
		},
		"IOS XE rejects pre-16 parenthesized IOS version": {
			Evidence{SNMP: SNMP{Description: "Cisco IOS Software, ISR Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 15.9(8)S7b, RELEASE SOFTWARE (fc1)"}},
			"Cisco, -, 15.9(8)S7b, ios-xe",
		},
		"IOS XE accepts dotted release version": {
			Evidence{SNMP: SNMP{Description: "Cisco IOS Software [Gibraltar], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 16.98.7, RELEASE SOFTWARE (fc5)"}},
			"Cisco, -, 16.98.7, ios-xe 16.98.7",
		},
		"Comware without Release code leaves OS version empty": {
			Evidence{SNMP: SNMP{Description: "HPE Comware Platform Software, Software Version 9.8.765, ESS 4321"}},
			"-, -, 9.8.765, comware",
		},
		"mixed stack units with spaces in software suppress OS version": {
			Evidence{
				SNMP: SNMP{Description: "HPE Comware Platform Software, Software Version 9.8.765, Release 4321P02"},
				Units: []Unit{
					{Model: "FF-0000", Software: "9.8.765 Release 4321P02"},
					{Model: "FF-0000", Software: "9.8.765 Release 4321P05"},
				},
			},
			"-, FF-0000, 9.8.765, comware",
		},
		"two disagreeing Ubuntu SSH banners leave version empty": {
			Evidence{Services: []Service{
				{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Ubuntu", Text: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.99"},
				{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Ubuntu", Text: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.99"},
			}},
			"-, -, -, ubuntu?",
		},
		"yielding Debian SSH banner does not put version under certain Cumulus": {
			Evidence{
				SNMP:     SNMP{Description: "Cumulus Linux 3.9.8 (Linux Kernel 4.1.0-1+cl3.9.8u1)"},
				Services: []Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Debian", Text: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb11u99"}},
			},
			"-, -, 3.9.8, cumulus 3.9.8 on debian",
		},
		"EdgeOS four-part version strips build stamp": {
			Evidence{SNMP: SNMP{Description: "EdgeOS v1.2.3.4.0123456.200105.1000"}},
			"Ubiquiti, -, v1.2.3.4.0123456.200105.1000, edgeos 1.2.3.4",
		},
		"EdgeOS short four-digit build stamp strips build stamp": {
			Evidence{SNMP: SNMP{Description: "EdgeOS v4.9.8.4321.200105.1000"}},
			"Ubiquiti, -, v4.9.8.4321.200105.1000, edgeos 4.9.8",
		},
		"Proxmox with Debian SSH and Alpine container does not put Debian release on Linux": {
			Evidence{Services: []Service{
				{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Debian", Text: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u99"},
				{Port: 80, Protocol: "http", OS: "Alpine Linux"},
				{Port: 8006, Protocol: "http", Title: "pve - Proxmox Virtual Environment", App: "proxmox-ve", Version: "9.8.7"},
			}},
			"-, -, -, proxmox? 9.8.7",
		},
		"TrueNAS SCALE with Debian SSH and Alpine container does not put Debian release on Linux": {
			Evidence{Services: []Service{
				{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Debian", Text: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u99"},
				{Port: 80, Protocol: "http", OS: "Alpine Linux"},
				{Port: 443, Protocol: "http", Title: "TrueNAS SCALE"},
			}},
			"-, -, -, truenas-scale?",
		},
		"older EXOS v-build patch level over SNMP": {
			Evidence{SNMP: SNMP{Description: "ExtremeXOS (X000-24x(10G4X)) version 15.9.8.7 v1598b7-patch1-9 by release-manager on Sun Jan 5 10:00:00 EST 2020"}},
			"Extreme Networks, X000-24x(10G4X)?, 15.9.8.7, exos 15.9.8.7-patch1-9",
		},
		"older EXOS v-build patch level over LLDP": {
			Evidence{Neighbors: []Neighbor{{Description: "ExtremeXOS (X000-24x(10G4X)) version 15.9.8.7 v1598b7-patch1-9 by release-manager on Sun Jan 5 10:00:00 EST 2020", Capabilities: []string{"bridge"}}}},
			"Extreme Networks, X000-24x(10G4X)?, 15.9.8.7, exos 15.9.8.7-patch1-9",
		},
		"Proxmox two-part truncated version stays empty": {
			Evidence{Services: []Service{
				{Port: 8006, Protocol: "http", Title: "pve - Proxmox Virtual Environment", App: "proxmox-ve", Version: "7.4"},
			}},
			"-, -, -, proxmox?",
		},
		"RouterOS CHR over LLDP with build date has version and no MikroTik maker": {
			Evidence{Neighbors: []Neighbor{{Description: "MikroTik RouterOS 7.98.7 (stable) 2020-01-05 10:00:00 CHR", Capabilities: []string{"bridge", "router"}}}},
			"-, -, 7.98.7, routeros 7.98.7", //nolint:misspell // its name
		},
		"RouterOS x86 over LLDP with build date has version and no MikroTik maker": {
			Evidence{Neighbors: []Neighbor{{Description: "MikroTik RouterOS 7.98.7 (stable) 2020-01-05 10:00:00 x86", Capabilities: []string{"bridge", "router"}}}},
			"-, -, 7.98.7, routeros 7.98.7", //nolint:misspell // its name
		},
		"IOS XE accepts trailing lowercase letter": {
			Evidence{SNMP: SNMP{Description: "Cisco IOS Software [Bengaluru], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.9.4a, RELEASE SOFTWARE (fc1)"}},
			"Cisco, -, 17.9.4a, ios-xe 17.9.4a",
		},
		"IOS XE accepts SE suffix": {
			Evidence{SNMP: SNMP{Description: "Cisco IOS Software, IOS-XE Software, Catalyst L3 Switch Software (CAT3K_CAA-UNIVERSALK9-M), Version 03.03.05SE, RELEASE SOFTWARE (fc1)"}},
			"Cisco, -, 03.03.05SE, ios-xe 03.03.05SE",
		},
		"IOS XE accepts lowercase plus dot uppercase suffix": {
			Evidence{SNMP: SNMP{Description: "Cisco IOS Software, IOS-XE Software, Catalyst 4500 L3 Switch Software (cat4500e-UNIVERSALK9-M), Version 03.11.03a.E, RELEASE SOFTWARE (fc1)"}},
			"Cisco, -, 03.11.03a.E, ios-xe 03.11.03a.E",
		},
		"device unit beats stale LLDP version for both firmware and OS": {
			Evidence{
				SNMP:      SNMP{Description: "RouterOS CRS000-24G-2S+", ObjectID: "1.3.6.1.4.1.14988.1"},
				Units:     []Unit{{Model: "CRS000-24G-2S+", Software: "7.98.7"}},
				Neighbors: []Neighbor{{Description: "MikroTik RouterOS 7.98.6 (stable) CRS000-24G-2S+", Capabilities: []string{"bridge", "router"}}},
			},
			"MikroTik, CRS000-24G-2S+, 7.98.7, routeros 7.98.7", //nolint:misspell // its name
		},
		"distribution name alone over LLDP gives no kernel version": {
			Evidence{Neighbors: []Neighbor{{Description: "Microsoft Azure Linux 3.0", Capabilities: []string{"station_only"}}}},
			"-, -, -, -",
		},
		"Huawei VRP leaves OS version empty instead of shared base": {
			Evidence{SNMP: SNMP{Description: "S0000-28X-AC \nHuawei Versatile Routing Platform Software \nVRP (R) software,Version 9.876 (S0000 V900R008C07SPC600)"}},
			"Huawei, -, 9.876, vrp",
		},
		"Aruba Instant equal version pair takes one half": {
			Evidence{SNMP: SNMP{Description: "ArubaOS (MODEL: ExampleAP), Version 8.9.0.0-8.9.0.0"}},
			"Aruba, ExampleAP?, 8.9.0.0-8.9.0.0, arubaos 8.9.0.0",
		},
		"Aruba Instant unequal version pair leaves OS version empty": {
			Evidence{SNMP: SNMP{Description: "ArubaOS (MODEL: ExampleAP), Version 6.9.4.8-4.2.4.12"}},
			"Aruba, ExampleAP?, 6.9.4.8-4.2.4.12, arubaos",
		},
		"Cisco NX-OS over LLDP with Nexus Operating System phrasing": {
			Evidence{Neighbors: []Neighbor{{Description: "Cisco Nexus Operating System (NX-OS) Software 9.8(7)I6(5)", Capabilities: []string{"bridge", "router"}}}},
			"Cisco, -, 9.8(7)I6(5), nx-os 9.8(7)I6(5)",
		},
		"HPE ANW AOS-CX without model between part number and release": {
			Evidence{SNMP: SNMP{Description: "HPE ANW JL000A  PL.10.98.7654"}},
			"Aruba, -, PL.10.98.7654, arubaos-cx 10.98.7654",
		},
		"Comware without comma before Release": {
			Evidence{SNMP: SNMP{Description: "HPE Comware Platform Software, Software Version 9.8.765 Release 4321P09"}},
			"-, -, 9.8.765, comware 9.8.765-R4321P09",
		},
		"pfSense with repeated pfSense token before FreeBSD": {
			Evidence{SNMP: SNMP{Description: "pfSense fw.example.org 2.9.8-RELEASE-p9 pfSense FreeBSD 11.3-STABLE amd64"}},
			"-, -, 2.9.8-RELEASE-p9, pfsense 2.9.8-p9 on freebsd 11.3-STABLE",
		},
		"polled IOS XE with empty version ignores stale LLDP version": {
			Evidence{
				SNMP:      SNMP{Description: "Cisco IOS Software, ISR Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 15.9(8)S7b, RELEASE SOFTWARE (fc1)"},
				Neighbors: []Neighbor{{Description: "Cisco IOS Software [Gibraltar], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 16.98.7, RELEASE SOFTWARE (fc5)", Capabilities: []string{"bridge"}}},
			},
			"Cisco, -, 15.9(8)S7b, ios-xe",
		},
		"polled RouterOS without units ignores stale LLDP firmware and version": {
			Evidence{
				SNMP:      SNMP{Description: "RouterOS CRS000-24G-2S+", ObjectID: "1.3.6.1.4.1.14988.1"},
				Neighbors: []Neighbor{{Description: "MikroTik RouterOS 7.98.6 (stable) CRS000-24G-2S+", Capabilities: []string{"bridge", "router"}}},
			},
			"MikroTik, CRS000-24G-2S+?, -, routeros", //nolint:misspell // its name
		},
		"polled UniFi switch ignores stale LLDP Linux on": {
			Evidence{
				SNMP:      SNMP{Description: "AB1C USW Pro Example Managed Switch, 1.2.3.4"},
				Neighbors: []Neighbor{{Description: "USW-Example-24-PoE, 1.2.3.3, Linux 3.9.8", Capabilities: []string{"bridge"}}},
			},
			"Ubiquiti, USW Pro Example?, 1.2.3.4, unifi 1.2.3.4",
		},
		"polled device by PolledAt ignores LLDP firmware, version, and on": {
			Evidence{
				PolledAt:  time.Date(2020, 1, 5, 10, 0, 0, 0, time.UTC),
				Neighbors: []Neighbor{{Description: "USW-Example-24-PoE, 1.2.3.4, Linux 3.9.8", Capabilities: []string{"bridge"}}},
			},
			"Ubiquiti, USW-Example-24-PoE?, -, unifi",
		},
		"unrecognized EXOS patch tag leaves OS version empty": {
			Evidence{SNMP: SNMP{Description: "ExtremeXOS (X000-24t) version 15.9.8.7 custom-patch1-9 by release-manager on Sun Jan 5 10:00:00 EST 2020"}},
			"Extreme Networks, X000-24t?, 15.9.8.7, exos",
		},
		"unit's release does not stand in for an EXOS build that can't be read": {
			Evidence{
				SNMP:  SNMP{Description: "ExtremeXOS (X000-24t) version 15.9.8.7 custom-patch1-9 by release-manager on Sun Jan 5 10:00:00 EST 2020"},
				Units: []Unit{{Model: "X000-24t", Software: "15.9.8.7"}},
			},
			"Extreme Networks, X000-24t, 15.9.8.7, exos",
		},
		"older EXOS without patches": {
			Evidence{SNMP: SNMP{Description: "ExtremeXOS version 15.9.8.7 v1598b7 by release-manager on Sun Jan 5 10:00:00 EST 2020"}},
			"Extreme Networks, -, 15.9.8.7, exos 15.9.8.7",
		},
		"newer EXOS without patches says its release once": {
			Evidence{SNMP: SNMP{Description: "Extreme Networks Switch Engine (0000-24P-8XE-SwitchEngine) version 39.8.7.6 by release-manager on Sun Jan 5 10:00:00 AM UTC 2020"}},
			"Extreme Networks, 0000-24P-8XE?, 39.8.7.6, exos 39.8.7.6",
		},
		"a stack of those too": {
			Evidence{SNMP: SNMP{Description: "ExtremeXOS (Stack) version 39.8.7.6 by release-manager on Sun Jan 5 10:00:00 AM UTC 2020"}},
			"Extreme Networks, -, 39.8.7.6, exos 39.8.7.6",
		},
		"EXOS whose description ends after the release leaves OS version empty": {
			Evidence{SNMP: SNMP{Description: "ExtremeXOS (X000-24t) version 15.9.8.7 "}},
			"Extreme Networks, X000-24t?, 15.9.8.7, exos",
		},
		"two neighbors that heard different patches of the same release leave OS version empty": {
			Evidence{Neighbors: []Neighbor{
				{Description: "ExtremeXOS (X000-48t) version 30.9.8.7 30.9.8.7-patch1-2 by release-manager on Sun Jan 5 10:00:00 EST 2020"},
				{Description: "ExtremeXOS (X000-48t) version 30.9.8.7 30.9.8.7-patch1-5 by release-manager on Sun Jan 5 10:00:00 EST 2020"},
			}},
			"Extreme Networks, X000-48t?, 30.9.8.7, exos",
		},
		"a neighbor that heard patches and one that heard none leave OS version empty": {
			Evidence{Neighbors: []Neighbor{
				{Description: "ExtremeXOS (X000-48t) version 30.9.8.7 30.9.8.7 by release-manager on Sun Jan 5 10:00:00 EST 2020"},
				{Description: "ExtremeXOS (X000-48t) version 30.9.8.7 30.9.8.7-patch1-2 by release-manager on Sun Jan 5 10:00:00 EST 2020"},
			}},
			"Extreme Networks, X000-48t?, 30.9.8.7, exos",
		},
		"two neighbors that heard different releases leave firmware and OS version empty": {
			Evidence{Neighbors: []Neighbor{
				{Description: "MikroTik RouterOS 7.98.6 (stable) CRS000-24G-2S+"},
				{Description: "MikroTik RouterOS 7.98.7 (stable) CRS000-24G-2S+"},
			}},
			"MikroTik, -, -, routeros", //nolint:misspell // its name
		},
		"Comware with a hotfix": {
			Evidence{SNMP: SNMP{Description: "HPE Comware Platform Software, Software Version 9.8.765, Release 4321P09H01"}},
			"-, -, 9.8.765, comware 9.8.765-R4321P09H01",
		},
		"Comware with a comma after its release": {
			Evidence{SNMP: SNMP{Description: "HPE Comware Platform Software, Software Version 9.8.765, Release 4321, HPE FF 0000-48G Switch"}},
			"-, -, 9.8.765, comware 9.8.765-R4321",
		},
		"EdgeOS with a plus before its hotfix": {
			Evidence{SNMP: SNMP{Description: "EdgeOS v1.2.3+hotfix.4.0123456.200105.1000"}},
			"Ubiquiti, -, v1.2.3+hotfix.4.0123456.200105.1000, edgeos 1.2.3+hotfix.4",
		},
		"EdgeOS with a build stamp of another form leaves OS version empty": {
			Evidence{SNMP: SNMP{Description: "EdgeOS v1.2.3.0123456"}},
			"Ubiquiti, -, v1.2.3.0123456, edgeos",
		},
		"UniFi gateway over LLDP keeps Linux kernel version": {
			Evidence{Neighbors: []Neighbor{{Description: "Ubiquiti UniFi UDM-Example 1.2.3 Linux 4.19.0 al000", Capabilities: []string{"bridge", "router"}}}},
			"Ubiquiti, UDM-Example?, 1.2.3, unifi 1.2.3 on linux 4.19.0",
		},
		"hash-less uname over LLDP keeps Linux kernel version": {
			Evidence{Neighbors: []Neighbor{{Description: "Linux node01 5.15.0 x86_64", Capabilities: []string{"station_only"}}}},
			"-, -, -, linux 5.15.0",
		},
		"short Cumulus Linux version over LLDP gives no kernel version": {
			Evidence{Neighbors: []Neighbor{{Description: "Cumulus Linux 5.6.0", Capabilities: []string{"bridge"}}}},
			"-, -, -, -",
		},
		"short Alpine Linux version over LLDP gives no kernel version": {
			Evidence{Neighbors: []Neighbor{{Description: "Alpine Linux 3.19", Capabilities: []string{"station_only"}}}},
			"-, -, -, -",
		},
		"short Rocky Linux version over LLDP gives no kernel version": {
			Evidence{Neighbors: []Neighbor{{Description: "Rocky Linux 9.3", Capabilities: []string{"station_only"}}}},
			"-, -, -, -",
		},
		"Debian backports SSH banner leaves version empty": {
			Evidence{Services: []Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Debian", Text: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u99~bpo11+1"}}},
			"-, -, -, debian?",
		},
		"Raspbian backports SSH banner leaves version empty": {
			Evidence{Services: []Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Raspbian", Text: "SSH-2.0-OpenSSH_9.2p1 Raspbian-2+deb12u99~bpo11+1"}}},
			"-, -, -, raspbian?",
		},
		"stack unit with digitless placeholder does not suppress OS version": {
			Evidence{
				SNMP: SNMP{Description: "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.9(8)E7, RELEASE SOFTWARE (fc2)"},
				Units: []Unit{
					{Model: "C2960X", Software: "15.9(8)E7"},
					{Model: "C2960X", Software: "N/A"},
				},
			},
			"Cisco, C2960X, 15.9(8)E7, cisco-ios 15.9(8)E7",
		},
		"AOS-CX multi-word model over SNMP": {
			Evidence{SNMP: SNMP{Description: "Aruba JL000A 6100 48G CL4 4SFP+ PL.10.98.7654"}},
			"Aruba, 6100 48G CL4 4SFP+?, PL.10.98.7654, arubaos-cx 10.98.7654",
		},
		"AOS-CX non-J part number over SNMP": {
			Evidence{SNMP: SNMP{Description: "Aruba R0A00A 6000 24G 4SFP PL.10.98.7654"}},
			"Aruba, 6000 24G 4SFP?, PL.10.98.7654, arubaos-cx 10.98.7654",
		},
		"HPE ANW non-J part number with multi-word model over LLDP": {
			Evidence{Neighbors: []Neighbor{{Description: "HPE ANW S0B00A 6200F 48G ML.10.98.7654", Capabilities: []string{"bridge"}}}},
			"Aruba, 6200F 48G?, ML.10.98.7654, arubaos-cx 10.98.7654",
		},
		"IOS XE without comma after version over SNMP": {
			Evidence{SNMP: SNMP{Description: "Cisco IOS Software, Catalyst L3 Switch Software (CAT3K_CAA-UNIVERSALK9-M), Version 03.06.06E RELEASE SOFTWARE (fc1)"}},
			"Cisco, -, 03.06.06E, ios-xe 03.06.06E",
		},
		"IOS XE without comma after version over LLDP": {
			Evidence{Neighbors: []Neighbor{{Description: "Cisco IOS Software, Catalyst L3 Switch Software (CAT3K_CAA-UNIVERSALK9-M), Version 03.06.06E RELEASE SOFTWARE (fc1)", Capabilities: []string{"bridge"}}}},
			"Cisco, -, 03.06.06E, ios-xe 03.06.06E",
		},
		"gateway without SNMP ignores Debian SSH": {
			Evidence{
				Gateway:  true,
				Services: []Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Debian", Text: "SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u99"}},
			},
			"-, -, -, -",
		},
		"RouterOS CHR over LLDP with MikroTik enterprise OID has no MikroTik maker": {
			Evidence{
				SNMP:      SNMP{ObjectID: "1.3.6.1.4.1.14988"},
				Neighbors: []Neighbor{{Description: "MikroTik RouterOS 7.98.7 (stable) CHR", Capabilities: []string{"bridge", "router"}}},
			},
			"-, -, -, routeros", //nolint:misspell // its name
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := told(Default().Classify(tc.e)); got != tc.want {
				t.Errorf("\n got %s\nwant %s", got, tc.want)
			}
		})
	}
	for _, key := range []string{"osvers", "ov", "am"} {
		if !Default().AsksFor(key) {
			t.Errorf("mDNS TXT key %q isn't asked for", key)
		}
	}
	d := Default().Classify(Evidence{Neighbors: []Neighbor{{Description: "USW-Example-24-PoE, 1.2.3.4, Linux 3.9.8", Capabilities: []string{"bridge"}}}})
	if f := d.Fact(OS); f == nil || f.Clue != ClueNeighbor {
		t.Errorf("LLDP OS clue is %+v, want %q", f, ClueNeighbor)
	}
}

func TestIOSXEVersion(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		raw, want string
	}{
		{"17.9.4a", "17.9.4a"},
		{"16.12.1z1", "16.12.1z1"},
		{"17.6.1z1", "17.6.1z1"},
		{"03.03.05SE", "03.03.05SE"},
		{"03.06.07a.E", "03.06.07a.E"},
		{"03.06.07aE", "03.06.07aE"},
		{"03.16.04b.S", "03.16.04b.S"},
		{"03.11.03a.E", "03.11.03a.E"},
		{"15.5(3)S5", ""},
		{"15.9(8)S7b", ""},
	} {
		if got := systemVersion("ios-xe", tc.raw); got != tc.want {
			t.Errorf("systemVersion(ios-xe, %q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestYieldingVersionNeverAttachesToCertainOS(t *testing.T) {
	t.Parallel()
	const rules = `
- id: certain-debian
  strength: certain
  why: test rule for a certain OS without a version
  if:
    snmp: {description: Debian-Box}
  says: {os: debian}
  yes:
    - snmp: {description: Debian-Box}
- id: yielding-debian-version
  strength: likely
  yields: true
  why: test rule for a yielding banner with a version
  if:
    service: {port: 22, text: "Debian-2+deb{version:*}u*"}
  says: {os: debian, version: $version}
  yes:
    - services: [{port: 22, protocol: ssh, data: SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u99}]
`
	s, err := Load(fstest.MapFS{"r/a.yaml": {Data: []byte(rules)}}, "r")
	if err != nil {
		t.Fatal(err)
	}
	d := s.Classify(Evidence{
		SNMP:     SNMP{Description: "Debian-Box"},
		Services: []Service{{Port: 22, Protocol: "ssh", Text: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u99"}},
	})
	if got := told(d); got != "-, -, -, debian" {
		t.Errorf("got %s, want -, -, -, debian", got)
	}
}

// TestSystemVersionRules checks the exact classified OS and version for every rule in Default()
// that carries an OS version (explicit version or non-family firmware), failing if any rule is missing.
func TestSystemVersionRules(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		e       Evidence
		os, ver string
	}{
		"dsm-by-snmp":            {Evidence{Units: []Unit{{Model: "DS999+", Software: "DSM 9.8-98765"}}}, "dsm", "9.8-98765"},
		"qts-by-snmp":            {Evidence{Units: []Unit{{Model: "TS-999A", Software: "QTS 9.8.7.6543"}}}, "qts", "9.8.7.6543"},
		"quts-hero-by-snmp":      {Evidence{Units: []Unit{{Model: "TS-999A", Software: "QuTS hero h9.8.7.6543"}}}, "quts-hero", "h9.8.7.6543"},
		"sfos-by-snmp":           {Evidence{Units: []Unit{{Software: "SFOS 98.7.6 MR-6-Build543"}}}, "sfos", "98.7.6"},
		"dsm-by-mdns":            {Evidence{MDNS: []MDNS{{Service: "_http._tcp", Text: map[string]string{"vendor": "Synology", "model": "DS999+", "version_major": "9", "version_minor": "8", "version_build": "98765"}}}}, "dsm", "9.8-98765"},
		"polycom-uc-by-lldp":     {Evidence{Neighbors: []Neighbor{{Description: "Polycom;SoundPointIP-SPIP_999;Example;SIP/4.0.98.7654/05-Jan-28 10:00;"}}}, "polycom-uc", "4.0.98.7654"},
		"hiveos-version-by-page": {Evidence{Services: []Service{{Port: 443, Protocol: "http", Cert: hiveAP, App: "hiveos", Version: "99.8r7a"}}}, "hiveos", "99.8r7a"},
		"hiveos-by-snmp":         {Evidence{SNMP: SNMP{ObjectID: "1.3.6.1.4.1.26928.1.999", Description: "AP999C, HiveOS 99.8r7a build-123456"}}, "hiveos", "99.8r7a"},

		// SNMP gear rules
		"routeros-on-a-computer": {Evidence{SNMP: SNMP{Description: "RouterOS CHR 7.24.2 (stable)"}}, "routeros", "7.24.2"}, //nolint:misspell // its name

		"routeros-runs":         {Evidence{SNMP: SNMP{Description: "RouterOS CCR0000-Example 7.24.2 (stable)"}}, "routeros", "7.24.2"}, //nolint:misspell // its name
		"unifi-gateway-by-lldp": {Evidence{Neighbors: []Neighbor{{Description: "Ubiquiti UniFi UDM-Example 1.2.3 Linux 4.19.0 al000"}}}, "unifi", "1.2.3"},
		"debian-by-lldp":        {Evidence{Neighbors: []Neighbor{{Description: "Debian GNU/Linux 12 (bookworm) Linux 6.1.0-18-amd64 #1 SMP x86_64"}}}, "debian", "12"},
		"ubuntu-by-lldp":        {Evidence{Neighbors: []Neighbor{{Description: "Ubuntu 22.04.4 LTS Linux 5.15.0-101-generic #111-Ubuntu SMP x86_64"}}}, "ubuntu", "22.04"},

		"unifi-switch-runs":       {Evidence{SNMP: SNMP{Description: "USW-Example-8-PoE, 1.2.3.4, Linux 3.9.8"}}, "unifi", "1.2.3.4"},
		"unifi-access-point-runs": {Evidence{SNMP: SNMP{ObjectID: "1.3.6.1.4.1.41112", Description: "U6-Example 1.2.3.4"}}, "unifi", "1.2.3.4"},
		"unifi-gateway-runs":      {Evidence{SNMP: SNMP{Description: "Ubiquiti UniFi UDM-Example 1.2.3 Linux 4.19.0 al000"}}, "unifi", "1.2.3"},
		"edgeos-runs":             {Evidence{SNMP: SNMP{Description: "EdgeOS v1.2.3.4567890.200105.1000"}}, "edgeos", "1.2.3"},
		"linux-named":             {Evidence{SNMP: SNMP{Description: "Linux node01 5.98.7 x86_64"}}, "linux", "5.98.7"},
		"cisco-ios-runs":          {Evidence{SNMP: SNMP{Description: "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.9(8)E7, RELEASE SOFTWARE (fc2)"}}, "cisco-ios", "15.9(8)E7"},
		"ios-xe-runs":             {Evidence{SNMP: SNMP{Description: "Cisco IOS Software [Gibraltar], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 16.98.7, RELEASE SOFTWARE (fc5)"}}, "ios-xe", "16.98.7"},
		"nx-os-runs":              {Evidence{SNMP: SNMP{Description: "Cisco NX-OS(tm) n9000, Software (n9000-dk9), Version 9.8(7), RELEASE SOFTWARE"}}, "nx-os", "9.8(7)"},
		"ios-xr-runs":             {Evidence{SNMP: SNMP{Description: "Cisco IOS XR Software (Cisco CRS-1 Series), Version 9.8.7[EXAMPLE_IMAGE]"}}, "ios-xr", "9.8.7"},
		"cisco-asa-runs":          {Evidence{SNMP: SNMP{Description: "Cisco Adaptive Security Appliance Version 9.87(6)"}}, "cisco-asa", "9.87(6)"},
		"dell-junos-runs":         {Evidence{SNMP: SNMP{Description: "Juniper Networks, Inc. DELL J-EX4200-24T internet router, kernel JUNOS 9.8R7.6 #0: 2020-01-05 10:00:00 UTC builder@example"}}, "junos", "9.8R7.6"},
		"junos-runs":              {Evidence{SNMP: SNMP{Description: "Juniper Networks, Inc. ex3400-48p Ethernet Switch, kernel JUNOS 98.7R6-S5.4, Build date: 2020-01-05 10:00:00 UTC"}}, "junos", "98.7R6-S5.4"},
		"aruba-switch-runs":       {Evidence{SNMP: SNMP{Description: "Aruba JL000A 2930F-48G-PoE+-4SFP+ Switch, revision WC.98.76.0005, ROM WC.98.01.0006"}}, "aos-switch", "WC.98.76.0005"},
		"procurve-runs":           {Evidence{SNMP: SNMP{Description: "HP J0000A 2530-48G Switch, revision YA.98.76.0005, ROM YA.98.70"}}, "aos-switch", "YA.98.76.0005"},
		"aos-cx-runs":             {Evidence{SNMP: SNMP{Description: "Aruba JL000A 8325 GL.10.98.7654"}}, "arubaos-cx", "10.98.7654"},
		"arubaos-runs":            {Evidence{SNMP: SNMP{Description: "ArubaOS (MODEL: Aruba7005), Version 9.8.7.6 (54321)"}}, "arubaos", "9.8.7.6"},
		"ontap-runs":              {Evidence{SNMP: SNMP{Description: "NetApp Release 9.87.6P54: Sun Jan 05 10:00:00 UTC 2020"}}, "ontap", "9.87.6P54"},
		"onefs-runs":              {Evidence{SNMP: SNMP{Description: "VAULT-1-1 1234567890 Isilon OneFS v9.8.7.6"}}, "onefs", "9.8.7.6"},
		"data-domain-runs":        {Evidence{SNMP: SNMP{Description: "Data Domain OS 9.8.7.6-543210"}}, "dd-os", "9.8.7.6"},
		"purity-runs":             {Evidence{SNMP: SNMP{Description: "Pure Storage ExampleB, Purity//FA 9.8.7"}}, "purity-fa", "9.8.7"},
		"truenas-scale-runs":      {Evidence{SNMP: SNMP{Description: "TrueNAS-98.76.5. Hardware: x86_64 Example CPU. Software: Linux 6.98.76-production+truenas (revision #1 SMP)"}}, "truenas-scale", "98.76.5"},
		"truenas-core-runs":       {Evidence{SNMP: SNMP{Description: "TrueNAS-13.98-U7.6 (0123abcdef). Hardware: amd64 Example CPU. Software: FreeBSD 13.98-RELEASE-p7 (revision 199506)"}}, "truenas", "13.98-U7.6"},
		"sonicos-runs":            {Evidence{SNMP: SNMP{Description: "SonicWALL TZ 998 (SonicOS 9.8.7-R6543)"}}, "sonicos", "9.8.7"},
		"apc-card-2-runs":         {Evidence{SNMP: SNMP{Description: "APC Web/SNMP Management Card (MB:v9.8.0 PF:v9.8.7 PN:apc_hw05_aos_987.bin AF1:v9.8.6 AN1:apc_hw05_rpdu2g_986.bin MN:AP0000 HR:02 SN: 0A0000A00000 MD:01/05/2020)"}}, "apc-card-2", "9.8.7"},
		"apc-card-3-runs":         {Evidence{SNMP: SNMP{Description: "APC Web/SNMP Management Card (MB:v9.8.0 PF:v9.8.7.6 PN:apc_hw21_aos_9.8.7.6.bin AF1:v9.8.7.6 AN1:apc_hw21_su_9.8.7.6.bin MN:AP0001 HR:03 SN: 0A0000A00001 MD:01/05/2020)"}}, "apc-card-3", "9.8.7.6"},
		"exos-unpatched-runs":     {Evidence{SNMP: SNMP{Description: "ExtremeXOS (X000-48t) version 39.8.7.6 by release-manager on Sun Jan 5 10:00:00 AM UTC 2020"}}, "exos", "39.8.7.6"},
		"exos-runs":               {Evidence{SNMP: SNMP{Description: "ExtremeXOS (X000-48t) version 30.9.8.7 30.9.8.7-patch1-2 by release-manager on Sun Jan 5 10:00:00 EST 2020"}}, "exos", "30.9.8.7-patch1-2"},
		"arista-runs":             {Evidence{SNMP: SNMP{Description: "Arista Networks EOS version 4.98.7F running on an Arista Networks DCS-7050TX-64"}}, "eos", "4.98.7F"},
		"swos-runs":               {Evidence{SNMP: SNMP{Description: "CSS326-24G-2S+ SwOS v9.87"}}, "swos", "9.87"},
		"comware-runs":            {Evidence{SNMP: SNMP{Description: "HPE Comware Platform Software, Software Version 9.8.765, Release 4321P09"}}, "comware", "9.8.765-R4321P09"},
		"vrp-runs":                {Evidence{SNMP: SNMP{Description: "S0000-28X-AC \nHuawei Versatile Routing Platform Software \nVRP (R) software,Version 9.876 (S0000 V900R008C07SPC600)"}}, "vrp", ""},
		"ruckus-switch-runs":      {Evidence{SNMP: SNMP{Description: "Ruckus Wireless, Inc. ICX0000-48-POE, IronWare Version 09.8.76aT543 Compiled on Jan 05 2020 at 10:00:00 labeled as SPS09876a"}}, "ironware", "09.8.76a"},
		"brocade-switch-runs":     {Evidence{SNMP: SNMP{Description: "Brocade Communications Systems, Inc. ICX0000-24, IronWare Version 09.8.76aT543 Compiled on Jan 05 2020 at 10:00:00 labeled as ICX00S09876a"}}, "ironware", "09.8.76a"},
		"pfsense-runs":            {Evidence{SNMP: SNMP{Description: "pfSense fw.example.org 2.9.8-RELEASE-p9 FreeBSD 11.3-STABLE amd64"}}, "pfsense", "2.9.8-p9"},
		"freebsd-runs":            {Evidence{SNMP: SNMP{Description: "FreeBSD fw01 13.2-RELEASE-p9 amd64"}}, "freebsd", "13.2-p9"},
		"windows-runs":            {Evidence{SNMP: SNMP{Description: "Hardware: Intel64 - Software: Windows Version 6.3 (Build 17763 Multiprocessor Free)"}}, "windows", "10 1809 or Server 2019"},
		"esxi-by-answer":          {Evidence{Answers: []Answer{{Rule: "esxi", Version: "9.8.7-build-12345678"}}}, "esxi", "9.8.7-build-12345678"},
		"windows-by-winrm":        {Evidence{Answers: []Answer{{Rule: "winrm", Version: "10.0.22631"}}}, "windows", "11 23H2"},
		"mac-by-answer":           {Evidence{Answers: []Answer{{Rule: "airplay", Maker: "Apple", Model: "Mac10,1", Version: "98.7"}}}, "macos", "98.7"},
		"apple-tv-by-answer":      {Evidence{Answers: []Answer{{Rule: "airplay", Maker: "Apple", Model: "AppleTV0,1", Version: "98.7"}}}, "tvos", "98.7"},
		"homepod-by-answer":       {Evidence{Answers: []Answer{{Rule: "airplay", Maker: "Apple", Model: "AudioAccessory0,1", Version: "98.7"}}}, "apple", "98.7"},
		"esxi-runs":               {Evidence{SNMP: SNMP{Description: "VMware ESXi 9.8.7 build-12345678 VMware, Inc. x86_64"}}, "esxi", "9.8.7-build-12345678"},
		"vyos-runs":               {Evidence{SNMP: SNMP{Description: "VyOS 1.9.8"}}, "vyos", "1.9.8"},
		"cumulus-runs":            {Evidence{SNMP: SNMP{Description: "Cumulus Linux 3.9.8 (Linux Kernel 4.1.0-1+cl3.9.8u1)"}}, "cumulus", "3.9.8"},
		// LLDP gear rules
		"unifi-switch-by-lldp":           {Evidence{Neighbors: []Neighbor{{Description: "USW-Example-24-PoE, 1.2.3.4, Linux 3.9.8", Capabilities: []string{"bridge"}}}}, "unifi", "1.2.3.4"},
		"unifi-access-point-by-lldp":     {Evidence{Vendors: []string{"Ubiquiti"}, Neighbors: []Neighbor{{Description: "U6-Example, 1.2.3.4", Capabilities: []string{"bridge"}}}}, "unifi", "1.2.3.4"},
		"cisco-ios-by-lldp":              {Evidence{Neighbors: []Neighbor{{Description: "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.9(8)E7, RELEASE SOFTWARE (fc2)", Capabilities: []string{"bridge"}}}}, "cisco-ios", "15.9(8)E7"},
		"ios-xe-by-lldp":                 {Evidence{Neighbors: []Neighbor{{Description: "Cisco IOS Software [Gibraltar], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 16.98.7, RELEASE SOFTWARE (fc5)", Capabilities: []string{"bridge"}}}}, "ios-xe", "16.98.7"},
		"nx-os-by-lldp":                  {Evidence{Neighbors: []Neighbor{{Description: "Cisco Nexus Operating System (NX-OS) Software 9.8(7)I6(5)", Capabilities: []string{"bridge", "router"}}}}, "nx-os", "9.8(7)I6(5)"},
		"exos-by-lldp":                   {Evidence{Neighbors: []Neighbor{{Description: "ExtremeXOS (X000-48t) version 30.9.8.7 30.9.8.7-patch1-2 by release-manager on Sun Jan 5 10:00:00 EST 2020", Capabilities: []string{"bridge"}}}}, "exos", "30.9.8.7-patch1-2"},
		"junos-by-lldp":                  {Evidence{Neighbors: []Neighbor{{Description: "Juniper Networks, Inc. ex3400-48p Ethernet Switch, kernel JUNOS 98.7R6-S5.4, Build date: 2020-01-05 10:00:00 UTC", Capabilities: []string{"bridge"}}}}, "junos", "98.7R6-S5.4"},
		"aruba-switch-by-lldp":           {Evidence{Neighbors: []Neighbor{{Description: "Aruba JL000A 2930F-48G-PoE+-4SFP+ Switch, revision WC.98.76.0005, ROM WC.98.01.0006", Capabilities: []string{"bridge"}}}}, "aos-switch", "WC.98.76.0005"},
		"procurve-by-lldp":               {Evidence{Neighbors: []Neighbor{{Description: "HP J0000A 2530-48G Switch, revision YA.98.76.0005, ROM YA.98.70", Capabilities: []string{"bridge"}}}}, "aos-switch", "YA.98.76.0005"},
		"aos-cx-by-lldp":                 {Evidence{Neighbors: []Neighbor{{Description: "Aruba JL000A 8325 GL.10.98.7654", Capabilities: []string{"bridge"}}}}, "arubaos-cx", "10.98.7654"},
		"arubaos-by-lldp":                {Evidence{Neighbors: []Neighbor{{Description: "ArubaOS (MODEL: Aruba7005), Version 9.8.7.6 (54321)", Capabilities: []string{"wlan_access_point"}}}}, "arubaos", "9.8.7.6"},
		"arista-by-lldp":                 {Evidence{Neighbors: []Neighbor{{Description: "Arista Networks EOS version 4.98.7F running on an Arista Networks DCS-7050TX-64", Capabilities: []string{"bridge", "router"}}}}, "eos", "4.98.7F"},
		"routeros-by-lldp":               {Evidence{Neighbors: []Neighbor{{Description: "MikroTik RouterOS 7.98.7 (stable) CRS000-24G-2S+", Capabilities: []string{"bridge", "router"}}}}, "routeros", "7.98.7"}, //nolint:misspell // its name
		"linux-by-lldp":                  {Evidence{Neighbors: []Neighbor{{Description: "Linux host01 6.98.7 #1 SMP x86_64", Capabilities: []string{"station_only"}}}}, "linux", "6.98.7"},
		"routeros-on-a-computer-by-lldp": {Evidence{Neighbors: []Neighbor{{Description: "MikroTik RouterOS 7.98.7 (stable) 2020-01-05 10:00:00 CHR", Capabilities: []string{"bridge", "router"}}}}, "routeros", "7.98.7"}, //nolint:misspell // its name
		// System rules
		"windows-by-challenge":          {Evidence{Services: []Service{{Port: 445, Protocol: "smb", OS: "Windows 10.0.22631"}}}, "windows", "11 23H2"},
		"windows-by-challenge-over-rdp": {Evidence{Services: []Service{{Port: 3389, Protocol: "rdp", OS: "Windows 10.0.20348"}}}, "windows", "Server 2022"},
		"mac-version-by-airplay":        {Evidence{MDNS: []MDNS{{Service: "_airplay._tcp", Name: "Desk", Text: map[string]string{"model": "Mac10,1", "osvers": "98.7"}}}}, "macos", "98.7"},
		"mac-version-by-raop":           {Evidence{MDNS: []MDNS{{Service: "_raop._tcp", Name: "Desk", Text: map[string]string{"am": "MacBookPro0,1", "ov": "98.7"}}}}, "macos", "98.7"},
		"apple-tv-version-by-airplay":   {Evidence{MDNS: []MDNS{{Service: "_airplay._tcp", Name: "Den", Text: map[string]string{"model": "AppleTV0,1", "osvers": "98.7"}}}}, "tvos", "98.7"},
		"apple-tv-version-by-raop":      {Evidence{MDNS: []MDNS{{Service: "_raop._tcp", Name: "Den", Text: map[string]string{"am": "AppleTV0,1", "ov": "98.7.6"}}}}, "tvos", "98.7.6"},
		"homepod-version-by-airplay":    {Evidence{MDNS: []MDNS{{Service: "_airplay._tcp", Name: "Kitchen", Text: map[string]string{"model": "AudioAccessory0,1", "osvers": "98.7"}}}}, "apple", "98.7"},
		"homepod-version-by-raop":       {Evidence{MDNS: []MDNS{{Service: "_raop._tcp", Name: "Kitchen", Text: map[string]string{"am": "AudioAccessory0,1", "ov": "98.7"}}}}, "apple", "98.7"},
		"android-by-dhcp":               {Evidence{DHCP: []DHCP{{Class: "android-dhcp-14", Options: "1,3,6"}}}, "android", "14"},
		"linux-by-dhcpcd":               {Evidence{DHCP: []DHCP{{Class: "dhcpcd-9.8.7:Linux-6.98.7:x86_64:GenuineIntel"}}}, "linux", "6.98.7"},
		"linux-by-upnp":                 {Evidence{UPnP: []UPnP{{Type: "urn:schemas-upnp-org:device:MediaRenderer:1", Server: "Linux/5.98.7 UPnP/1.0 Example/1.0"}}}, "linux", "5.98.7"},
		"login-names-debian-release":    {Evidence{Services: []Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Debian", Text: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u99"}}}, "debian", "12"},
		"login-names-raspbian-release":  {Evidence{Services: []Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Raspbian", Text: "SSH-2.0-OpenSSH_9.2p1 Raspbian-2+deb12u99"}}}, "raspbian", "12"},
		"login-names-ubuntu-18-04":      {Evidence{Services: []Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Ubuntu", Text: "SSH-2.0-OpenSSH_7.6p1 Ubuntu-4ubuntu0.99"}}}, "ubuntu", "18.04"},
		"login-names-ubuntu-20-04":      {Evidence{Services: []Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Ubuntu", Text: "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.99"}}}, "ubuntu", "20.04"},
		"login-names-ubuntu-22-04":      {Evidence{Services: []Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Ubuntu", Text: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.99"}}}, "ubuntu", "22.04"},
		"login-names-ubuntu-24-04":      {Evidence{Services: []Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Ubuntu", Text: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.99"}}}, "ubuntu", "24.04"},
		"login-names-ubuntu-24-10":      {Evidence{Services: []Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Ubuntu", Text: "SSH-2.0-OpenSSH_9.7p1 Ubuntu-7ubuntu4.99"}}}, "ubuntu", "24.10"},
		"login-names-ubuntu-25-04":      {Evidence{Services: []Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Ubuntu", Text: "SSH-2.0-OpenSSH_9.9p1 Ubuntu-3ubuntu3.99"}}}, "ubuntu", "25.04"},
		"login-names-ubuntu-25-10":      {Evidence{Services: []Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Ubuntu", Text: "SSH-2.0-OpenSSH_10.0p1 Ubuntu-5ubuntu5.99"}}}, "ubuntu", "25.10"},
		"login-names-ubuntu-26-04":      {Evidence{Services: []Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Ubuntu", Text: "SSH-2.0-OpenSSH_10.2p1 Ubuntu-2ubuntu3.99"}}}, "ubuntu", "26.04"},
		"proxmox-version-by-page":       {Evidence{Services: []Service{{Port: 8006, Protocol: "http", Title: "pve - Proxmox Virtual Environment", App: "proxmox-ve", Version: "9.8.7"}}}, "proxmox", "9.8.7"},
	}

	for _, r := range Default().Rules() {
		if r.Says == nil || r.Says.OS == "" || (r.Says.Version == "" && (r.Says.Firmware == "" || IsFamily(r.Says.OS))) {
			continue
		}
		tc, ok := cases[r.ID]
		if !ok {
			t.Errorf("rule %s can produce an OS version but has no case in TestSystemVersionRules", r.ID)
			continue
		}
		t.Run(r.ID, func(t *testing.T) {
			t.Parallel()
			d := Default().Classify(tc.e)
			f := d.Fact(OS)
			if f == nil {
				t.Fatalf("got no os, want %s %q", tc.os, tc.ver)
			}
			if f.Value != tc.os || f.Version != tc.ver {
				t.Fatalf("got os=%s version=%q (rule=%s), want os=%s version=%q", f.Value, f.Version, f.Rule, tc.os, tc.ver)
			}
		})
	}
}

// Each reason has the version that it gave itself, and whether it's an answer to a question. So nobody is asked for what's known without that,
// and somebody still is if only the answer has it.
func TestWhoGaveTheVersion(t *testing.T) {
	t.Parallel()
	set := Default()
	challenge, answer := []Service{{Port: 445, Protocol: "smb", OS: "Windows 10.0.22631"}}, []Answer{{Rule: "winrm", Version: "10.0.22631"}}
	for name, tt := range map[string]struct {
		e    Evidence
		want string
	}{
		"both":            {Evidence{Services: challenge, Answers: answer}, "port-names-a-system ; windows-by-challenge 11 23H2; windows-by-winrm 11 23H2"},
		"only the answer": {Evidence{DHCP: []DHCP{{Class: "MSFT 5.0"}}, Answers: answer}, "windows-by-dhcp ; windows-by-winrm 11 23H2"},
	} {
		var got []string
		d := set.Classify(tt.e)
		for _, r := range d.Fact(OS).Reasons {
			got = append(got, r.Rule+" "+r.Version)
		}
		slices.Sort(got)
		if s := strings.Join(got, "; "); s != tt.want {
			t.Errorf("%s: %s, want %s", name, s, tt.want)
		}
	}
	for rule, want := range map[string]bool{"windows-by-winrm": true, "asked-for-its-firmware": true, "windows-by-challenge": false, "": false} {
		if set.FromAnswer(rule) != want {
			t.Errorf("%q goes by an answer: %t", rule, !want)
		}
	}
	// What it says of its system is no firmware. A computer has another one.
	d := set.Classify(Evidence{Answers: answer})
	if f := d.Fact(Firmware); f != nil {
		t.Errorf("its firmware is %+v", f)
	}
}

func TestNewerSystemVersion(t *testing.T) {
	t.Parallel()
	then := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	now := then.Add(time.Hour)
	windows := func(poll, scan time.Time) Evidence {
		return Evidence{
			SNMP:     SNMP{Description: "Hardware: Intel64 - Software: Windows Version 6.3 (Build 19045 Multiprocessor Free)"},
			PolledAt: poll,
			Services: []Service{{Port: 445, OS: "Windows 10.0.26200", Origin: Origin{"smb", scan}}},
		}
	}
	check := func(e Evidence, version, clue string) {
		t.Helper()
		d := Default().Classify(e)
		f := d.Fact(OS)
		if f == nil || f.Version != version || f.Clue != clue {
			t.Errorf("got %+v, want version %q from %q", f, version, clue)
		}
	}
	check(windows(then, now), "11 25H2", "smb")
	check(windows(now, then), "10 22H2", ClueSNMP)
	short := windows(then, now)
	short.Services[0].OS = "Windows 10.0.10240"
	check(short, "10 22H2", ClueSNMP)
	check(windows(time.Time{}, now), "10 22H2", ClueSNMP)
	check(windows(then, time.Time{}), "10 22H2", ClueSNMP)
	check(windows(now, now), "10 22H2", ClueSNMP)
	mac := func(airplay, raop string, a, r time.Time) Evidence {
		return Evidence{MDNS: []MDNS{
			{Service: "_airplay._tcp", Text: map[string]string{"model": "Mac10,1", "osvers": airplay}, Origin: Origin{"airplay", a}},
			{Service: "_raop._tcp", Text: map[string]string{"am": "Mac10,1", "ov": raop}, Origin: Origin{"raop", r}},
		}}
	}
	check(mac("98.6", "98.7", then, now), "98.7", "raop")
	check(mac("15.3.1", "15.3", then, now), "15.3.1", "airplay")
	check(mac("15.3", "15.3.1", now, then), "15.3.1", "raop")
	check(mac("15.30", "15.3", then, now), "15.3", "raop")
}

func TestReleaseAndKernel(t *testing.T) {
	t.Parallel()
	check := func(e Evidence, want string) {
		t.Helper()
		d := Default().Classify(e)
		got := ""
		if f := d.Fact(OS); f != nil {
			got = f.Value
			if f.Version != "" {
				got += " " + f.Version
			}
			if f.On != "" {
				got += " on " + f.On + " " + f.OnVersion
			}
		}
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	snmp := func(text string) Evidence { return Evidence{SNMP: SNMP{Description: text}} }
	lldp := func(text string) Evidence { return Evidence{Neighbors: []Neighbor{{Description: text}}} }
	check(snmp("Cumulus Linux 3.5.3 (Linux Kernel 4.1.33-1+cl3.5.3u1)"), "cumulus 3.5.3")
	check(snmp("Alpine Linux 3.19 x86_64"), "linux")
	check(snmp("Cumulus-linux 5.9.2 (Linux Kernel 6.1.94-1+cl5.9.2u6)"), "cumulus 5.9.2")
	check(snmp("Ubiquiti UniFi UCG-Example 5.0.12 Linux 5.4.213 ipq9574"), "unifi 5.0.12 on linux 5.4.213")
	check(snmp("Linux 3.10.14"), "linux")
	check(snmp("EdgeSwitch 24-Port Example, 1.2.3.4567, Linux 3.9.8-0123abcd, 1.0.0.1"), "linux 3.9.8-0123abcd")
	check(snmp("Linux 2.6.21.5-lvl7-dev, Cisco Small Business WAP121, Version 1.0.6.5"), "linux 2.6.21.5-lvl7-dev")
	check(snmp("Opengear CM7116-2-DAC, Linux 5.17.0-ac0 armv7l, OpenGear/CM71xx Version 5.1.1"), "linux 5.17.0-ac0")
	check(snmp("BIG-IP Virtual Edition : Linux 3.10.0-862.14.4.el7.ve.x86_64 : BIG-IP software release 14.1.5.1"), "linux 3.10.0-862.14.4.el7.ve.x86_64")
	check(snmp("TrueNAS-SCALE-24.04.2.2. Software: Linux 6.6.32-production+truenas (revision #1 SMP)"), "linux 6.6.32-production+truenas")
	check(snmp("Linux release:2.6.32-573.18.1.el6.x86_64 machine:x86_64"), "linux 2.6.32-573.18.1.el6.x86_64")
	check(snmp("Ubuntu 18.04 Linux 4.4.31 flash: 3.34G software: PowerAlert 20.1.0"), "linux 4.4.31")
	check(snmp("Linux example 2.6.34-GIGAMONsmp-gvhc2 GigaVUE-OS 5.16.00 #327068"), "linux 2.6.34-GIGAMONsmp-gvhc2")
	check(snmp("VMware ESXi 7.0.3 build-18644231 VMware, Inc. x86_64"), "esxi 7.0.3-build-18644231")
	check(snmp("VMware ESXi 7.0.3 build-23794027 VMware, Inc. x86_64"), "esxi 7.0.3-build-23794027")
	check(snmp("VMware ESXi 9.8.7.6 build-12345678 VMware, Inc. x86_64"), "esxi 9.8.7.6-build-12345678")
	check(snmp("VMware ESXi 7.0.3 VMware, Inc. x86_64"), "esxi")
	check(snmp("Ruckus Wireless, Inc. Example, IronWare Version 08.0.95fT233 Compiled on Jan 05 2020"), "ironware 08.0.95f")
	check(snmp("Ruckus Wireless, Inc. Example, IronWare Version 09.0.10j_cd2T211 Compiled"), "ironware 09.0.10j_cd2")
	check(snmp("Ruckus Wireless, Inc. Example, IronWare Version 09.0.10j_cd7T231 Compiled"), "ironware 09.0.10j_cd7")
	check(snmp("Ruckus Wireless, Inc. Example, IronWare Version 10.0.10g_cd11T253 Compiled"), "ironware 10.0.10g_cd11")
	check(snmp("USW-Example, *14, Linux 3.9.8"), "unifi on linux 3.9.8")
	check(snmp("USW-Example, develop.10723, Linux 3.9.8"), "unifi on linux 3.9.8")
	check(snmp("RouterOS CCR0000-Example 7.24.2 (stable)"), "routeros 7.24.2") //nolint:misspell // its name
	check(Evidence{SNMP: SNMP{ObjectID: "1.3.6.1.4.1.12356.101.1.10006"}, Units: []Unit{{Software: "FortiGate-Example v7.4.13,build2933,240918 (GA.M)"}}}, "fortios 7.4.13")
	check(Evidence{SNMP: SNMP{ObjectID: "1.3.6.1.4.1.12356.101.1.10006"}, Units: []Unit{{Software: "FortiWiFi-60D v5.6.5,build1600b1600,180620 (GA)"}}}, "fortios 5.6.5")
	check(Evidence{SNMP: SNMP{ObjectID: "1.3.6.1.4.1.12356.101.1.10006"}, Units: []Unit{{Software: "FortiGateRugged-60F-3G4G v6.4.8,build1914,211117 (GA)"}}}, "fortios 6.4.8")
	check(lldp("Cisco Nexus Operating System (NX-OS) Software, Version 10.4(5)"), "nx-os 10.4(5)")
	check(lldp("Debian GNU/Linux 12 (bookworm) Linux 6.1.0-18-amd64 #1 SMP x86_64"), "debian 12 on linux 6.1.0-18-amd64")
	check(lldp("Ubuntu 22.04.4 LTS Linux 5.15.0-101-generic #111-Ubuntu SMP x86_64"), "ubuntu 22.04 on linux 5.15.0-101-generic")
	check(lldp("Ubiquiti UniFi UDM-Example 1.2.3 Linux 4.19.0 al000"), "unifi 1.2.3 on linux 4.19.0")
}

func TestOldPollAndNewerNeighbor(t *testing.T) {
	t.Parallel()
	poll := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	end := poll.Add(7 * 24 * time.Hour)
	check := func(now, heard time.Time, want string, again time.Time) {
		t.Helper()
		d := Default().Classify(Evidence{
			Now: now, PolledAt: poll,
			SNMP:      SNMP{Description: "USW-Example, 1.2.3, Linux 3.9.8"},
			Neighbors: []Neighbor{{Description: "USW-Example, 1.2.4, Linux 3.9.8", Origin: Origin{At: heard}}},
		})
		f, firmware := d.Fact(OS), d.Fact(Firmware)
		if f == nil || f.Version != want || firmware == nil || firmware.Value != want || !d.Again.Equal(again) {
			t.Errorf("got %s, again %v, want %s for both and again %v", told(d), d.Again, want, again)
		}
	}
	check(end.Add(-time.Second), poll.Add(time.Hour), "1.2.3", end)
	check(end, poll.Add(time.Hour), "1.2.4", time.Time{})
	check(end, poll.Add(-time.Hour), "1.2.3", time.Time{})
	d := Default().Classify(Evidence{
		Now: end, PolledAt: poll, SNMP: SNMP{Description: "RouterOS CRS000-Example"},
		Neighbors: []Neighbor{
			{Description: "MikroTik RouterOS 7.24.2 (stable) CRS000-Example", Origin: Origin{At: poll.Add(-time.Hour)}},
			{Description: "Another description", Origin: Origin{At: end}},
		},
	})
	if f := d.Fact(OS); f == nil || f.Version != "" || d.Fact(Firmware) != nil {
		t.Errorf("a newer unrelated description revived old firmware: %s", told(d))
	}
	// The short description fits the very same rule but contributes no firmware.
	old := Neighbor{Description: "Cisco NX-OS(tm) n9000, Version 9.8(7), RELEASE SOFTWARE", Origin: Origin{At: poll.Add(-time.Hour)}}
	fresh := Neighbor{Description: "Cisco NX-OS", Origin: Origin{At: end}}
	for _, pair := range [][]Neighbor{{old, fresh}, {fresh, old}} {
		d := Default().Classify(Evidence{Now: end, PolledAt: poll, SNMP: SNMP{Description: "Cisco NX-OS"}, Neighbors: pair})
		if f := d.Fact(OS); f == nil || f.Version != "" || d.Fact(Firmware) != nil {
			t.Errorf("a shorter description revived old firmware: %s", told(d))
		}
	}
}
