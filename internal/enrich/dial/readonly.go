package dial

import "slices"

// readOnly are the TCP ports of devices that can do harm, or come to harm, when something arrives
// that they don't expect. Controllers have stopped at a plain HTTP request. Whoever runs a web
// server on one of these ports loses its details, which is the smaller loss.
//
// Each has the source that says that such devices listen there over TCP. IANA is its registry of service
// names and port numbers, nmap is what its own scripts look for, and what nmap's version scan leaves out
// by itself. Ports that are only used over UDP aren't here, such as FL-net's.
//
// Some are left out because it's nearly always something else that listens there: 4000 (Emerson ROC Plus,
// but also TiDB and web servers), 5000 (often chosen for MELSEC, but also a NAS), and 19999 (DNP3 with
// security, but also Netdata). So a controller there gets an HTTP request, and then the start of a TLS
// connection. docs/install.md says so, with the advice to exclude controllers.
//
// Lantronix's setup on 9999 isn't here either: it speaks first, and nothing is sent to what has said
// something that nobody knows.
var readOnly = []struct{ first, last uint16 }{
	// Printers put whatever arrives on paper.
	{515, 515},   // LPD: IANA
	{6101, 6101}, // Zebra's label printers, next to 9100: Zebra, "Default IP Ports Used by Link-OS Printers"
	{9100, 9107}, // JetDirect: nmap leaves these out

	// Controllers, and what else runs machines and buildings.
	{102, 102},     // Siemens S7, and MMS in substations: IANA (iso-tsap), nmap (s7-info)
	{502, 502},     // Modbus: IANA
	{789, 789},     // Red Lion Crimson: the Nmap script cr3-fingerprint, which isn't nmap's own
	{802, 802},     // Modbus over TLS: IANA
	{1089, 1091},   // Foundation Fieldbus: IANA
	{1200, 1200},   // CODESYS 2: Epec, "How to Setup a Firewall"
	{1217, 1217},   // CODESYS 3: Kaspersky ICS CERT, "Security research: CODESYS Runtime"
	{1541, 1541},   // Foxboro: Digital Bond's Control System Port List
	{1628, 1629},   // LonTalk: IANA
	{1911, 1911},   // Niagara Fox: nmap (fox-info)
	{1962, 1962},   // Phoenix Contact PCWorx: nmap (pcworx-info)
	{2222, 2223},   // Rockwell's PLC-5 and SLC 500: IANA (EtherNet/IP-1, rockwell-csp2). An SSH server there still says what it is.
	{2404, 2404},   // IEC 60870-5-104, in power grids: IANA
	{2455, 2455},   // WAGO, with CODESYS 2: IANA
	{2540, 2541},   // LonWorks: IANA
	{3622, 3622},   // Foundation Fieldbus: IANA
	{3671, 3671},   // KNX, in buildings: IANA (efcp)
	{4059, 4059},   // DLMS/COSEM, in meters: IANA
	{4840, 4840},   // OPC UA: IANA
	{4843, 4843},   // OPC UA over TLS: IANA
	{4911, 4911},   // Niagara Fox over TLS: nmap (fox-info)
	{5002, 5002},   // Mitsubishi MELSEC, network modules: the table in pymelsec
	{5007, 5008},   // Mitsubishi MELSEC, CPUs: likewise. 5006 is only UDP.
	{5094, 5094},   // HART-IP: IANA
	{8016, 8016},   // Beckhoff ADS over TLS: IANA
	{9600, 9600},   // OMRON FINS: nmap (omron-info)
	{11001, 11001}, // Johnson Controls Metasys: IANA
	{11740, 11743}, // CODESYS 3: Kaspersky
	{18245, 18245}, // GE SRTP: AVEVA's driver manual, "The port number is always 18245"
	{19998, 19998}, // IEC 60870-5-104 with security: IANA
	{20000, 20000}, // DNP3: IANA
	{20547, 20547}, // ProConOS: Digital Bond's Redpoint (proconos-info)
	{34378, 34379}, // P-NET: IANA
	{34962, 34965}, // PROFINET: IANA
	{34980, 34980}, // EtherCAT: IANA
	{41794, 41797}, // Crestron: IANA
	{44818, 44818}, // EtherNet/IP: IANA
	{45678, 45678}, // Foxboro: Digital Bond
	{47808, 47808}, // BACnet: IANA. The ones after it are only UDP.
	{48898, 48898}, // Beckhoff ADS: Beckhoff, "Important TCP/UDP ports"
	{55555, 55555}, // Foxboro: Digital Bond

	// Adapters that pass everything on to whatever is on their serial port.
	{950, 981},     // Moxa, Real COM: NPort 6000 security hardening guide
	{2001, 2032},   // Digi, Telnet, 2000 and the serial port's number: Digi One and PortServer TS user guide
	{2101, 2132},   // Digi, raw: likewise, 2100 and the number
	{4001, 4032},   // Moxa, TCP server: NPort 5000 user manual, 4000 and the number
	{10001, 10002}, // Lantronix: UDS2100 user guide. The gauges of fuel tanks: Redpoint (atg-info)

	// Medical devices.
	{104, 104},     // DICOM: IANA (acr-nema)
	{2575, 2575},   // HL7: IANA
	{2761, 2762},   // DICOM with security: IANA
	{11112, 11112}, // DICOM: IANA
}

// ReadOnly reports whether a TCP port may only be listened to. Nothing is ever sent there, however
// a connection came about.
func ReadOnly(port uint16) bool {
	return slices.ContainsFunc(readOnly, func(r struct{ first, last uint16 }) bool { return port >= r.first && port <= r.last })
}

// printers are those of the ports that only waste paper. A printer has other things that can be asked.
var printers = []struct{ first, last uint16 }{{515, 515}, {6101, 6101}, {9100, 9107}}

// adapters are those with something unknown behind them. Most take one connection at a time, so that even one that nothing
// is sent on keeps somebody out for a moment.
var adapters = []struct{ first, last uint16 }{{950, 981}, {2001, 2032}, {2101, 2132}, {4001, 4032}, {10001, 10002}}

// Machines returns the ports of machines and medical devices themselves, without those of the adapters. Every usual scan
// has them, so that it's known of a device whether it is one before anybody asks it for more.
func Machines() []uint16 {
	var list []uint16
	for _, r := range readOnly {
		for p := r.first; p <= r.last; p++ {
			if Machine(p) && !slices.ContainsFunc(adapters, func(a struct{ first, last uint16 }) bool { return p >= a.first && p <= a.last }) {
				list = append(list, p)
			}
		}
	}
	return list
}

// AllReadOnly returns every TCP port that may only be listened to: controllers, medical devices,
// serial adapters, and raw printers. Where whole blocks are on, phase 1 tries all of them (listen-only)
// so a controller or medical device is recognized before any block runs in its range.
func AllReadOnly() []uint16 {
	var list []uint16
	for _, r := range readOnly {
		for p := r.first; p <= r.last; p++ {
			list = append(list, p)
		}
	}
	return list
}

// Machine reports whether a port says that the device is a machine, a medical device, or an adapter with something
// unknown behind it. Such a device gets nothing but what every scan does.
func Machine(port uint16) bool {
	return ReadOnly(port) && !slices.ContainsFunc(printers, func(p struct{ first, last uint16 }) bool { return port >= p.first && port <= p.last })
}

// Printer reports whether a port is one of the raw printing ports.
func Printer(port uint16) bool {
	return slices.ContainsFunc(printers, func(p struct{ first, last uint16 }) bool { return port >= p.first && port <= p.last })
}
