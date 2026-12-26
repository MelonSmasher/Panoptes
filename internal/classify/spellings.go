package classify

// spellings are the words that people have for each type, besides the type itself. The first is what the pages call it, and the second is
// for several of them. A search takes any of these, in any case, and with an s or es at the end.
//
// A word is only here if everything that's called so has this type. Otherwise a search for it would leave out some, and nobody
// would notice: many of the things that people mean by "IoT" are cameras, and most proxies are servers that reverse_proxy: finds. It
// can mean less than the type, as "UPS" does: nobody can tell which of the power equipment has a battery. But "server" and "laptop"
// would find every computer, so they aren't here either.
//
// The pages have the same words in web/src/pages/search/parts/names.ts, and names.test.ts compares them with these.
var spellings = map[string][]string{
	"general purpose":   {"computer", "computers", "PC"},
	"3D printer":        {"3D printer", "3D printers"},
	"bridge":            {"bridge", "bridges"},
	"broadband router":  {"internet router", "internet routers", "home router", "wireless router", "Wi-Fi router", "modem"},
	"firewall":          {"firewall", "firewalls"},
	"game console":      {"game console", "game consoles", "games console"},
	"hub":               {"hub", "hubs"},
	"load balancer":     {"load balancer", "load balancers"},
	"media device":      {"TV or speaker", "TVs or speakers", "TV", "television", "speaker", "streaming player", "projector"},
	"PBX":               {"phone system", "phone systems", "telephone system"},
	"PDA":               {"tablet", "tablets", "e-reader"},
	"phone":             {"mobile phone", "mobile phones", "smartphone", "cell phone"},
	"power-device":      {"power equipment", "power devices", "power device", "UPS", "battery backup", "power supply", "power supplies", "PDU", "power strip", "inverter"},
	"printer":           {"printer", "printers", "copier", "multifunction printer", "MFP"},
	"print server":      {"print server", "print servers"},
	"proxy server":      {"proxy server", "proxy servers"},
	"remote management": {"management controller", "management controllers", "BMC"},
	"router":            {"router", "routers"},
	"security-misc":     {"security device", "security devices", "alarm panel"},
	"specialized":       {"single-purpose device", "single-purpose devices"},
	"storage-misc":      {"storage", "storage devices", "storage device", "NAS", "network storage"},
	"switch":            {"switch", "switches", "network switch"},
	"telecom-misc":      {"telephone device", "telephone devices"},
	"terminal":          {"thin client", "thin clients", "zero client"},
	"terminal server":   {"console server", "console servers"},
	"VoIP adapter":      {"phone adapter", "phone adapters", "telephone adapter", "ATA"},
	"VoIP phone":        {"desk phone", "desk phones", "desk telephone", "IP phone"},
	"WAP":               {"access point", "access points", "AP", "wireless access point", "Wi-Fi access point"},
	"webcam":            {"camera", "cameras", "IP camera", "network camera", "security camera", "surveillance camera"},
}

// Spellings returns what else a type is called, with the name that the pages have for it first.
func Spellings(t string) []string { return spellings[t] }
