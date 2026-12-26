package classify

import (
	"maps"
	"slices"
)

// protocols are all that a scan, or an eye that listens, can say a service speaks. The first word for each is what the pages call it. A word can
// be for several of them, as "Mail" is. HTTP over TLS is http too, and ssl is what's behind TLS if nobody knows it. What only speaks
// netbios-ssn never said that it speaks SMB, so it isn't smb.
//
// A search for any other protocol is a mistake. So a new one has to be in here, which TestProtocols looks after.
//
// The pages have the same words in web/src/pages/search/parts, and spellings.test.ts there compares them with these.
var protocols = map[string][]string{
	"asterisk-ami": {"asterisk-ami"},
	"dns":          {"DNS"},
	"ftp":          {"FTP"},
	"http":         {"Web"},
	"imap":         {"Mail"},
	"irc":          {"irc"},
	"jetdirect":    {"Printing"},
	"mdns":         {"mDNS", "Bonjour"},
	"memcached":    {"Memcached"},
	"mongodb":      {"MongoDB"},
	"mpd":          {"mpd"},
	"mssql":        {"SQL Server", "Microsoft SQL Server"},
	"mysql":        {"MySQL", "MariaDB"},
	"netbios":      {"NetBIOS"},
	"netbios-ssn":  {"SMB over NetBIOS"},
	"nntp":         {"nntp"},
	"ntp":          {"NTP"},
	"pop3":         {"Mail"},
	"postgresql":   {"PostgreSQL", "Postgres"},
	"rdp":          {"Remote Desktop"},
	"redis":        {"Redis"},
	"rsync":        {"rsync"},
	"rtsp":         {"Video"},
	"sieve":        {"sieve"},
	"smb":          {"SMB", "CIFS"},
	"smtp":         {"Mail"},
	"snmp":         {"SNMP"},
	"ssh":          {"SSH"},
	"ssl":          {"ssl", "TLS"},
	"telnet":       {"Telnet"},
	"upnp":         {"UPnP", "SSDP"},
	"vmware-auth":  {"vmware-auth"},
	"vnc":          {"VNC"},
}

// OverTLS is what's at the end of a protocol in a search if it's only about services that use TLS.
const OverTLS = "+ssl"

// overTLS are the protocols that people have another word for over TLS. Whoever looks for that wouldn't expect one without it.
var overTLS = map[string][]string{
	"ftp+ssl":  {"FTP over TLS", "FTPS"},
	"http+ssl": {"Web over TLS", "HTTPS"},
	"imap+ssl": {"Mail over TLS", "IMAPS"},
	"pop3+ssl": {"Mail over TLS", "POP3S"},
	"smtp+ssl": {"Mail over TLS", "SMTPS"},
}

// Protocols returns them in alphabetical order.
func Protocols() []string { return slices.Sorted(maps.Keys(protocols)) }

// ProtocolsOverTLS returns those that have a word of their own over TLS, with OverTLS at the end.
func ProtocolsOverTLS() []string { return slices.Sorted(maps.Keys(overTLS)) }

// ProtocolSpellings returns the words that people have for a protocol, or for one over TLS.
func ProtocolSpellings(p string) []string {
	if words, ok := overTLS[p]; ok {
		return words
	}
	return protocols[p]
}
