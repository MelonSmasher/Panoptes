import { reasons } from "../../../../api/networkSignIns";
import type { Filter, FilterType, Subject } from "../types";
import { overTLS, protocols } from "../../parts/protocols";
import { systems } from "../../parts/systems";
import { proxies } from "../../parts/reverseProxy";
import { hypervisors } from "../../parts/virtual";

/** A filter as package query's registry has it, for the phase that brings the search. */
export interface SampleFilter extends Filter {
  /** Set when one object has at most one value, so that asking for two means two objects. */
  single: boolean;
  /** Set on filters that lift the limit to recently seen devices. */
  anyAge: boolean;
  /** Set on a time that's mostly still to come. An age is then how far ahead it is. */
  ahead: boolean;
}

type Options = Partial<Omit<SampleFilter, "name" | "type" | "subject" | "example" | "doc">>;

function filter(
  subject: Subject,
  name: string,
  type: FilterType,
  example: string,
  doc: string,
  options: Options = {},
): SampleFilter {
  return {
    name,
    type,
    subject,
    doc,
    example,
    aliases: [],
    values: type === "bool" ? ["true", "false"] : [],
    comparable: type === "int" || type === "time",
    facet: type !== "net" && type !== "everything" && type !== "part" && name !== "service.text",
    single: false,
    anyAge: false,
    ahead: false,
    ...options,
  };
}

const one = { single: true };

/** The server's, as package classify has them. */
const deviceTypes = [
  "3D printer",
  "bridge", "broadband router", "firewall", "game console", "general purpose", "hub", "load balancer", "media device", "PBX", "PDA", "phone", "power-device", "print server",
  "printer", "proxy server", "remote management", "router", "security-misc", "specialized", "storage-misc", "switch", "telecom-misc", "terminal", "terminal server", "VoIP adapter",
  "VoIP phone", "WAP", "webcam",
];

export const filters: SampleFilter[] = [
  filter("device", "all", "everything", "printer", "Words anywhere in the device's text: names, vendor, tags, banners and the rest"),
  filter("device", "mac", "mac", "00:00:5e:00:53:01", "A MAC address, or a part of one"),
  filter("device", "vendor", "words", "apple", "Words in the name of the company that registered the MAC address"),
  filter("device", "vendor.probably", "words", "apple", "Words in the name of the company that probably made the device, if nobody registered its MAC address"),
  filter("device", "hostname", "name", "nas", "The first label of any of the device's names, or a domain it's in", { aliases: ["domain", "host"] }),
  filter("device", "name", "part", "finance", "Part of any of the device's names, or whole words in quotes"),
  filter("device", "note", "part", "spare", "What words in the notes about the device begin with, from three characters, or whole words in quotes"),
  filter("device", "site", "ref", "office", "The site the device was found at", one),
  filter("device", "tag", "keyword", "approved", "A tag on the device, from a user or from Panoptes"),
  filter("device", "randomized", "bool", "true", "Whether the MAC address is a randomized one", one),
  filter("device", "status", "keyword", "stale", "Whether the device is here", {
    single: true, anyAge: true, values: ["active", "stale", "provisional"],
  }),
  filter("device", "visitor", "bool", "true", "Whether the device has only been seen in networks for visitors, which searches leave out otherwise", one),
  filter("device", "new", "bool", "true", "Whether the device arrived in the last 24 hours", { single: true, facet: false }),
  filter("device", "arrived", "time", "<7d", "When the device arrived, after its network was first looked at: a date, or an age", one),
  filter("device", "wifi", "keyword", "Guests", "The Wi-Fi the device is on, by its own sign-in, its access point or its VLAN"),
  filter("device", "person", "words", "sam", "Words in the account, the full name or the name of whoever has the device or mainly uses it"),
  filter("device", "department", "words", "Library", "Words in the department of whoever has the device or mainly uses it", one),
  filter("device", "person.id", "keyword", "S-1-5-21-1000-1000-1000-1107", "Whoever has the device or mainly uses it, by the permanent ID of their account or by a whole name that somebody typed", one),
  filter("device", "ownership", "keyword", "personal", "Whose the device is, if somebody has signed in on it: the company's, personal, or unknown", { single: true, values: ["company", "personal", "unknown"] }),
  filter("device", "use", "keyword", "shared", "Whether one person mainly uses the device (main), several do (shared), several computers do in turn (adapter), or it's too early to say (early)", { single: true, values: ["main", "shared", "early", "adapter"] }),
  filter("device", "signin.refused", "time", "<7d", "When somebody was last refused on the device as they signed in to the network, in the last 90 days: a date, or an age", { single: true, anyAge: true, facet: false }),
  filter("device", "signin.reason", "keyword", "password expired", "Why somebody was refused on the device in the last 90 days as they signed in to the network", { anyAge: true, values: [...reasons] }),
  filter("device", "first_seen", "time", "<7d", "When the device was first seen: a date, or an age", one),
  filter("device", "last_seen", "time", "<24h", "When the device was last seen: a date, or an age", { single: true, anyAge: true }),
  filter("device", "eye", "ref", "eye-1", "An eye that has seen the device"),
  filter("device", "device.type", "keyword", "printer", "What kind of device it is", { single: true, aliases: ["device", "type"], values: deviceTypes }),
  filter("device", "support", "keyword", "ended", "Whether support for its system has ended, ends in the next six months (ending), or is only left as paid updates (paid)", { single: true, facet: false, anyAge: true, values: ["ended", "ending", "paid"] }),
  filter("device", "os", "keyword", "linux", "What the device runs, or a family of systems that it belongs to: Linux finds Debian too", { values: Object.keys(systems).toSorted() }),
  filter("device", "os.probably", "keyword", "windows", "What the device probably runs, where it isn't certain", { values: Object.keys(systems).toSorted() }),
  filter("device", "virtual", "keyword", "yes", "Whether the device is a virtual machine, or probably is: yes, no, or what it runs on, such as vmware", { values: ["yes", "no", ...Object.keys(hypervisors)] }),
  filter("device", "reverse_proxy", "keyword", "yes", "Whether the device answers for others, or probably does: yes, no, or with what, such as Traefik", { values: ["yes", "no", ...Object.keys(proxies)] }),
  filter("device", "maker", "words", "synology", "Words in who made the device, and not only its network card"),
  filter("device", "maker.probably", "words", "synology", "Words in who probably made the device, where it isn't certain"),
  filter("device", "model", "words", "raspberry", "Words in the device's model"),
  filter("device", "model.probably", "words", "raspberry", "Words in what's probably the device's model"),
  filter("device", "device.serial", "keyword", "00005E005301", "The serial number that the device tells the switch it's plugged into, over LLDP-MED", one),
  filter("device", "device.asset", "keyword", "IT-0042", "The asset ID that the device tells the switch it's plugged into, over LLDP-MED", one),
  filter("device", "has_ipv6", "bool", "true", "Whether the device has an IPv6 address", one),
  filter("device", "has_vuln", "bool", "true", "Whether a service's version has a known vulnerability that nobody has suppressed", one),
  filter("device", "uptime", "time", ">365", "For how many days a switch, router or access point that's read has been running", { single: true, facet: false }),
  filter("device", "dhcp.hostname", "name", "laptop", "The name the device gave when it asked for an address"),
  filter("device", "dhcp.vendor_class", "words", "MSFT", "Words in the device's DHCP vendor class"),
  filter("device", "dhcp.fingerprint", "exact", "1,3,6,15", "The DHCP options the device asked for, in order"),

  filter("binding", "ip", "ip", "192.0.2.10", "An address the device holds, or last held if it hasn't been seen lately", one),
  filter("binding", "net", "net", "192.0.2.0/24", "A range that one of the device's addresses is in", one),
  filter("binding", "aspace", "ref", "main", "The address space the address belongs to", one),

  filter("service", "port", "int", "22", "The port the service is on", one),
  filter("service", "transport", "keyword", "udp", "The transport the service uses", { single: true, values: ["tcp", "udp"] }),
  filter("service", "protocol", "keyword", "ssh", "The application protocol the service speaks", { single: true, aliases: ["shodan.module", "module", "service"], values: [...protocols, ...overTLS] }),
  filter("service", "source", "keyword", "passive", "Whether the service announced itself or was found open", { single: true, values: ["passive", "active"] }),
  filter("service", "data", "text", "OpenSSH", "Words in the service's banner"),
  filter("service", "service.text", "text", "OpenSSH", "Words in the service's banner, or in the text on its screenshot"),
  filter("service", "mdns.service", "keyword", "_ipp._tcp", "The service type announced over mDNS", one),
  filter("service", "mdns.name", "words", "Front Desk Printer", "Words in the instance name announced over mDNS", one),
  filter("service", "netbios.name", "keyword", "DESK-12", "The NetBIOS computer name", one),
  filter("service", "netbios.workgroup", "keyword", "WORKGROUP", "The NetBIOS workgroup or domain", one),
  filter("service", "upnp.nt", "words", "MediaRenderer", "Words in the type of thing announced over SSDP", { single: true, aliases: ["upnp.st"] }),
  filter("service", "upnp.usn", "words", "uuid:00000000-0000-0000-0000-000000000001", "Words in the unique service name announced over SSDP", one),
  filter("service", "upnp.server", "words", "MiniUPnPd", "Words in the software named by an SSDP announcement", one),
  filter("service", "upnp.location", "words", "rootDesc.xml", "Words in the description address announced over SSDP", one),

  filter("service", "product", "words", "nginx", "Words in the name of the software behind the service", one),
  filter("service", "version", "keyword", "1.24.0", "The software's version", one),
  filter("service", "cpe", "words", "openbsd:openssh", "Words in one of the software's CPE identifiers"),
  filter("service", "service.os", "words", "windows", "Words in the operating system the service reports", one),
  filter("service", "app", "words", "nextcloud", "Words in the name of the application that the web page belongs to", one),
  filter("service", "app.version", "keyword", "35.0.4", "The application's version", one),
  filter("service", "self.maker", "words", "signify", "Words in who made the device, by what it says when it's asked", one),
  filter("service", "self.model", "words", "bsb002", "Words in the model that the device says it is", one),
  filter("service", "self.serial", "keyword", "00005EFFFE005301", "The serial number that the device says it has", { ...one, aliases: ["serial"] }),
  filter("service", "self.firmware", "keyword", "1978827000", "The firmware that the device says it runs", one),
  filter("service", "hash", "int", "1201100143", "The hash of the banner, for finding identical ones", one),
  filter("service", "http.title", "text", "login", "Words in the web page's title", { aliases: ["title"] }),
  filter("service", "http.html", "text", "powered by", "Words in the web page's HTML", { aliases: ["html"] }),
  filter("service", "http.host", "name", "gitlab.example.com", "The name of a site that the web server has, or a domain it's in"),
  filter("service", "http.status", "int", "200", "The HTTP status code", one),
  filter("service", "http.component", "keyword", "bootstrap", "A web technology the page uses"),
  filter("service", "http.component_version", "keyword", "jquery 3.6.0", "A web technology the page uses, with its version or what that begins with: \"jquery 3\" finds 3.6.0 too"),
  filter("service", "http.component_category", "keyword", "cms", "The category of a web technology the page uses"),
  filter("service", "http.favicon.hash", "int", "1201100143", "The hash of the favicon, the same as Shodan's", one),
  filter("service", "http.title_hash", "int", "1201100143", "The hash of the page title", one),
  filter("service", "http.html_hash", "int", "1201100143", "The hash of the page's HTML", one),
  filter("service", "http.headers_hash", "int", "1201100143", "The hash of the HTTP headers", one),
  filter("service", "has_ssl", "bool", "true", "Whether the service uses TLS", one),
  filter("service", "ssl.cert.subject.cn", "name", "example.com", "A name the certificate is for, or a domain one of them is in"),
  filter("service", "ssl.cert.issuer.cn", "words", "Example Root CA", "Words in the name of the certificate's issuer", one),
  filter("service", "ssl.cert.expired", "bool", "true", "Whether the certificate has expired", one),
  filter("service", "ssl.cert.expires", "time", "<30d", "When the certificate expires: a date, or how far ahead that is", { single: true, ahead: true }),
  filter("service", "ssl.cert.fingerprint", "exact", "da39a3ee5e6b4b0d3255bfef95601890afd80709", "The certificate's SHA-1 or SHA-256 fingerprint, in lower-case hexadecimal"),
  filter("service", "ssl.cert.serial", "exact", "1234567890", "The certificate's serial number", one),
  filter("service", "ssl.cert.alg", "keyword", "sha256WithRSAEncryption", "The certificate's signature algorithm", one),
  filter("service", "ssl.cert.pubkey.bits", "int", "<2048", "The size of the certificate's key", one),
  filter("service", "ssl.cert.pubkey.type", "keyword", "rsa", "The type of the certificate's key", one),
  filter("service", "ssl.cert.extension", "keyword", "subjectAltName", "An extension the certificate has"),
  filter("service", "ssl.chain_count", "int", "1", "How many certificates the server sent", one),
  filter("service", "ssl.version", "keyword", "tlsv1.2", "A TLS version the server supports"),
  filter("service", "ssl.cipher.name", "keyword", "TLS_AES_128_GCM_SHA256", "The cipher that was negotiated", one),
  filter("service", "ssl.cipher.bits", "int", "<128", "The strength of the cipher that was negotiated", one),
  filter("service", "ssl.cipher.version", "keyword", "tlsv1.3", "The TLS version that was negotiated", one),
  filter("service", "ssl.jarm", "exact", "0".repeat(62), "The server's JARM fingerprint", one),
  filter("service", "ssh.type", "keyword", "ssh-ed25519", "The type of the SSH host key", one),
  filter("service", "ssh.fingerprint", "exact", "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU", "The fingerprint of the SSH host key", one),
  filter("service", "ssh.shared", "bool", "true", "Whether other devices have the same SSH host key", one),
  filter("service", "ssh.hassh", "exact", "d41d8cd98f00b204e9800998ecf8427e", "The fingerprint of the SSH server's algorithms", one),

  filter("service", "ssh.weak", "keyword", "3des-cbc", "An outdated algorithm the SSH server still offers"),
  filter("service", "smb.version", "keyword", "1", "A version of Windows file sharing the service takes"),
  filter("service", "smb.signing", "keyword", "optional", "Whether file sharing insists on signed messages", { single: true, values: ["required", "optional", "off"] }),

  filter("service", "has_screenshot", "bool", "true", "Whether there's a screenshot of the service", one),
  filter("service", "screenshot.hash", "int", "1201100143", "The hash of the screenshot, for finding identical ones", one),
  filter("service", "screenshot.label", "keyword", "login", "What the screenshot shows"),
  filter("service", "screenshot.ocr_text", "text", "password", "Words read from the screenshot"),

  filter("location", "switch", "ref", "core-1", "The switch the device is connected to", one),
  filter("location", "switch.port", "keyword", "Gi1/0/12", "The switch port the device is connected to", one),
  filter("location", "port.speed", "int", "<1000", "How fast the device's switch port runs, in Mbit/s, or as in 100M and 2.5G", one),
  filter("location", "port.duplex", "keyword", "half", "The duplex mode that the device's switch port runs in", { single: true, values: ["half", "full"] }),
  filter("location", "port.errors", "int", ">100", "How many frames went wrong on the device's switch port in the last 7 days", one),
  filter("location", "port.description", "part", "lobby", "Part of what's written on the device's switch port, or whole words in quotes"),
  filter("location", "vlan", "int", "30", "The VLAN the device was seen in on that port", one),
  filter("location", "ap", "ref", "ap-lobby", "The access point the device is connected through, over Wi-Fi or by a cable", one),
  filter("location", "lldp.name", "name", "ap-3", "The system name announced over LLDP or CDP on that port"),
  filter("location", "lldp.capabilities", "keyword", "telephone", "A capability announced over LLDP or CDP on that port"),
  filter("vulnerability", "vuln", "keyword", "CVE-2999-10001", "The CVE ID of a vulnerability that the service's version has", one),
  filter("vulnerability", "vuln.kev", "bool", "true", "Whether the vulnerability is known to be exploited", one),
  filter("vulnerability", "vuln.severity", "keyword", "critical", "The vulnerability's severity", { single: true, values: ["critical", "high", "medium", "low", "unknown"] }),
  filter("vulnerability", "vuln.confidence", "keyword", "likely", "Whether the version has the vulnerability (likely), or something about the version isn't known (possible)", { single: true, values: ["likely", "possible"] }),
  filter("service", "vuln.unchecked", "bool", "true", "Whether the service names its software, but not the version", one),
];

/** A bare word: what the device is called, or what one of its services says. The other two are its halves. */
export const freeText = filter("device", "", "plain", "", "");
export const called = filter("device", "", "plain", "", "");
export const says = filter("service", "", "text", "", "");

const byName = new Map(filters.flatMap((f) => [f.name, ...f.aliases].map((name) => [name, f] as const)));

export function lookup(name: string): SampleFilter | undefined {
  return byName.get(name.toLowerCase());
}

/** Filters that later phases bring, and what they are waiting for. */
export const later: Record<string, string> = {};

/** Shodan's filters that mean nothing on a private network. */
export const dropped = ["org", "country", "asn", "isp", "city", "region", "state", "postal", "geo"];
