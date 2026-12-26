import { nameFor, statuses, types } from "./names";
import { overTLS, protocolName, protocols } from "./protocols";
import { proxies } from "./reverseProxy";
import { systems } from "./systems";

/**
 * What people may type for the values of some filters, apart from what the pages call them. The server takes all of these too. It has them in
 * internal/query/spellings.go, and in spellings.go, protocols.go and systems.go of internal/classify.
 */
const alsoTyped: Record<string, Record<string, string[]>> = {
  "device.type": {
    "general purpose": ["PC"],
    "broadband router": ["home router", "wireless router", "Wi-Fi router", "modem"],
    "game console": ["games console"],
    "media device": ["TV", "television", "speaker", "streaming player", "projector"],
    PBX: ["telephone system"],
    PDA: ["e-reader"],
    phone: ["smartphone", "cell phone"],
    "power-device": ["UPS", "battery backup", "power supply", "power supplies", "PDU", "power strip", "inverter"],
    printer: ["copier", "multifunction printer", "MFP"],
    "remote management": ["BMC"],
    "security-misc": ["alarm panel"],
    "storage-misc": ["NAS", "network storage"],
    switch: ["network switch"],
    terminal: ["zero client"],
    "VoIP adapter": ["telephone adapter", "ATA"],
    "VoIP phone": ["desk telephone", "IP phone"],
    WAP: ["AP", "wireless access point", "Wi-Fi access point"],
    webcam: ["IP camera", "network camera", "security camera", "surveillance camera"],
  },
  protocol: {
    mdns: ["Bonjour"], mssql: ["Microsoft SQL Server"], mysql: ["MariaDB"], postgresql: ["Postgres"], smb: ["CIFS"], ssl: ["TLS"], upnp: ["SSDP"],
    "ftp+ssl": ["FTPS"], "http+ssl": ["HTTPS"], "imap+ssl": ["IMAPS"], "pop3+ssl": ["POP3S"], "smtp+ssl": ["SMTPS"],
  },
  os: { "red-hat": ["RHEL"], macos: ["Mac OS X", "OS X", "Mac OS"] },
  "os.probably": { "red-hat": ["RHEL"], macos: ["Mac OS X", "OS X", "Mac OS"] },
  status: { active: ["here"] },
  source: { active: ["open", "probed"], passive: ["announced", "overheard"] },
  reverse_proxy: {},
};

/** The values of these filters. */
const valuesOf: Record<string, readonly string[]> = {
  "device.type": Object.keys(types),
  protocol: [...protocols, ...overTLS],
  os: Object.keys(systems),
  "os.probably": Object.keys(systems),
  status: Object.keys(statuses).filter((status) => status !== "retired"), // nobody can search for hidden devices
  source: ["passive", "active"],
  reverse_proxy: ["yes", "no", ...Object.keys(proxies)],
};

/** Everything that somebody can type for a value. A type can have an s or es at the end too, because there can be several. What the pages call it is second, if they have a word for it. */
export function spellings(filter: string, value: string): string[] {
  const names = filter === "device.type" ? (types[value] ?? []).flatMap((name) => name ?? []) : filter === "protocol" ? [protocolName(value)] : filter === "source" ? [] : [nameFor(filter, value)];
  return [value, ...names, ...(alsoTyped[filter]?.[value] ?? [])];
}

const plain = (word: string) => word.trim().toLowerCase().replaceAll("-", " ");
const endings = (filter: string) => (filter === "device.type" ? ["", "s", "es"] : [""]);

/** The values that somebody means by a word, as the server reads it: "Mail" is several protocols. Not set for a filter without other words. */
export function valuesCalled(filter: string, word: string): string[] | undefined {
  const values = valuesOf[filter];
  const itself = values?.find((v) => v.toLowerCase() === word.trim().toLowerCase());
  return itself !== undefined ? [itself] : values?.filter((v) => spellings(filter, v).some((w) => endings(filter).some((end) => plain(w) + end === plain(word))));
}

/** The word that people read on the pages for a filter's value, if the search accepts it. */
export function valueWord(filter: string, value: string): string {
  if (filter === "reverse_proxy") return proxies[value] ?? value;
  return valuesOf[filter] ? (spellings(filter, value)[1] ?? value) : value;
}
