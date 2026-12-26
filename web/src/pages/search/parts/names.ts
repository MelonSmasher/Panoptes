import { called, speed } from "../../../parts/words";
import type { Hit } from "../data/types";
import { systemName } from "./systems";
import { proxies } from "./reverseProxy";
import { hypervisors } from "./virtual";

/**
 * What people call the types of devices, which are Nmap's: its name, and several of them. If one of
 * them isn't called like the type itself, that's third.
 */
const types: Record<string, [name: string, many: string, one?: string]> = {
  "general purpose": ["computer", "computers"],
  "3D printer": ["3D printer", "3D printers"],
  bridge: ["bridge", "bridges"],
  "broadband router": ["internet router", "internet routers"],
  firewall: ["firewall", "firewalls"],
  "game console": ["game console", "game consoles"],
  hub: ["hub", "hubs"],
  "load balancer": ["load balancer", "load balancers"],
  "media device": ["TV or speaker", "TVs or speakers"],
  PBX: ["phone system", "phone systems"],
  PDA: ["tablet", "tablets"],
  phone: ["mobile phone", "mobile phones"],
  "power-device": ["power equipment", "power devices", "power device"],
  printer: ["printer", "printers"],
  "print server": ["print server", "print servers"],
  "proxy server": ["proxy server", "proxy servers"],
  "remote management": ["management controller", "management controllers"],
  router: ["router", "routers"],
  "security-misc": ["security device", "security devices"],
  specialized: ["single-purpose device", "single-purpose devices"],
  "storage-misc": ["storage", "storage devices", "storage device"],
  switch: ["switch", "switches"],
  "telecom-misc": ["telephone device", "telephone devices"],
  terminal: ["thin client", "thin clients"],
  "terminal server": ["console server", "console servers"],
  "VoIP adapter": ["phone adapter", "phone adapters"],
  "VoIP phone": ["desk phone", "desk phones"],
  WAP: ["access point", "access points"],
  webcam: ["camera", "cameras"],
};

/** What people may type for one as well, apart from its names. The server takes all of these too, and has them in internal/classify/spellings.go. */
const alsoTyped: Record<string, string[]> = {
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
};

/** Everything that somebody can type for a value, besides an s or es at the end. */
export const spellings = (filter: string, value: string): string[] => (filter === "device.type" ? [value, ...(types[value] ?? []).flatMap((name) => name ?? []), ...(alsoTyped[value] ?? [])] : [value, nameFor(filter, value)]);

/** The type that somebody means by a word, as the server reads it. */
export function typeCalled(word: string): string | undefined {
  const typed = word.trim().toLowerCase();
  const all = Object.keys(types);
  return all.find((type) => type.toLowerCase() === typed) ?? all.find((type) => spellings("device.type", type).some((w) => ["", "s", "es"].some((end) => w.toLowerCase() + end === typed)));
}

/** What to call a type. One that isn't here goes by the server's name for it. */
export const kindName = (type: string): string => types[type]?.[0] ?? type;

/** Devices of a type, without their number: "camera" or "cameras". Not set for a type that isn't here. */
export function devicesOf(type: string, n: number): string | undefined {
  const [name, many, one = name] = types[type] ?? [];
  return n === 1 ? one : many;
}

/** What to call a value of a filter in a list of them. The query and the server go on with the value itself. */
export const nameFor = (filter: string, value: string): string => (filter === "device.type" ? kindName(value) : filter === "status" ? (statuses[value] ?? value) : filter === "os" || filter === "os.probably" ? systemName(value) : filter === "virtual" ? (virtual[value] ?? hypervisors[value] ?? value) : filter === "reverse_proxy" ? (reverseProxy[value] ?? proxies[value] ?? value) : filter === "port.speed" ? speedName(value) : value);

/** The search has speeds in Mbit/s. */
const speedName = (value: string) => (/^\d+$/.test(value) ? speed(Number(value) * 1e6) : value);

const virtual: Record<string, string> = { yes: "virtual machine, or probably one", no: "not known to be one" };
const reverseProxy: Record<string, string> = { yes: "reverse proxy, or probably one", no: "not known to be one" };

const statuses: Record<string, string> = { active: "here, as far as known", stale: "not seen lately", provisional: "known only by address", retired: "hidden" };

/** What a result goes by: its name, or else an address. */
export const nameOf = (hit: Hit): string => hit.name ?? hit.addresses[0]?.ip ?? hit.macs[0] ?? called({});
