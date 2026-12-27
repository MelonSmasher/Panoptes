import { called, speed } from "../../../parts/words";
import type { Hit } from "../data/types";
import { systemName } from "./systems";
import { proxies } from "./reverseProxy";
import { hypervisors } from "./virtual";

/**
 * What people call the types of devices, which are Nmap's: its name, and several of them. If one of
 * them isn't called like the type itself, that's third.
 */
export const types: Record<string, [name: string, many: string, one?: string]> = {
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

/** What to call a VLAN beside its number. Switches name them VLAN0102 by themselves, which says the number once more. */
export const nameBeside = (id: number, name: string): string => (new RegExp(`^vlan[ _-]?0*${id}$`, "i").test(name) ? "" : name);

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

export const statuses: Record<string, string> = { active: "here, as far as known", stale: "not seen lately", provisional: "known only by address", retired: "hidden" };

/** What a result goes by: its name, or else an address. */
export const nameOf = (hit: Hit): string => hit.name ?? hit.addresses[0]?.ip ?? hit.macs[0] ?? called({});
