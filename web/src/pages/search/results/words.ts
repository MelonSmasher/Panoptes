import type { ParsedQuery, Term } from "../data/types";
import { elsewhere } from "../parts/affected";
import { devicesOf, nameFor } from "../parts/names";
import { systemName } from "../parts/systems";
import { protocolName } from "../parts/protocols";
import { hypervisors } from "../parts/virtual";
import { proxies } from "../parts/reverseProxy";

/** What a filter with one value says about a device, in the words after "devices". */
const phrases: Record<string, (value: string) => string> = {
  port: (v) => `with port ${v} open`,
  protocol: (v) => `that speak ${protocolName(v)}`,
  product: (v) => `with ${v}`,
  "service.os": (v) => `with ${v} on a port`,
  os: (v) => `that run ${systemName(v)}`,
  "os.probably": (v) => `that probably run ${systemName(v)}`,
  reverse_proxy: (v) => `that are or probably are reverse proxies running ${proxies[v] ?? v}`,
  virtual: (v) => `that are or probably are virtual machines on ${hypervisors[v] ?? v}`,
  maker: (v) => `made by ${v}`,
  "maker.probably": (v) => `probably made by ${v}`,
  model: (v) => `with ${v} in their model`,
  vendor: (v) => `whose MAC address is registered to ${v}`,
  "vendor.probably": (v) => `probably made by ${v}`,
  "device.asset": (v) => `with the asset ID ${v}`,
  "device.serial": (v) => `with the serial number ${v}`,
  "device.type": (v) => `of the type ${v}`,
  site: (v) => `at ${v}`,
  tag: (v) => `tagged ${v}`,
  switch: (v) => `on ${v}`,
  ap: (v) => `connected through ${v}`,
  "switch.port": (v) => `on port ${v}`,
  "port.speed": (v) => `on a switch port at ${nameFor("port.speed", v)}`,
  "port.duplex": (v) => `on a switch port in ${v} duplex`,
  "port.errors": (v) => `on a switch port with ${v} errors in 7 days`,
  "port.description": (v) => `with ${v} written on their switch port`,
  vlan: (v) => `in VLAN ${v}`,
  wifi: (v) => `on the Wi-Fi ${v}`,
  net: (v) => `in ${v}`,
  aspace: (v) => `in ${v}`,
  hostname: (v) => `called ${v}`,
  name: (v) => `with ${v} in their name`,
  note: (v) => `with ${v} in their notes`,
  vuln: (v) => `that may have ${v}`,
};

const whole: Record<string, string> = {
  "reverse_proxy:yes": "that are or probably are reverse proxies",
  "reverse_proxy:no": "that aren't known to be reverse proxies",
  "virtual:yes": "that are or probably are virtual machines",
  "virtual:no": "that aren't known to be virtual machines",
  "support:ended": "whose support has ended",
  "support:ending": "whose regular support ends in the next six months",
  "support:paid": "where regular support has ended and paid updates for businesses remain",
  "new:true": "that turned up in the last 24 hours",
  "first_seen:<24h": "first seen in the last 24 hours",
  "status:stale": "not seen lately",
  "status:active": "that are here, as far as anybody knows",
  "status:provisional": "known only by address",
  "vuln.kev:true": `that may have ${elsewhere}`,
  "has_vuln:true": "that may have a known vulnerability",
  "randomized:true": "with a randomized MAC address",
  "ssl.cert.expired:true": "with an expired certificate",
  "ssh.shared:true": "with the same SSH host key as others",
};

const mostTerms = 3;

/** The one value that a term asks for. Lists, comparisons and wildcards take more words than there's room for. */
function valueOf({ text, filter }: Term): string | undefined {
  if (!text.startsWith(`${filter}:`)) return undefined;
  const value = text.slice(filter.length + 1);
  return /^"((?:[^"\\]|\\.)*)"$/.exec(value)?.[1]?.replace(/\\(.)/g, "$1") ?? (/^[^\s,<>=*"]+$/.test(value) ? value : undefined);
}

function phrase(term: Term): string | undefined {
  const value = valueOf(term);
  return whole[term.text] ?? (value === undefined ? undefined : phrases[term.filter]?.(value));
}

/** The same about a single device. */
const verbs: Record<string, string> = { are: "is", speak: "speaks", "likely have": "likely has" };
const ofOne = (said: string) => said
  .replace(/^that are or probably are reverse proxies\b/, "that is or probably is a reverse proxy")
  .replace(/^that aren't known to be reverse proxies$/, "that isn't known to be a reverse proxy")
  .replace(/^that are or probably are virtual machines\b/, "that is or probably is a virtual machine").replace(/^that aren't known to be virtual machines$/, "that isn't known to be a virtual machine").replace(/^that (are|speak|likely have)\b/, (_, verb: string) => `that ${verbs[verb]}`).replace(/ (in|on) their (name|notes|switch port)$/, " $1 its $2");

/**
 * What a query finds, after its number: "devices with port 3389 open". Only for queries that a few
 * words can say, and never half of one. The query itself is right above it.
 */
export function headline(parsed: ParsedQuery, devices: number): string {
  const noun = devices === 1 ? "device" : "devices";
  const [way, ...others] = parsed.alternatives;
  if (!way) return noun;
  // A vulnerability is always one of a service's. If that's all that's asked about the service, it's as good as the device's.
  const plain = way.present.flatMap((o) => (o.terms.length === 0 && !o.absent?.length && o.present?.length ? o.present : [o]));
  const asked = [...way.device, ...plain.flatMap((o) => o.terms)].filter((t) => !t.implied);
  // Only about how sure the others are, if there are others about vulnerabilities.
  const sure = asked.find((t) => t.text === "vuln.confidence:likely" && asked.some((o) => o !== t && /^(vuln|vuln\.kev|has_vuln)$/.test(o.filter)));
  const terms = asked.filter((t) => t !== sure);
  if (terms.length === 0 && way.present.length + way.absent.length + others.length === 0) return noun;
  const deeper = plain.some((o) => (o.present?.length ?? 0) + (o.absent?.length ?? 0) > 0);
  // "3 cameras", and not "3 devices of the type camera".
  const kind = terms.find((t) => t.filter === "device.type");
  const called = kind && devicesOf(valueOf(kind) ?? "", devices);
  const said = terms.filter((t) => !called || t !== kind).map(phrase).map((s) => (sure ? s?.replace("may have", "likely have") : s));
  const possible = others.length === 0 && way.absent.length === 0 && !deeper && terms.length <= mostTerms && said.every((s) => s !== undefined);
  if (!possible) return `${noun} ${devices === 1 ? "matches" : "match"}`;
  // What says something about the port reads best at the end.
  const inOrder = said.map((s) => s!).toSorted((a, b) => Number(a.endsWith("open")) - Number(b.endsWith("open")));
  return `${[called ?? noun, ...inOrder.map(devices === 1 ? ofOne : (s) => s)].join(" ")}`;
}
