// Runs parsed queries over the sample devices, as the search index would.

import { sampleRefusals, sampleWhose } from "../../../../api/whoseSample";
import type { TextRange } from "../../../../text/untrusted";
import type { Location } from "../network";
import type { Binding, FoundWord, Service } from "../types";
import type { SampleDevice } from "./devices";
import { called, freeText, lookup, says, type SampleFilter } from "./filters";
import { contains, hasMac, parseAddress, parseMacPart, parseNetwork } from "./net";
import { vulnerabilitiesOf, vulnerabilityValues, type Known } from "./vulnerabilities";
import { forVersions, isVersion } from "../../query/build";
import { findsVisitors, type SampleAlternative, type SampleObject, type SampleTerm } from "./parse";
import { withFamilies } from "../../parts/systems";
import { withTLS } from "../../parts/protocols";
import { keysOf } from "../../parts/reverseProxy";
import { isVirtual } from "../../parts/virtual";

/** What a term can be about, apart from the device itself. */
export type Part = Binding | Service | Location;

/** Everything of a kind that a search knows about the device. */
export function parts(subject: "binding" | "service" | "location", device: SampleDevice): Part[] {
  if (subject === "binding") return searchable(device);
  return subject === "service" ? device.services : device.locations.filter((l) => !l.to);
}

/** The addresses that a search knows about: open ones, or the last one if there are none. */
export function searchable(device: SampleDevice): Binding[] {
  const open = device.bindings.filter((b) => !b.to);
  return open.length > 0 ? open : device.bindings.slice(0, 1);
}

const refusedOn = (id: string) => sampleRefusals().filter((r) => r.device?.id === id && r.kind !== "computer");

/** The values a device or a part of it has for a filter, spelled as a query spells them. */
export function valuesOf(filter: SampleFilter, device: SampleDevice, on?: Part): string[] {
  if (on && "vlanName" in on) {
    switch (filter.name) {
      case "switch":
        return [on.at.device.name];
      case "switch.port":
        return [on.at.port];
      case "vlan":
        return on.vlan === undefined ? [] : [String(on.vlan)];
      case "ap":
        return on.behind?.accessPoint ? [on.behind.device.name] : [];
      case "lldp.name":
        return on.neighbors.map((n) => n.name);
      case "port.speed":
        return on.bitsPerSecond ? [String(Math.floor(on.bitsPerSecond / 1e6))] : [];
      case "port.duplex":
        return on.duplex ? [on.duplex] : [];
      case "port.errors":
        return !on.to && device.portErrors ? [String(device.portErrors)] : [];
      case "port.description":
        return on.written ? [on.written] : [];
      default:
        return on.neighbors.flatMap((n) => n.capabilities);
    }
  }
  if (on && "space" in on) return filter.name === "aspace" ? [on.space.name] : [on.ip];
  if (on) {
    switch (filter.name) {
      case "":
      case "service.text":
        return [on.data, on.screenshot?.text ?? ""];
      case "data":
        return [on.data];
      case "has_screenshot":
        return on.source === "active" ? [String(on.screenshot !== undefined)] : [];
      case "screenshot.ocr_text":
        return on.screenshot ? [on.screenshot.text] : [];
      case "port":
      case "transport":
      case "protocol":
      case "source":
        return [String(on[filter.name])];
      case "vuln.unchecked":
        return [String(on.product !== undefined && !on.version)];
      case "vuln":
      case "vuln.kev":
      case "vuln.severity":
      case "vuln.confidence":
        return vulnerabilitiesOf(on).flatMap((v) => vulnerabilityValues(filter.name, v));
      default:
        return on.fields.filter((f) => f.filter === filter.name).map((f) => f.value);
    }
  }
  switch (filter.name) {
    case "mac":
      return device.macs.map((m) => m.mac);
    case "vendor":
      return device.macs.flatMap((m) => m.vendor ?? []);
    case "vendor.probably":
      return device.macs.flatMap((m) => m.probably?.name ?? []);
    case "note":
      return [device.edits.notes];
    case "name":
    case "hostname":
      return device.hostnames.map((h) => h.name);
    case "site":
      return device.site ? [device.site.name] : [];
    case "tag":
      return [...new Set([...device.edits.tags, ...device.ruleTags])];
    case "wifi":
      if (device.ownWifi?.still) return [device.ownWifi.name];
      return [
        ...new Set(
          device.locations.filter((l) => !l.to).flatMap(({ wifiNames = [], learnedWifiNames = [], taughtWifiNames = [], accessPointWifiNames: said = [], moreAccessPointWifiNames: more, onAccessPoint }) => {
            const byVlan = [...wifiNames, ...learnedWifiNames, ...taughtWifiNames];
            return !more && said.length === 1 && (onAccessPoint || byVlan.length === 0) ? said : byVlan;
          }),
        ),
      ];
    case "person.id":
      return [sampleWhose(device.id).person ?? []].flat(); // the sample has no account's ID in its searches
    case "person":
      return [sampleWhose(device.id).person ?? [], sampleWhose(device.id).personFullName ?? []].flat();
    case "department":
      return [sampleWhose(device.id).personDepartment ?? []].flat();
    case "ownership":
    case "use":
      return [sampleWhose(device.id)[filter.name] ?? []].flat();
    case "signin.refused":
      return refusedOn(device.id).slice(0, 1).map((r) => r.last.toISOString());
    case "signin.reason":
      return [...new Set(refusedOn(device.id).map((r) => r.reason))];
    case "device.type":
      return device.kind.type ? [device.kind.type] : [];
    case "support": {
      const date = device.facts.system?.support;
      return date && !date.probable ? [date.ended ? "ended" : date.regularEnded ? "paid" : "ending"] : [];
    }
    case "os":
    case "os.probably": {
      const { system } = device.facts;
      if (!system || (system.probably || system.several.length > 0) !== (filter.name === "os.probably")) return [];
      return [...new Set((system.key ? [system.key] : system.several).flatMap(withFamilies))];
    }
    case "virtual": {
      const { virtual } = device.facts;
      return !isVirtual(virtual) ? ["no"] : virtual.key === "other" ? ["yes"] : ["yes", virtual.key];
    }
    case "reverse_proxy": {
      const { reverseProxy } = device.facts;
      return !reverseProxy || reverseProxy.key === "no" ? ["no"] : ["yes", ...keysOf(reverseProxy)];
    }
    case "maker":
    case "model":
    case "maker.probably":
    case "model.probably": {
      const fact = device.facts[filter.name.startsWith("maker") ? "maker" : "model"];
      if (!fact || fact.probably !== filter.name.endsWith(".probably")) return [];
      return fact.several.length > 0 ? fact.several : [fact.value];
    }
    case "device.serial":
      return device.facts.serial ? [device.facts.serial.value] : [];
    case "device.asset":
      return device.facts.asset ? [device.facts.asset.value] : [];
    case "randomized":
      return device.macs.map((m) => String(m.randomized)).slice(0, 1);
    case "visitor":
      return [String(device.visitorSince !== undefined)];
    case "new":
      return [String(isNew(device))];
    case "status":
      return [device.status];
    case "arrived":
    case "first_seen":
      return [device.firstSeen.toISOString()];
    case "last_seen":
      return [device.lastSeen.toISOString()];
    case "eye":
      return [...new Set(device.bindings.flatMap((b) => b.reports.map((r) => r.eye.name)))];
    case "has_ipv6":
      return [String(searchable(device).some((b) => b.ip.includes(":")))];
    case "has_vuln":
      return [String(device.services.some((s) => vulnerabilitiesOf(s).length > 0))];
    case "all":
      return [
        ...device.hostnames.map((h) => h.name),
        ...device.macs.flatMap((m) => [m.mac, m.vendor ?? "", m.probably?.name ?? ""]),
        ...device.edits.tags,
        ...device.ruleTags,
        ...device.services.flatMap((s) => [s.data, s.protocol, ...s.fields.map((f) => f.value)]),
        device.site?.name ?? "",
      ];
    default:
      return device.dhcp.filter((d) => d.filter === filter.name).map((d) => d.value);
  }
}

/** The sample's networks have all been looked at long ago, so whoever is new has only just come. In a network for visitors, nobody is new. */
export const isNew = ({ firstSeen, status, visitorSince }: Pick<SampleDevice, "firstSeen" | "status" | "visitorSince">): boolean => !visitorSince && status !== "stale" && Date.now() - firstSeen.getTime() < 86_400_000;

const words = (s: string) => [...s.toLowerCase().matchAll(/[\p{L}\p{Nd}\p{M}]+/gu)];

/** Where the wanted words appear one after another in a text. */
export function findWords(text: string, wanted: string): TextRange[] {
  const all = words(text);
  const run = words(wanted).map((w) => w[0]);
  const found: TextRange[] = [];
  for (let i = 0; i + run.length <= all.length; i++) {
    if (run.every((w, j) => all[i + j]![0] === w)) {
      const last = all[i + run.length - 1]!;
      found.push({ start: all[i]!.index, end: last.index + last[0].length });
    }
  }
  return found;
}

/** Whether a word in a text begins with what's wanted, or has it anywhere if that's long enough. */
function hasPart(filter: SampleFilter, have: string, want: string): boolean {
  if (want.startsWith('"')) return findWords(have, want.slice(1)).length > 0;
  if (findWords(have, want).length > 0) return true;
  // Letters and digits are words of their own, and a name's domain says nothing about the device.
  const [least, inside] = filter.name === "name" || filter.name === "port.description" ? [2, 4] : [3, Infinity];
  const text = filter.name === "name" && !/\s/.test(have) ? have.split(".")[0]! : have;
  const wanted = words(want).map((w) => w[0]);
  const last = wanted.at(-1)!;
  const split = [text, text.replace(/(\p{L})(?=\p{Nd})|(\p{Nd})(?=\p{L})|(\p{Ll})(?=\p{Lu})/gu, "$& ")].map((t) => words(t).map((w) => w[0]));
  const begins = split.some((all) => all.some((_, i) => wanted.every((w, j) => (j < wanted.length - 1 ? all[i + j] === w : all[i + j]?.startsWith(w)))));
  return (begins && (wanted.length > 1 || last.length >= least)) || (wanted.length === 1 && last.length >= inside && split[0]!.some((w) => w.includes(last)));
}

// As in hostindex.named, the name alone selects reports with a version. "jQuery" never selects "jQuery UI".
const withVersion = /^.+ \d\S*$/;
function namedVersion(have: string, want: string): boolean {
  if (new TextEncoder().encode(want).length > 100) return have === want;
  if (withVersion.test(want)) return isVersion(have, want);
  return have.startsWith(want + " ") && /^\d[^ ]*$/.test(have.slice(want.length + 1));
}

function equal(filter: SampleFilter, have: string, want: string): boolean {
  const [a, b] = [have.toLowerCase(), want.toLowerCase()];
  if (filter.name === "http.component_version") return namedVersion(a, b);
  switch (filter.type) {
    case "words":
    case "text":
    case "everything":
      return findWords(have, want.replace(/^"/, "")).length > 0;
    case "name":
      return a === b || a.endsWith(`.${b}`) || a.split(".")[0] === b;
    case "ref":
      return a === b || a === b.replace(/^[a-z]+_/, "");
    case "net": {
      const [network, address] = [parseNetwork(want), parseAddress(have)];
      return !!network && !!address && contains(network, address);
    }
    case "time":
      return have.startsWith(want);
    case "mac":
      return hasMac(a, b);
    case "part":
      return hasPart(filter, have, want);
    case "exact":
      return have === want;
    default:
      return forVersions.test(filter.name) ? isVersion(have, want) : a === b;
  }
}

const units: Record<string, number> = { m: 60_000, h: 3_600_000, d: 86_400_000, w: 604_800_000 };

function compares(filter: SampleFilter, have: string, { op, value }: SampleTerm["bounds"][number], now: number): boolean {
  let [a, b] = [Number(have), Number(value)];
  if (filter.type === "time") {
    const age = /^(\d+)([mhdw])$/.exec(value);
    a = age ? (filter.ahead ? Date.parse(have) - now : now - Date.parse(have)) : Date.parse(have);
    b = age ? Number(age[1]) * units[age[2]!]! : Date.parse(value);
  }
  return op === "<" ? a < b : op === "<=" ? a <= b : op === ">" ? a > b : a >= b;
}

/** The part of a MAC address that a bare word can be. */
function macIn(word: string): string | undefined {
  return /^"|:/.test(word) || word.split("-").length === 2 ? undefined : parseMacPart(word);
}

/** Where a device has a bare word, apart from what its services say. */
function foundIn(word: string, device: SampleDevice): FoundWord[] {
  const [names, notes] = [lookup("name")!, lookup("note")!];
  const last = words(word).at(-1)![0];
  const mark = (text: string, part = last) => {
    const start = text.toLowerCase().indexOf(part);
    return start < 0 ? undefined : { start, end: start + part.length };
  };
  const all: FoundWord[] = [];
  const name = [...(device.name ? [device.name] : []), ...device.hostnames.map((h) => h.name)].find((n) => hasPart(names, n, word));
  if (name) all.push({ place: "name", text: name, mark: mark(name) });
  if (hasPart(notes, device.edits.notes, word)) {
    const at = mark(device.edits.notes)?.start ?? 0;
    const from = at <= 40 ? 0 : device.edits.notes.indexOf(" ", at - 40) + 1;
    const cut = device.edits.notes.slice(from, at + last.length + 40);
    const text = `${from > 0 ? "…" : ""}${cut}${from + cut.length < device.edits.notes.length ? "…" : ""}`;
    all.push({ place: "note", text, mark: mark(text) });
  }
  const part = macIn(word);
  const mac = part && device.macs.find((m) => hasMac(m.mac, part))?.mac;
  if (mac) all.push({ place: "mac", text: mac, mark: mark(mac, part.replace("·", "")) });
  for (const place of ["maker", "model"] as const) {
    const text = valuesOf(lookup(place)!, device, undefined).find((value) => hasPart(notes, value, word)); // it's found like a note
    if (text) all.push({ place, text, mark: mark(text) });
  }
  const port = lookup("port.description")!;
  const text = device.locations.find((l) => !l.to && l.written && hasPart(port, l.written, word))?.written;
  if (text) all.push({ place: "port", text, mark: mark(text) });
  return all;
}

const site = lookup("http.host")!;
const saysIt = (word: string, device: SampleDevice) => device.services.filter((s) => [says, site].some((filter) => valuesOf(filter, device, s).some((text) => equal(filter, text, word))));

/** Whether a bare word is what a device is called, or what one of its services says. */
function fitsWord(term: SampleTerm, device: SampleDevice): boolean {
  const word = term.values[0]!;
  const is =
    foundIn(word, device).length > 0 ||
    device.edits.tags.some((tag) => hasPart(lookup("note")!, tag, word)) || // tags are found like notes
    (term.filter === freeText && saysIt(word, device).length > 0);
  return is !== term.negated;
}

function holds(term: SampleTerm, device: SampleDevice, on: Part | undefined, now: number): boolean {
  if (term.filter.type === "plain") return fitsWord(term, device);
  const values = valuesOf(term.filter, device, on);
  // http.component:"jQuery 3" also checks the versions, without mixing them into the name facet.
  if (term.filter.name === "http.component" && on && "fields" in on) {
    const versions = term.values.filter((v) => withVersion.test(v));
    if (on.fields.some((f) => f.filter === "http.component_version" && versions.some((v) => namedVersion(f.value.toLowerCase(), v.toLowerCase())))) return !term.negated;
  }
  // A query can have the switch's ID as well.
  if (term.filter.name === "switch" && on && "vlanName" in on) values.push(on.at.device.id);
  // "http+ssl" is http, on a service that uses TLS.
  if (term.filter.name === "protocol" && on && "fields" in on && on.fields.some((f) => f.filter === "has_ssl" && f.value === "true")) values.push(`${on.protocol}${withTLS}`);
  if (term.filter.name === "ap" && on && "vlanName" in on && on.behind?.accessPoint) values.push(on.behind.device.id);
  return fits(term, values, now);
}

function fits(term: SampleTerm, values: string[], now: number): boolean {
  const found = values.some(
    (have) =>
      (term.values.length === 0 || term.values.some((want) => equal(term.filter, have, want))) &&
      term.bounds.every((bound) => compares(term.filter, have, bound, now)),
  );
  return found !== term.negated;
}

/** The parts of the device that an object of the query describes. */
function matching(object: SampleObject, device: SampleDevice, now: number): Part[] {
  if (object.subject === "vulnerability") return []; // those are inside services
  return parts(object.subject, device).filter(
    (one) =>
      object.terms.every((term) => holds(term, device, one, now)) &&
      object.present.every((inner) => has(inner, one as Service, now)) &&
      !object.absent.some((inner) => has(inner, one as Service, now)),
  );
}

/** Whether a service has a vulnerability like that. */
const has = (object: SampleObject, service: Service, now: number): boolean =>
  vulnerabilitiesOf(service).some((v: Known) => object.terms.every((term) => fits(term, vulnerabilityValues(term.filter.name, v), now)));

export interface Match {
  /** The addresses, services and switch ports the query was looking for. */
  objects: Set<Part>;
  /** Free text that was found in services. */
  text: string[];
  /** Where bare words were found otherwise, unless the page shows that anyway. */
  found: FoundWord[];
  /** How well the device's name fits them. */
  rank: number;
}

export function evaluate(ways: SampleAlternative[], device: SampleDevice, now: number): Match | undefined {
  const match: Match = { objects: new Set(), text: [], found: [], rank: 0 };
  let any = false;
  for (const way of ways) {
    if (device.visitorSince && !findsVisitors(way)) continue;
    const present = way.present.map((o) => matching(o, device, now));
    if (
      way.device.every((t) => holds(t, device, undefined, now)) &&
      present.every((found) => found.length > 0) &&
      way.absent.every((o) => matching(o, device, now).length === 0)
    ) {
      any = true;
      present.flat().forEach((o) => match.objects.add(o));
      for (const term of way.present.flatMap((o) => o.terms)) {
        if (!term.negated && (term.filter === says || /^(data|service\.text)$/.test(term.filter.name))) match.text.push(...term.values.map((v) => v.replace(/^"/, "")));
      }
      for (const { values, negated, filter } of way.device.filter((t) => t.filter.type === "plain")) {
        if (negated) continue;
        const word = values[0]!;
        if (filter !== called) for (const service of saysIt(word, device)) match.objects.add(service), match.text.push(word.replace(/^"/, ""));
        match.found.push(...foundIn(word, device).filter((f) => f.text !== device.name && !match.found.some((o) => o.place === f.place && o.text === f.text)));
        const [plain, first] = [word.replace(/^"/, "").toLowerCase(), (device.name ?? "").toLowerCase().split(".")[0]!];
        match.rank += first === plain ? 2 : words(first).some((w) => w[0].startsWith(plain)) ? 1 : 0;
      }
    }
  }
  return any ? match : undefined;
}
