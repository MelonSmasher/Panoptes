import { sampleWhose } from "../../../../api/whoseSample";
import { Code, ConnectError } from "@connectrpc/connect";
import { askedCves } from "../../parts/askedCves";
import type { SwitchPorts } from "../network";
import type { Count, CountRequest, DeviceChanges, Fact, Facet, Hit, Json, SearchApi, SearchResult } from "../types";
import { sampleDevices, type SampleDevice } from "./devices";
import { evaluate, findWords, isNew, parts, searchable, valuesOf, type Match } from "./evaluate";
import { filters, lookup } from "./filters";
import { parseQuery, type SampleQuery } from "./parse";
import { breakDown } from "./report";
import { sampleAddresses } from "./addresses";
import { sampleMany } from "./many";
import { sampleSame } from "./same";
import { sampleSaved } from "./saved";
import { sampleScans } from "./scans";
import { sampleDays, sampleOccupancy } from "./occupancy";
import { connectedTo, plugIn } from "./switches";
import { sampleWaiting } from "./waiting";
import { askedOf, sampleVulnerabilities, vulnerabilitiesOf, worstOf } from "./vulnerabilities";
import { proxies } from "../../parts/reverseProxy";
import { hypervisors, isVirtual } from "../../parts/virtual";

const timelinePage = 12;
const servicesShown = 4;

/**
 * Answers from made-up devices, kept in memory. Edits last until the page is reloaded. An empty
 * one is like a new installation, which hasn't found any.
 */
export function createSampleApi(now = Date.now(), empty = false, full = false, everyPort = false): SearchApi {
  const all = empty ? [] : sampleDevices(now, full);
  const [devices, hidden] = [all.filter((d) => !d.hidden), all.filter((d) => d.hidden)];
  if (everyPort) {
    const tank = all.find((d) => d.name === "tank");
    tank?.timeline.unshift({ kind: "ports_found", at: new Date(now - 40 * 60_000), ports: [{ port: 41_235, protocol: "http", label: "Transmission 4.0.6" }, { port: 50_022, protocol: "ssh", label: "" }, { port: 51_413, protocol: "", label: "" }], total: 3 });
  }
  const { switches, ports } = empty ? { switches: [], ports: new Map<string, SwitchPorts>() } : plugIn(devices, now, full);
  // The first switch as it was before somebody added it again. It's out of service, so only its own page knows it.
  const [office] = switches;
  if (office) {
    const was = new Date(now - 12 * 86_400_000);
    switches.push({ ...structuredClone(office), id: "dev_sw_office_before", name: "sw-office-old", status: "stale", lastSeen: was, polled: false, bindings: [], hostnames: [{ name: "sw-office-old", primary: true, reports: [] }] });
    ports.set("dev_sw_office_before", { ...structuredClone(ports.get(office.id)!), name: "sw-office-old", portsRead: was, hostsRead: was });
  }

  // People can say that two of them are one.
  const { find, ...same } = sampleSame(devices, (id) => {
    const device = [...devices, ...hidden, ...switches].find((d) => d.id === id);
    if (!device) throw new ConnectError(`There's no device with the ID ${id}. It may have been removed.`, Code.NotFound);
    return device;
  });

  function run(query: string) {
    const read = parseQuery(query);
    const found: { device: SampleDevice; match: Match }[] = [];
    if (read.parsed.errors.length === 0) {
      for (const device of devices) {
        const match = evaluate(read.alternatives, device, now);
        if (match) found.push({ device, match });
      }
    }
    found.sort((a, b) => b.match.rank - a.match.rank || b.device.lastSeen.getTime() - a.device.lastSeen.getTime());
    return { read, found };
  }

  function counted({ read, found }: ReturnType<typeof run>, request: CountRequest): Count {
    const facets = request.facets.map(({ filter: name, size }): Facet => {
      const filter = lookup(name);
      if (!filter?.facet) throw new ConnectError(`${name} isn't a facet`, Code.InvalidArgument);
      const devicesWith = new Map<string, number>();
      for (const { device, match } of found) {
        const objects = filter.subject === "device" || filter.subject === "vulnerability" ? [undefined] : parts(filter.subject, device);
        const wanted = objects.filter((o) => o && match.objects.has(o));
        const values = new Set((wanted.length > 0 ? wanted : objects).flatMap((o) => valuesOf(filter, device, o)));
        for (const value of values) devicesWith.set(value, (devicesWith.get(value) ?? 0) + 1);
      }
      const buckets = [...devicesWith].map(([value, n]) => ({ value, devices: n }));
      buckets.sort((a, b) => b.devices - a.devices || (a.value < b.value ? -1 : 1));
      return { filter: filter.name, buckets: buckets.slice(0, size) };
    });
    return { parsed: read.parsed, devices: found.length, facets };
  }

  function hits(query: string): Hit[] {
    return run(query).found.map(({ device, match }) => hit(device, match));
  }

  return {
    ...sampleSaved(empty),
    ...same,
    ...sampleAddresses(devices, now),
    async declineTag(ruleId, deviceId, declined) {
      const device = find(deviceId);
      const rule = device.automaticTags.find((a) => a.ruleId === ruleId);
      if (!rule) throw new ConnectError("there's no such automatic tag", Code.NotFound);
      device.automaticTags = device.automaticTags.map((a) => (a === rule ? { ...a, declined, since: new Date() } : a));
      device.ruleTags = declined ? device.ruleTags.filter((tag) => tag !== rule.tag) : [...device.ruleTags, rule.tag].toSorted();
    },
    ...sampleMany(devices, (query) => run(query).found.map(({ device }) => device.id), () => new Date()),
    ...sampleScans(find, now),
    ...sampleVulnerabilities(find, now, empty, devices),
    async report({ query, filters: by, size }) {
      const result = run(query);
      const source = {
        facets: (request: CountRequest) => counted(run(request.query), request).facets,
        times: (query: string, name: string) =>
          run(query).found.flatMap(({ device }) => {
            const filter = lookup(name)!;
            const values = filter.subject === "service" ? device.services.flatMap((s) => valuesOf(filter, device, s)) : valuesOf(filter, device);
            return values.length > 0 ? [Math.min(...values.map((v) => Date.parse(v)))] : [];
          }),
        isTime: (name: string) => lookup(name)?.type === "time",
      };
      return {
        parsed: result.read.parsed,
        devices: result.found.length,
        breakdown: result.read.parsed.errors.length > 0 ? undefined : breakDown(source, query, by, size),
      };
    },
    exportUrl: ({ query, format, per }) => download(hits(query), format, per),
    filters: async () => filters,
    systems: async () => sampleSystems.map(([key, name]) => ({ key: key!, name: name! })),
    parse: async (query) => parseQuery(query).parsed,
    count: async (request) => counted(run(request.query), request),
    async search(request): Promise<SearchResult> {
      const result = run(request.query);
      const start = (request.page - 1) * request.pageSize;
      return {
        ...counted(result, request),
        hits: result.found.slice(start, start + request.pageSize).map(({ device, match }) => hit(device, match, askedCves(result.read.parsed))),
        lastPage: Math.max(1, Math.ceil(result.found.length / request.pageSize)),
        onlyHolder: onlyHolder(result.read, result.found.map((f) => f.device)),
        namedBy: result.found.length === 0 ? namedBy(result.read, ports) : undefined,
        exportLimit: 10_000,
        namesFirst: result.read.alternatives.some((way) => way.device.some((t) => t.filter.type === "plain" && !t.negated)),
      };
    },
    device: async (id) => structuredClone(find(id)),
    waiting: async (filter) => (empty ? { total: 0, ranges: [], routers: [], addresses: [] } : sampleWaiting(now, filter)),
    async connected(id) {
      const ap = find(id);
      if (!ap.accessPoint) throw new ConnectError("this device isn't an access point, as far as anybody knows", Code.FailedPrecondition);
      return structuredClone(connectedTo(ap, devices, ports, now));
    },
    async switchPorts(id) {
      const found = ports.get(find(id).id);
      if (!found) throw new ConnectError("this device isn't read over SNMP", Code.FailedPrecondition);
      return structuredClone(found);
    },
    async previewDeletion(id) {
      const { name = "", firstSeen, lastSeen, polled, bindings, services, timeline } = find(id);
      return {
        name, firstSeen, lastSeen, ownedAddresses: [], partNames: [], inUse: false, ownershipRevision: "preview", parts: [], inSettings: polled, returns: false, hereLately: now - lastSeen.getTime() < 86_400_000, addresses: new Set(bindings.map((b) => b.ip)).size, services: services.length,
        screenshots: services.filter((s) => s.screenshot).length, events: timeline.length, alerts: 0, mentions: devices.filter((d) => d.timeline.some((e) => e.kind === "address_contested" && e.others.some((o) => o.id === id))).length,
      };
    },
    async deleteDevice(id) {
      for (const all of [devices, hidden]) {
        const at = all.findIndex((d) => d.id === id);
        if (at >= 0) all.splice(at, 1);
      }
      return { staysDeleted: true, journalFailed: false };
    },
    async hidden({ search, page, pageSize, visitors }) {
      const words = search.toLowerCase().split(/\s+/).filter(Boolean);
      const fits = (d: SampleDevice, word: string) => {
        const digits = word.replace(/[:.\-·]/g, "");
        return (
          d.hostnames.some((h) => h.name.toLowerCase().includes(word)) || d.bindings.some((b) => b.ip === word || (/^\d+(\.\d+){1,2}\.?$/.test(word) && b.ip.startsWith(`${word.replace(/\.$/, "")}.`))) ||
          (/^[0-9a-f]{4,12}$/.test(digits) && d.macs.some((m) => m.mac.replaceAll(":", "").includes(digits)))
        );
      };
      const fitting = hidden.filter((d) => words.every((word) => fits(d, word)));
      const found = fitting.filter((d) => visitors === undefined || visitors === (d.visitorSince !== undefined)).sort((a, b) => b.hidden!.getTime() - a.hidden!.getTime());
      return {
        devices: found.slice((page - 1) * pageSize, page * pageSize).map((d) => ({
          id: d.id, name: d.name ?? d.bindings[0]?.ip ?? "", mac: d.macs[0]?.mac, vendor: d.macs[0]?.vendor, randomized: d.macs.some((m) => m.randomized), ip: d.bindings[0]?.ip, space: d.bindings[0]?.space, lastSeen: d.lastSeen, hidden: d.hidden!,
        })),
        total: found.length,
        lastPage: Math.max(1, Math.ceil(found.length / pageSize)),
        visitors: fitting.filter((d) => d.visitorSince).length,
      };
    },
    occupancy: async () => (empty ? { ranges: [], more: 0, offline: [], unwatched: [] } : sampleOccupancy(devices, now)),
    days: async (id) => sampleDays(find(id), now),
    document: async (id) => document(find(id)),
    async timeline(id, cursor = "0") {
      const { timeline } = find(id);
      const end = Number(cursor) + timelinePage;
      return { entries: timeline.slice(Number(cursor), end), next: end < timeline.length ? String(end) : undefined };
    },
    async update(id, { addTags = [], removeTags = [], revision: _, ...changes }) {
      const device = find(id);
      const fields = [...Object.keys(changes), ...(addTags.length + removeTags.length > 0 ? ["tags"] : [])];
      device.edits.tags = [...device.edits.tags.filter((tag) => !removeTags.includes(tag)), ...addTags].toSorted();
      Object.assign(device.edits, changes);
      if (changes.name !== undefined) device.name = changes.name || device.hostnames.find((h) => h.primary)?.name;
      if (changes.type !== undefined) device.kind.type = changes.type || device.kind.workedOut;
      correct(device, changes);
      device.timeline.unshift({ kind: "edited", at: new Date(), by: "you", fields });
      return structuredClone(device);
    },
  };
}

/** Some of the server's. */
const sampleSystems = [["android", "Android"], ["debian", "Debian"], ["linux", "Linux"], ["macos", "macOS"], ["windows", "Windows"]];

/** Puts what somebody says in place of what the rules say. Once it's taken back, the server's rules look at the device again. */
function correct(device: SampleDevice, { maker, model, system, virtual, reverseProxy }: DeviceChanges): void {
  const said = (value: string): Fact => ({ value, several: [], probably: false, from: "person", reasons: [] });
  const facts = (device.worked ??= device.facts);
  const next = { ...device.facts };
  if (maker !== undefined) next.maker = maker ? said(maker) : facts.maker;
  if (model !== undefined) next.model = model ? said(model) : facts.model;
  if (system !== undefined) {
    const [key, name] = sampleSystems.find(([k]) => k === system) ?? [];
    next.system = key ? { ...said(name!), key, version: "", builtOn: "", builtOnVersion: "", product: false } : facts.system;
  }
  if (virtual !== undefined) next.virtual = virtual ? { ...said(hypervisors[virtual] ?? ""), key: virtual, onProbably: false, reasons: facts.virtual?.reasons ?? [] } : facts.virtual;
  if (reverseProxy !== undefined) next.reverseProxy = reverseProxy ? { ...said(proxies[reverseProxy] ?? ""), key: reverseProxy, reasons: facts.reverseProxy?.reasons ?? [] } : facts.reverseProxy;
  device.facts = next;
}

/** A file with the devices or their services in it, as an address. The server makes a better one. */
function download(hits: Hit[], format: "csv" | "json", per: "device" | "service"): string {
  const devices = hits.map((h) => ({ id: h.id, name: h.name ?? "", status: h.status, site: h.site?.name ?? "", ip: h.addresses.map((a) => a.ip).join(" ") }));
  const rows =
    per === "device"
      ? devices
      : hits.flatMap((h, i) => h.services.map(({ service: s }) => ({ ...devices[i]!, port: s.port, transport: s.transport, protocol: s.protocol, product: s.product ?? "" })));
  const cell = (value: unknown) => `"${String(value).replace(/^[=+@-]/, "'$&").replaceAll('"', '""')}"`;
  const csv = [Object.keys(rows[0] ?? {}).join(","), ...rows.map((row) => Object.values(row).map(cell).join(","))].join("\r\n");
  return format === "json" ? `data:application/json,${encodeURIComponent(JSON.stringify(rows))}` : `data:text/csv,${encodeURIComponent(csv)}`;
}

/** The one switch that has the address in one of its VLANs. */
function namedBy({ address }: SampleQuery, ports: Map<string, SwitchPorts>): string | undefined {
  const all = [...ports].filter(([, of]) => address !== undefined && of.vlans.some((v) => v.addresses.some((a) => a.address.startsWith(`${address}/`))));
  return all.length === 1 ? all[0]![0] : undefined;
}

function onlyHolder({ address }: SampleQuery, found: SampleDevice[]): string | undefined {
  return address !== undefined && found.length === 1 ? found[0]!.id : undefined;
}

function hit(device: SampleDevice, match: Match, cves: string[] = []): Hit {
  const first = <T>(all: T[], matched: (one: T) => boolean) => [...all.filter(matched), ...all.filter((o) => !matched(o))];
  return {
    id: device.id,
    name: device.name,
    status: device.status,
    site: device.site,
    vendors: [...new Set(device.macs.flatMap((m) => m.vendor ?? []))],
    probableVendors: device.macs.flatMap((m) => m.probably?.name ?? []),
    randomized: device.macs.some((m) => m.randomized),
    type: device.kind.type || undefined,
    // A result only says that it's one, as the server does.
    facts: isVirtual(device.facts.virtual) ? device.facts : { ...device.facts, virtual: undefined },
    hasVuln: device.services.some((s) => vulnerabilitiesOf(s).length > 0),
    worstVulnerability: worstOf(device.services),
    asked: askedOf(device.services, cves),
    macs: device.macs.map((m) => m.mac),
    tags: device.edits.tags,
    ruleTags: device.ruleTags,
    ...sampleWhose(device.id),
    firstSeen: device.firstSeen,
    lastSeen: device.lastSeen,
    remembered: device.remembered,
    notWatched: device.notWatched,
    isNew: isNew(device),
    addresses: first(searchable(device), (b) => match.objects.has(b)).map((b) => ({
      ip: b.ip,
      space: b.space,
      lastKnown: b.to !== undefined,
      contested: b.contested,
      matched: match.objects.has(b),
    })),
    addressCount: searchable(device).length,
    locations: device.locations.filter((l) => !l.to).map((l) => ({ switch: l.at.device, port: l.at.port, vlan: l.vlan, matched: match.objects.has(l), behind: l.behind })),
    // What answers says more about a device than what it announces.
    services: first(device.services.toSorted((a, b) => (a.source < b.source ? -1 : a.source > b.source ? 1 : 0)), (s) => match.objects.has(s))
      .slice(0, servicesShown)
      .map((service) => {
        const matched = match.objects.has(service);
        return { service, matched, marks: matched ? match.text.flatMap((t) => findWords(service.data, t)) : [] };
      }),
    serviceCount: device.services.length,
    moreOpen: 0,
    found: match.found,
    open: device.services
      .filter((s) => s.source === "active")
      .map((s) => ({
        port: s.port,
        transport: s.transport,
        matched: match.objects.has(s),
        wrong: vulnerabilitiesOf(s).some((v) => v.exploited) ? ("exploited" as const) : s.noLogin ? ("login" as const) : s.certificate?.expired ? ("certificate" as const) : undefined,
      }))
      .sort((a, b) => a.port - b.port),
  };
}

/** The document the index would have, following package hostindex's mapping. */
function document(device: SampleDevice): Json {
  const ref = ({ id, name }: { id: string; name: string }) => ({ id, name });
  const nest = (fields: { filter: string; value: string }[]) => {
    const out: { [key: string]: Json } = {};
    for (const { filter, value } of fields) {
      const [group = "", ...rest] = filter.split(".");
      out[group] = { ...(out[group] as object | undefined), [rest.join(".")]: value };
    }
    return out;
  };
  return {
    org_id: "org_sample",
    status: device.status,
    hostname: device.hostnames.map((h) => h.name),
    mac: device.macs.map((m) => m.mac),
    vendor: device.macs[0]?.vendor ?? null,
    probable_vendor: device.macs[0]?.probably?.name ?? null,
    randomized: device.macs.some((m) => m.randomized),
    has_ipv6: searchable(device).some((b) => b.ip.includes(":")),
    site: device.site ? ref(device.site) : null,
    eye: [...new Map(device.bindings.flatMap((b) => b.reports.map((r) => [r.eye.id, ref(r.eye)] as const))).values()],
    tag: device.edits.tags,
    rule_tags: device.ruleTags,
    ...sampleWhose(device.id),
    first_seen: device.firstSeen.toISOString(),
    last_seen: device.lastSeen.toISOString(),
    ...nest(device.dhcp),
    bindings: searchable(device).map((b) => ({ ip: b.ip, aspace: ref(b.space), state: b.to ? "last_known" : "open" })),
    services: device.services.map((s) => ({
      port: s.port, transport: s.transport, protocol: s.protocol, source: s.source, data: s.data, ...nest(s.fields),
    })),
  };
}
