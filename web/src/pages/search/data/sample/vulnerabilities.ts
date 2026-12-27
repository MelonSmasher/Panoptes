// Made-up vulnerabilities of made-up versions. No CVE has a number like these.

import { Code, ConnectError } from "@connectrpc/connect";
import type { Hit, Service } from "../types";
import type { DeviceVulnerabilities, NetworkUpdate, Severity, SoftwareByName, Suppression, Update, UpdateDevices, Vulnerability, VulnerabilityApi, VulnerabilityByName } from "../vulnerabilities";
import type { SampleDevice } from "./devices";

export interface Known {
  id: string;
  /** What has it: the product, and the versions from the first up to but not including the second. */
  product: string;
  before: string;
  versions: string[];
  severity: Severity;
  score?: number;
  epss?: number;
  exploited?: Vulnerability["exploited"];
  description: string;
  caveat?: string;
  /** What the vendor says instead, if it doesn't agree with the NVD. Or else, the vendor is all there is. */
  vendor?: string[];
}

const packaged = "It comes from a distribution, which may have repaired it without changing the version.";

const all: Known[] = [
  {
    id: "CVE-2999-10001", product: "nginx", before: "1.25.3", versions: ["1.24.0"], severity: "critical", score: 9.8, epss: 0.94,
    exploited: { since: "2026-11-30", action: "Install the update, or stop using the product.", ransomware: true },
    description: "A made-up flaw in how requests are read lets somebody on the network run their own programs on the server, without signing in.",
  },
  {
    id: "CVE-2999-10002", product: "Grafana", before: "11.2.2", versions: ["11.2.0"], severity: "critical", score: 9.4, epss: 0.31,
    description: "A made-up mistake in an experimental feature lets anyone who can sign in read files on the server.",
  },
  {
    id: "CVE-2999-10003", product: "nginx", before: "1.26.0", versions: ["1.24.0"], severity: "high", score: 7.5, epss: 0.02,
    description: "A made-up request makes the server use all of its memory until it stops answering.",
  },
  {
    id: "CVE-2999-10004", product: "OpenSSH", before: "9.3", versions: ["9.2p1", "8.4p1"], severity: "high", score: 8.1, epss: 0.006, caveat: packaged,
    description: "A made-up race between two connections, which somebody patient could win.",
  },
  {
    id: "CVE-2999-10005", product: "lighttpd", before: "1.4.67", versions: ["1.4.59"], severity: "medium", score: 5.3,
    description: "A made-up header shows a few bytes of the server's memory. <b>This isn't bold</b>, and \u202ethis isn't backwards\u202c.",
  },
  {
    id: "CVE-2999-10007", product: "OpenSSH", before: "9.8", versions: ["9.2p1"], severity: "medium", score: 5.9, vendor: ["from 9.4 before 9.8"],
    caveat: "The NVD and the vendor don't agree on whether this version has it.",
    description: "A made-up way to tell which users there are, by how long it takes to refuse them.",
  },
  {
    id: "CVE-2999-10006", product: "nginx", before: "1.24.1", versions: ["1.24.0"], severity: "unknown",
    description: "A made-up flaw that nobody has rated yet.",
  },
];

/** What devices run themselves, by their firmware. */
const onItself: Known[] = [
  {
    id: "CVE-2999-10008", product: "Northgate Edge", before: "6.7.3", versions: ["6.7.1"], severity: "high", score: 8.8, epss: 0.004,
    description: "A made-up mistake in the web interface lets somebody who may only read change everything.",
  },
  {
    id: "CVE-2999-10009", product: "Northgate Edge", before: "6.8.0", versions: ["6.7.1"], severity: "medium", score: 6.7, epss: 0.002,
    caveat: "Its maker says that the repair only works with FIPS mode on, and the version doesn't tell whether it is.",
    description: "A made-up way out of the command line leads to a shell that nobody should have.",
  },
];

/** Systems whose maker has stopped with a branch: nothing is known about its versions any more. */
const ended = [{ product: "Northgate Edge", start: "7.2.", from: "8.1" }];

const day = 86_400_000;

type Unplaced = Omit<VulnerabilityByName, "openPorts">;

/** Those that name nginx, in words that nobody can compare. */
const unclear = (now: number): Unplaced[] => [
  {
    id: "CVE-2999-20001", severity: "high", score: 8.2, epss: 0.61, published: new Date(now - 6 * day), says: "before 1.31.9 build 4, not 1.30.8 LTS and later",
    exploited: { since: "2026-12-20", action: "Install the update once there is one.", ransomware: false },
    description: "A made-up flaw in how long names are put together lets somebody on the network stop the server.",
  },
  {
    id: "CVE-2999-20002", severity: "unknown", published: new Date(now - 2 * day),
    description: "A made-up flaw that somebody has only just written about. Nobody has said which versions have it.",
  },
];

/** What's new about databases that don't say their version. */
const lately = (now: number): Unplaced[] =>
  Array.from({ length: 27 }, (_, i): Unplaced => ({
    id: `CVE-2999-${21000 + i}`,
    severity: i < 2 ? "critical" : i < 12 ? "high" : "medium",
    score: i < 2 ? 9.1 : i < 12 ? 7.4 : 5.2,
    epss: 0.004,
    published: new Date(now - (3 + 3 * i) * day),
    description: `A made-up mistake in part ${i + 1} of the database, which somebody who can sign in could use to read more than they should.`,
  }));

/** Software that some of these name, while nobody can tell whether it has them. */
function byName(services: Service[], chosen: Suppression[], now: number): SoftwareByName[] {
  const list: SoftwareByName[] = [];
  const add = (product: string, version: string | undefined, all: Unplaced[]) => {
    const ports = services.filter((s) => s.product === product && s.version === version).map((s) => s.port);
    const open = (id: string) => ports.filter((port) => !chosen.some((x) => x.vulnerability === id && (x.port === undefined || x.port === port)));
    const vulnerabilities = all.map((v) => ({ ...v, openPorts: open(v.id) })).filter((v) => v.openPorts.length > 0);
    if (ports.length === 0 || vulnerabilities.length === 0) return;
    list.push({ product, version, ports, total: vulnerabilities.length, exploited: vulnerabilities.filter((v) => v.exploited).length, vulnerabilities });
  };
  add("nginx", "1.24.0", unclear(now));
  add("PostgreSQL", undefined, lately(now));
  return list;
}

/** The ones that a service has, as far as its version tells. */
export const vulnerabilitiesOf = ({ product, version }: Service): Known[] =>
  all.filter((v) => v.product === product && version !== undefined && v.versions.includes(version));

const order: Severity[] = ["critical", "high", "medium", "low", "unknown"];

/** The worst one that some services have for sure. */
export function worstOf(services: Service[]): Hit["worstVulnerability"] {
  const [worst] = services
    .flatMap(vulnerabilitiesOf)
    .filter((v) => !v.caveat)
    .sort((a, b) => Number(b.exploited !== undefined) - Number(a.exploited !== undefined) || order.indexOf(a.severity) - order.indexOf(b.severity));
  return worst && { id: worst.id, severity: worst.severity, exploited: worst.exploited !== undefined };
}

/** The ones that somebody searched for, as some services have them. */
export const askedOf = (services: Service[], cves: string[]): Hit["asked"] =>
  cves.flatMap((id) => {
    const places = services.flatMap((s) => vulnerabilitiesOf(s).filter((v) => v.id === id).map((v) => ({ v, port: s.port, product: s.product ?? "", version: s.version ?? "", likely: v.caveat === undefined })));
    const [first] = places;
    if (!first) return [];
    const likely = places.filter((p) => p.likely).length;
    return [{ id, exploited: first.v.exploited !== undefined, likely, possible: places.length - likely, places: places.map(({ port, product, version, likely }) => ({ port, product, version, likely })) }];
  });

/** What a vulnerability has for a filter. */
export function vulnerabilityValues(filter: string, v: Known): string[] {
  switch (filter) {
    case "vuln":
      return [v.id];
    case "vuln.kev":
      return [String(v.exploited !== undefined)];
    case "vuln.severity":
      return [v.severity];
    case "vuln.confidence":
      return [v.caveat ? "possible" : "likely"];
    default:
      return [];
  }
}

/** What the server works out from the records: which version ends them all. */
function updatesOf(found: Vulnerability[], type: string): Update[] {
  const open = found.flatMap((v) => v.matches.filter((m) => m.likely && !m.suppressedBy).map((m) => ({ v, m })));
  const firmware: Update["firmware"] = ["printer", "switch", "WAP", "webcam"].includes(type) ? "yes" : undefined;
  return [...Map.groupBy(open, ({ m }) => `${m.product} ${m.version}`).values()]
    .map((list) => {
      const { product, version, system: itself } = list[0]!.m;
      const own = [...new Set(list.map(({ v }) => v))];
      const ends = [...all, ...onItself].filter((k) => own.some((v) => v.id === k.id)).map((k) => k.before);
      return {
        product,
        version,
        atLeast: firmware && !itself ? undefined : ends.sort((a, b) => b.localeCompare(a, "en", { numeric: true }))[0],
        firmware: itself ? undefined : firmware,
        later: false,
        vulnerabilities: own.length,
        exploited: own.filter((v) => v.exploited).length,
        critical: own.filter((v) => v.severity === "critical").length,
        unrepaired: 0,
        ports: [...new Set(list.filter(({ m }) => !m.system).map(({ m }) => m.port))].sort((a, b) => a - b),
      };
    })
    .sort((a, b) => b.exploited - a.exploited || b.critical - a.critical || b.vulnerabilities - a.vulnerabilities);
}

type Gathered = NetworkUpdate & { on: UpdateDevices["devices"]; found: Set<Vulnerability> };

/** What the server makes of them for the whole organization: one for each thing that somebody does, with the devices that need it. */
async function networkUpdates(devices: SampleDevice[], of: (id: string) => Promise<DeviceVulnerabilities>, now: number): Promise<{ update: NetworkUpdate; on: UpdateDevices["devices"] }[]> {
  const all = new Map<string, Gathered>();
  for (const device of devices.filter((d) => d.lastSeen.getTime() > now - 30 * day)) {
    const { found, updates = [] } = await of(device.id);
    for (const u of updates.filter((u) => u.vulnerabilities > 0)) {
      const kind = u.ports.length === 0 ? "system" : u.firmware === "yes" ? "firmware" : "software";
      const maker = device.facts.maker && !device.facts.maker.probably ? device.facts.maker.value : undefined;
      const about: Partial<NetworkUpdate> = kind === "firmware" ? { name: "", maker, type: device.kind.type } : { name: u.product, atLeast: u.atLeast };
      const id = JSON.stringify([kind, about, u.exploited > 0]);
      const one: Gathered = all.get(id) ?? {
        id, kind, name: "", later: false, devices: 0, probably: 0, vulnerabilities: 0, critical: 0, high: 0, exploited: 0, open: 0, openExploited: 0, since: new Date(now - 23 * day), parts: [], on: [], found: new Set(), ...about,
      };
      all.set(id, one);
      const part = { product: u.product, version: u.version, devices: 1, included: false };
      const here = one.on.find((d) => d.id === device.id);
      if (here) here.parts.push(part);
      else one.on.push({ id: device.id, name: device.hostnames.find((h) => h.primary)?.name ?? "", ip: device.bindings[0]?.ip ?? "", parts: [part] });
      for (const v of found) if (v.matches.some((m) => m.likely && !m.suppressedBy && m.product === u.product && m.version === u.version)) one.found.add(v);
      const same = one.parts.find((p) => p.product === u.product && p.version === u.version);
      if (same) same.devices++;
      else one.parts.push({ ...part });
    }
  }
  return [...all.values()]
    .map(({ on, found, ...one }) => {
      const has = [...found];
      const count = (severity: Severity) => has.filter((v) => v.severity === severity).length;
      const update = { ...one, devices: on.length, vulnerabilities: has.length, critical: count("critical"), high: count("high"), exploited: has.filter((v) => v.exploited).length };
      return { update, on: on.sort((a, b) => a.name.localeCompare(b.name)) };
    })
    .sort(({ update: a }, { update: b }) => Number(b.exploited > 0) - Number(a.exploited > 0) || b.critical - a.critical || b.devices - a.devices);
}

export function sampleVulnerabilities(find: (id: string) => SampleDevice, now: number, empty: boolean, devices: SampleDevice[] = []): VulnerabilityApi {
  const suppressions = new Map<string, Suppression[]>();
  let last = 0;
  const api: VulnerabilityApi = {
    updates: async () => (await networkUpdates(devices, api.vulnerabilities, now)).map(({ update }) => update),
    async updateDevices(id, all) {
      const on = (await networkUpdates(devices, api.vulnerabilities, now)).find(({ update }) => update.id === id)?.on;
      if (!on) throw new ConnectError("no device needs that any more", Code.NotFound);
      return { total: on.length, devices: on.slice(0, all ? 1000 : 20) };
    },
    async vulnerabilityData() {
      return {
        sources: ["nvd", "kev", "epss"].map((name) => ({ name, asOf: empty ? undefined : new Date(now - 90 * 60_000) })),
        exploitedWithoutSoftware: 31,
        attributions: [
          "This product uses the NVD API but is not endorsed or certified by the NVD.",
          "Known exploited vulnerabilities are from CISA's KEV catalog, which is in the public domain (CC0 1.0). CISA and DHS don't endorse this product.",
          "EPSS scores are from FIRST: https://www.first.org/epss",
          "CVE is a registered trademark of The MITRE Corporation.",
        ],
      };
    },
    async vulnerabilities(id): Promise<DeviceVulnerabilities> {
      const device = find(id);
      const chosen = suppressions.get(id) ?? [];
      const found = all.flatMap((v): Vulnerability[] => {
        const services = device.services.filter((s) => vulnerabilitiesOf(s).includes(v));
        if (services.length === 0) return [];
        const { id, severity, score, epss, exploited, description, caveat, before, vendor } = v;
        const matches = services.map((s) => ({
          ip: s.ip ?? "",
          port: s.port,
          transport: s.transport,
          product: s.product ?? "",
          version: s.version ?? "",
          likely: caveat === undefined,
          caveats: caveat ? [caveat] : [],
          platformUnknown: id === "CVE-2999-10003",
          nvdVersions: severity === "unknown" ? [] : [`before ${before}`],
          vendorVersions: vendor ?? [`before ${before}`],
          evidence: s.data.split("\n").find((line) => line.includes(s.version ?? "")) ?.trim() ?? "",
          suppressedBy: chosen.find((x) => x.vulnerability === id && (x.port === undefined || x.port === s.port))?.id,
        }));
        return [{ id, severity, score, epss, exploited, description, published: new Date(now - 40 * 86_400_000), matches }];
      });
      const { system, firmware } = device.facts;
      for (const { id, severity, score, epss, description, before, caveat } of onItself.filter((v) => v.product === system?.value && v.versions.includes(firmware?.value ?? ""))) {
        found.push({
          id, severity, score, epss, description, needs: "Whoever uses it needs an account on the device.", published: new Date(now - 12 * 86_400_000),
          matches: [{
            ip: "", port: 0, transport: "", product: system!.value, version: firmware!.value, system: "snmp", evidence: "", likely: caveat === undefined, caveats: caveat ? [caveat] : [], platformUnknown: false,
            nvdVersions: [`before ${caveat ? "6.7.0" : before}`], vendorVersions: [],
            notice: { by: "Northgate", url: `https://example.com/notices/${id.slice(-1)}`, versions: caveat ? "" : `from 6.7.0 before ${before}` }, suppressedBy: chosen.find((x) => x.vulnerability === id)?.id,
          }],
        });
      }
      const updates = updatesOf(found, device.kind.type);
      const old = ended.find((v) => v.product === system?.value && firmware?.value.startsWith(v.start));
      if (old && !updates.some((u) => u.product === old.product)) {
        updates.push({ product: old.product, version: firmware!.value, atLeast: undefined, later: false, vulnerabilities: 0, exploited: 0, critical: 0, unrepaired: 0, ports: [], oldestCounted: old.from });
      }
      return { found, suppressions: structuredClone(chosen), updates };
    },
    async vulnerabilitiesByName(id) {
      const device = find(id);
      return byName(device.services, suppressions.get(device.id) ?? [], now);
    },
    async suppress({ deviceId, ...suppression }) {
      const chosen = suppressions.get(find(deviceId).id) ?? [];
      if (chosen.some((x) => x.vulnerability === suppression.vulnerability && x.port === suppression.port)) {
        throw new ConnectError(`${suppression.vulnerability} is suppressed there already`, Code.AlreadyExists);
      }
      suppressions.set(deviceId, [...chosen, { ...suppression, id: `suppression_${++last}`, by: { id: "u", name: "you" }, since: new Date() }]);
    },
    async unsuppress(id) {
      for (const [device, chosen] of suppressions) suppressions.set(device, chosen.filter((x) => x.id !== id));
    },
  };
  return api;
}
