// A made-up campus, for tests and for pictures: two sites, three core switches in a ring, fifteen buildings with stacks
// and LAGs, port names of five makers, and the odd things that a real network has. The same seed makes the same campus.
// Every name is made up, and every address is one that's set aside for examples.

import type { SwitchPort, SwitchPorts } from "../../search/data/network";
import { termFor } from "../../search/query/build";
import type { LinkEnd, MapApi, MapLink, MapNode, MapPort, MapSite, MapVlan, SiteMap } from "./types";

const minute = 60_000;

/** Numbers that look random, and are the same for each seed. */
function randomFrom(seed: number) {
  let s = seed >>> 0;
  const next = () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = Math.imul(s ^ (s >>> 15), s | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
  };
  return { next, int: (lo: number, hi: number) => lo + Math.floor(next() * (hi - lo + 1)), chance: (p: number) => next() < p };
}

const range = (from: number, to: number) => Array.from({ length: to - from + 1 }, (_, i) => from + i);

interface Maker {
  model: string;
  /** One switch of a stack, from 1. It's 0 if it stands alone, which some makers name differently. */
  access(unit: number): { ports: string[]; uplinks: string[] };
  /** A distribution switch: its ports go to access switches, its uplinks to the core. */
  dist: { ports: string[]; uplinks: string[] };
  lag(n: number): string;
}

const makers = {
  cisco: {
    model: "Northgate NX-9300-48P",
    access: (u) => ({ ports: range(1, 48).map((i) => `Gi${u || 1}/0/${i}`), uplinks: range(1, 4).map((i) => `Te${u || 1}/1/${i}`) }),
    dist: { ports: range(1, 24).map((i) => `Te1/0/${i}`), uplinks: [1, 2].map((i) => `Fo1/1/${i}`) },
    lag: (n) => `Po${n}`,
  },
  juniper: {
    model: "Ridgeline EX-48",
    access: (u) => ({ ports: range(0, 47).map((i) => `ge-${Math.max(0, u - 1)}/0/${i}`), uplinks: range(0, 3).map((i) => `xe-${Math.max(0, u - 1)}/1/${i}`) }),
    dist: { ports: range(0, 23).map((i) => `xe-0/0/${i}`), uplinks: [0, 1].map((i) => `et-0/1/${i}`) },
    lag: (n) => `ae${n}`,
  },
  aruba: {
    model: "Halyard 6300M",
    access: (u) => ({ ports: range(1, 52).map((i) => `${u || 1}/1/${i}`), uplinks: [] }),
    dist: { ports: range(1, 28).map((i) => `1/1/${i}`), uplinks: [] },
    lag: (n) => `lag${n}`,
  },
  extreme: {
    model: "Corvid X465-48",
    access: (u) => ({ ports: range(1, 56).map((i) => (u ? `${u}:${i}` : `${i}`)), uplinks: [] }),
    dist: { ports: range(1, 32).map(String), uplinks: [] },
    lag: (n) => `${n}`,
  },
  mikrotik: {
    model: "Tarn CRS326",
    access: () => ({ ports: range(1, 24).map((i) => `ether${i}`), uplinks: [1, 2].map((i) => `sfp-sfpplus${i}`) }),
    dist: { ports: range(1, 16).map((i) => `sfp-sfpplus${i}`), uplinks: ["qsfpplus1-1", "qsfpplus2-1"] },
    lag: (n) => `bond${n}`,
  },
} satisfies Record<string, Maker>;

type MakerName = keyof typeof makers;

const buildings: [name: string, maker: MakerName, site: "main" | "north", count: number][] = [
  ["library", "cisco", "main", 8], ["science", "juniper", "main", 7], ["arts", "aruba", "main", 6], ["gym", "extreme", "main", 6], ["admin", "cisco", "main", 5],
  ["dining", "mikrotik", "main", 4], ["residence-north", "aruba", "main", 8], ["residence-south", "aruba", "main", 7], ["engineering", "juniper", "main", 6],
  ["music", "cisco", "main", 5], ["nursing", "extreme", "main", 5], ["student-center", "cisco", "main", 6],
  ["farm", "mikrotik", "north", 2], ["research", "juniper", "north", 6], ["performing-arts-center", "extreme", "north", 5],
];
const closets = ["blgc", "1fl", "2fl", "3fl", "b1", "mdf", "idf2", "idf3"];
const vlanNames = new Map([[10, "staff"], [20, "students"], [30, "voice"], [40, "wifi-mgmt"], [99, "mgmt"]]);

interface Built {
  node: MapNode;
  site: "main" | "north";
  /** Every port, for its page. */
  ports?: SwitchPort[];
}

export interface Campus {
  api: MapApi;
  /** Of every switch that's read, by its device. */
  ports: Map<string, SwitchPorts>;
}

/** With oneSite, all of it is one site, which is the most that a map has to draw. */
export function createCampus({ now = Date.now(), oneSite = false }: { now?: number; oneSite?: boolean } = {}): Campus {
  const r = randomFrom(7);
  const ago = (ms: number) => new Date(now - ms);
  const built = new Map<string, Built>();
  const links: MapLink[] = [];
  let address = 0;
  const nextAddress = () => (address < 250 ? `192.0.2.${++address}` : `198.51.100.${++address - 250}`);

  function add(id: string, name: string, kind: MapNode["kind"], site: Built["site"], more: Partial<MapNode> = {}): MapNode {
    const node: MapNode = { id, name, kind, polled: false, lastSeen: ago(3 * minute), stale: false, description: "", addresses: [], mac: "", devices: 0, query: "", ports: [], morePorts: 0, vlans: [], moreVlans: 0, ...more };
    built.set(id, { node, site });
    return node;
  }

  /** A switch that's read, with what's plugged into each of its ports. Its cables come later. */
  function readSwitch(id: string, name: string, site: Built["site"], model: string, fronts: { ports: string[]; uplinks: string[] }[], fill: number, more: Partial<MapNode> = {}): MapNode {
    const node = add(id, name, "switch", site, { polled: true, device: { id: `dev_${id}`, name }, description: `${model}, version 17.9`, addresses: [nextAddress()], query: termFor("switch", `dev_${id}`), ...more });
    const all: SwitchPort[] = fronts.flatMap(({ ports, uplinks }) => [
      ...ports.map((port) => {
        const used = r.chance(fill);
        const phone = used && r.chance(0.25);
        const vlan = phone ? 30 : r.chance(0.6) ? 10 : 20;
        return portOf(port, used ? (phone ? 2 : 1) : 0, vlan, "edge", phone ? [`phone-${name.replace(/^sw-/, "")}-${port.replace(/\W/g, "")}`] : []);
      }),
      ...uplinks.map((port) => portOf(port, 0, undefined, "uplink", [])),
    ]);
    built.get(id)!.ports = all;
    return node;
  }

  /** What's on the ports of a switch that's read, once all of its cables are in. */
  function tally(node: MapNode, all: SwitchPort[]) {
    const edge = all.filter((p) => p.role === "edge" && p.attachedCount > 0);
    node.ports = edge.map((p): MapPort => {
      const query = `${node.query} ${termFor("switch.port", p.name)}`;
      return { name: p.name, alias: p.alias, devices: p.attachedCount, query, vlans: [{ id: p.pvid, name: vlanNames.get(p.pvid!) ?? "", devices: p.attachedCount, query: `${query} vlan:${p.pvid}` }], moreVlans: 0, neighbors: p.neighbors.map((n) => n.name) };
    });
    node.devices = edge.reduce((n, p) => n + p.attachedCount, 0);
    node.vlans = [...Map.groupBy(node.ports, (p) => p.vlans[0]!.id!)].map(([id, those]) => ({ id, name: vlanNames.get(id) ?? "", devices: those.reduce((n, p) => n + p.devices, 0), query: `${node.query} vlan:${id}` })).sort((a, b) => a.id! - b.id!);
  }

  function portOf(name: string, attached: number, vlan: number | undefined, role: "edge" | "uplink", phones: string[]): SwitchPort {
    return {
      name, description: name, alias: "", physical: true, lag: "", admin: "up", status: attached > 0 ? "up" : "down", bitsPerSecond: role === "uplink" ? 1e10 : 1e9, pvid: vlan, tagged: [], untagged: vlan ? [vlan] : [], role, roleReason: role === "uplink" ? "neighbor" : "", attached: [], attachedCount: attached,
      neighbors: phones.map((p) => ({ protocol: "lldp", name: p, description: "", capabilities: ["telephone"], port: "", mac: "", ips: [], med: { phone: true, maker: "", model: "", hardware: "", firmware: "", software: "", serial: "", asset: "" } })),
    };
  }

  /** Marks a port of a switch that's read as one that leads to another switch, or to an access point. */
  function use(id: string, port: string, leadsTo: MapNode, uplink: boolean, lag = "") {
    const found = built.get(id)?.ports?.find((p) => p.name === port);
    if (!found) {
      if (built.get(id)?.ports) throw new Error(`Missing port ${port} on ${id}`);
      return;
    }
    found.neighbors = [];
    Object.assign(found, { lag, status: "up", role: uplink ? "uplink" : "edge", roleReason: uplink ? "neighbor" : "", leadsTo: leadsTo.device, pluggedIn: leadsTo.device && { device: leadsTo.device, read: leadsTo.polled, behind: 0 }, attachedCount: uplink ? 0 : 1, pvid: uplink ? undefined : 40, untagged: uplink ? [] : [40] });
  }

  function cable(a: string, aPorts: string[], b: string, bPorts: string[], more: Partial<MapLink> & { lag?: [string, string] } = {}) {
    const [an, bn] = [built.get(a)!.node, built.get(b)!.node];
    const end = (node: string, ports: string[], lag?: string): LinkEnd => ({ node, port: lag ?? ports[0] ?? "", members: lag ? ports : [], bitsPerSecond: aPorts[0]?.startsWith("ge") || aPorts[0]?.startsWith("Gi") ? 1e9 : 1e10 });
    const { lag, ...rest } = more;
    links.push({ a: end(a, aPorts, lag?.[0]), b: end(b, bPorts, lag?.[1]), bothEnds: an.polled && bn.polled, sources: ["lldp"], cables: Math.max(1, aPorts.length), lastSeen: ago(3 * minute), current: true, ...rest });
    if (more.current === false) return;
    for (const p of aPorts) use(a, p, bn, bn.kind === "switch" || bn.kind === "router", lag?.[0]);
    for (const p of bPorts) use(b, p, an, an.kind === "switch" || an.kind === "router", lag?.[1]);
  }

  // --- The core: two on the main campus, one on the north, in a ring ---
  const nexus = () => [{ ports: range(1, 48).map((i) => `Ethernet1/${i}`), uplinks: range(49, 54).map((i) => `Ethernet1/${i}`) }];
  const coreA = readSwitch("core-a", "core-a", "main", "Northgate NX-9500", nexus(), 0);
  const coreB = readSwitch("core-b", "core-b", "main", "Northgate NX-9500", nexus(), 0);
  const coreC = readSwitch("core-c", "core-north", "north", "Ridgeline QFX-32", [{ ports: range(0, 31).map((i) => `et-0/0/${i}`), uplinks: [] }], 0);
  cable(coreA.id, ["Ethernet1/49", "Ethernet1/50"], coreB.id, ["Ethernet1/49", "Ethernet1/50"], { lag: ["port-channel1", "port-channel1"] });
  cable(coreB.id, ["Ethernet1/51"], coreC.id, ["et-0/0/30"]);
  cable(coreC.id, ["et-0/0/31"], coreA.id, ["Ethernet1/51"]);
  const corePorts = new Map([[coreA.id, 1], [coreB.id, 1], [coreC.id, 0]]);
  const corePort = (core: MapNode) => {
    const n = corePorts.get(core.id)!;
    corePorts.set(core.id, n + 1);
    return core === coreC ? `et-0/0/${n}` : `Ethernet1/${n}`;
  };

  // The way out: a router that nobody reads, and a firewall that nobody knows the cables of.
  const gateway = add("gw-main", "gw-main", "router", "main", { addresses: ["192.0.2.254"], lastSeen: ago(minute) });
  cable(coreA.id, ["Ethernet1/48"], gateway.id, ["ge-0/0/0"]);
  const wan = readSwitch("rtr-wan-01", "rtr-wan-01", "main", "Tarn CCR2004", [{ ports: range(1, 12).map((i) => `sfp-sfpplus${i}`), uplinks: [] }], 0, { kind: "router" });
  cable(coreB.id, ["Ethernet1/48"], wan.id, [], { sources: ["forwarding"], bothEnds: false });
  add("fw-edge", "fw-edge", "router", "main", { addresses: ["192.0.2.253"] });

  // --- The buildings ---
  const accessSwitches: { node: MapNode; site: Built["site"]; free: string[] }[] = [];
  for (const [b, makerName, site, count] of buildings) {
    const maker: Maker = makers[makerName];
    const dist = readSwitch(`${b}-dist`, `sw-${b}-dist-01`, site, maker.model.replace(/48.*$/, "24X"), [maker.dist], 0);
    // Uplinks to the core: one cable to each of the main campus's two, or one with both cables to the north's.
    const up = maker.dist.uplinks.length > 0 ? maker.dist.uplinks : maker.dist.ports.slice(-2);
    const distPorts = maker.dist.ports.filter((p) => !up.includes(p));
    if (site === "main") {
      cable(coreA.id, [corePort(coreA)], dist.id, [up[0]!]);
      cable(coreB.id, [corePort(coreB)], dist.id, [up[1]!]);
    } else {
      cable(coreC.id, [corePort(coreC), corePort(coreC)], dist.id, up, { lag: ["ae" + corePorts.get(coreC.id), maker.lag(1)] });
    }
    let next = 0;
    for (let n = 1; n <= count; n++) {
      const units = makerName === "mikrotik" ? 1 : b === "gym" && n === 1 ? 4 : b === "library" && n === 1 ? 2 : r.chance(0.3) ? r.int(2, 4) : 1;
      const fronts = range(1, units).map((u) => maker.access(units > 1 ? u : 0));
      const name = b === "performing-arts-center" && n === 2 ? `sw-${b}-orchestra-pit-0${n}` : `sw-${b}-${closets[(n - 1) % closets.length]}-0${n}`;
      const own = fronts.map((f) => f.uplinks.length ? f : { ports: f.ports.slice(0, -4), uplinks: f.ports.slice(-4) });
      const access = readSwitch(`${b}-${n}`, name, site, maker.model, own, b === "residence-north" && n === 1 ? 0 : 0.35 + r.next() * 0.5);
      // A stack goes up from its first and last switch, as one LAG.
      const ups = units > 1 ? [own[0]!.uplinks[0]!, own.at(-1)!.uplinks[0]!] : [own[0]!.uplinks[0]!];
      const downs = distPorts.slice(next, next + ups.length);
      next += ups.length;
      if (downs.length < ups.length) throw new Error(`Too few distribution ports in ${b}`);
      // The dining hall has LLDP turned off, and in the science building one end doesn't hear the other.
      const how: Partial<MapLink> = makerName === "mikrotik" ? { sources: ["forwarding"], bothEnds: false } : b === "science" && n === 2 ? { bothEnds: false } : {};
      cable(dist.id, downs, access.id, ups, { ...how, ...(ups.length > 1 ? { lag: [maker.lag(n), maker.lag(1)] } : {}) });
      accessSwitches.push({ node: access, site, free: (built.get(access.id)!.ports ?? []).filter((p) => p.role === "edge" && p.attachedCount === 0).map((p) => p.name) });
    }
  }

  // Reserve forty access points for one hall and three for the annex.
  const hall = accessSwitches.find((a) => a.node.name.startsWith("sw-residence-north"))!;
  const odd = new Map([[7, { name: "", mac: "00:00:5e:00:53:1a" }], [8, { name: "00:00:5e:00:53:2b", mac: "00:00:5e:00:53:2b" }]]);
  for (let i = 0; i < 297; i++) {
    const available = accessSwitches.filter((a) => a.free.length > 1);
    const on = i < 40 ? hall : available[r.int(0, available.length - 1)]!;
    const port = on.free.pop()!;
    const building = on.node.name.replace(/^sw-/, "").replace(/-[^-]+-\d+$/, "");
    const name = odd.get(i)?.name ?? `ap-${building}-${100 + ((i * 37) % 300)}`;
    const ap = add(`ap-${i}`, name, "access_point", on.site, { mac: odd.get(i)?.mac ?? "", addresses: [nextAddress()] });
    // One was there yesterday, and isn't any more.
    cable(on.node.id, [port], ap.id, ["eth0"], i === 41 ? { current: false, lastSeen: ago(26 * 60 * minute) } : {});
  }

  // --- The odd ones ---
  const admin = accessSwitches.find((a) => a.node.name.startsWith("sw-admin"))!;
  const stranger = add("gateway-name", "_gateway", "unknown", "main");
  cable(admin.node.id, [admin.free.pop()!], stranger.id, [""]);
  // A small switch at a desk in the gym, which nobody reads: only where addresses are says that it's there.
  const gym = accessSwitches.find((a) => a.node.name.startsWith("sw-gym"))!;
  const desk = add("gym-desk", "sw-gym-desk", "switch", "main", { description: "", addresses: [nextAddress()] });
  cable(gym.node.id, [gym.free.pop()!], desk.id, ["Port 7"], { sources: ["forwarding"], bothEnds: false });
  // One that doesn't answer any more, and its cable is gone.
  const quiet = accessSwitches.find((a) => a.node.name.startsWith("sw-music"))!;
  Object.assign(quiet.node, { stale: true, lastSeen: ago(190 * minute) });
  for (const l of links) if (l.b.node === quiet.node.id && l.a.node.endsWith("-dist")) Object.assign(l, { current: false, lastSeen: ago(190 * minute) });
  // One that isn't connected to any of the others: it's in a trailer, and its cable to the rest isn't seen.
  const small = makers.cisco.access(0);
  const trailer = readSwitch("annex", "sw-annex-portable-01", "main", "Northgate NX-9200-24P", [{ ...small, ports: small.ports.slice(0, 24) }], 0.4);
  for (const i of [1, 2, 3]) cable(trailer.id, [`Gi1/0/${20 + i}`], add(`annex-ap-${i}`, `ap-annex-${i}`, "access_point", "main").id, ["eth0"]);

  // --- What the server says ---
  for (const { node, ports } of built.values()) if (ports) tally(node, ports);
  const ports = new Map([...built.values()].flatMap(({ node, ports }) => (node.device && ports ? [[node.device.id, { name: node.name, description: node.description, location: "", contact: "", portsRead: ago(4 * minute), hostsRead: ago(4 * minute), ports, vlans: [...vlanNames].map(([id, name]) => ({ id, name, addresses: [] })) } satisfies SwitchPorts] as const] : [])));
  const sites: Record<string, { site: MapSite; nodes: MapNode[]; links: MapLink[] }> = {};
  const siteOf = (b: Built) => (oneSite ? "site_campus" : b.site === "main" ? "site_main" : "site_north");
  const names: Record<string, string> = { site_campus: "Campus", site_main: "Main campus", site_north: "North campus" };
  for (const id of oneSite ? ["site_campus"] : ["site_main", "site_north"]) {
    const here = [...built.values()].filter((b) => siteOf(b) === id);
    const ids = new Set(here.map((b) => b.node.id));
    const own = links.filter((l) => ids.has(l.a.node) || ids.has(l.b.node));
    const visitors = [...new Set(own.flatMap((l) => [l.a.node, l.b.node]).filter((n) => !ids.has(n)))].map((n) => {
      const b = built.get(n)!;
      return { ...b.node, otherSite: { id: siteOf(b), name: names[siteOf(b)]! }, ports: [], vlans: [], devices: 0 };
    });
    const byNode = Map.groupBy(own.flatMap((l) => [l.a.node, l.b.node]), (id) => id);
    const linksOf = (n: MapNode) => byNode.get(n.id)?.length ?? 0;
    const nodes = [...here.map((b) => b.node), ...visitors].toSorted((a, b) => Number(b.polled) - Number(a.polled) || linksOf(b) - linksOf(a));
    sites[id] = { site: { id, name: names[id]!, polled: here.filter((b) => b.node.polled).length, devices: here.reduce((n, b) => n + b.node.devices, 0) }, nodes, links: own };
  }

  function mapOf(id: string): SiteMap {
    const found = sites[id];
    if (!found) return { site: { id, name: id }, nodes: [], links: [], vlans: [], moreNodes: 0, moreLinks: 0, moreVlans: 0 };
    const vlans: MapVlan[] = [...vlanNames].map(([vlan, name]) => ({ id: vlan, name, devices: found.nodes.reduce((n, node) => n + (node.vlans.find((v) => v.id === vlan)?.devices ?? 0), 0), query: `site:"${found.site.name}" vlan:${vlan}` }));
    return { site: { id, name: found.site.name }, nodes: found.nodes, links: found.links, vlans, moreNodes: 0, moreLinks: 0, moreVlans: 0 };
  }

  return {
    ports,
    api: {
      sites: async () => Object.values(sites).map((s) => s.site),
      map: async (id) => structuredClone(mapOf(id)),
      pull: async () => { throw new Error("This campus only models the map."); },
    },
  };
}
