// What the map shows of a site: one switch with everything that's connected to it.

import { frontsOf, memberOf, type Front } from "../../parts/Face";
import { called, counted, list } from "../../parts/words";
import { visible } from "../../text/untrusted";
import type { SwitchPort, SwitchPorts } from "../search/data/network";
import { shortTime } from "../search/parts/Ago";
import type { Trouble } from "../search/parts/trouble";
import type { Cable, Neighbor } from "./board";
import type { LinkEnd, MapLink, MapNode, SiteMap } from "./data/types";
import { inVlan, linkKey } from "./links";

export const nameOf = (node: MapNode): string => node.name || node.mac || called({});

/** How a page's address says which switch is at the top. IDs of nodes are only good within one map. */
export const addressOf = (node: MapNode): string => node.device?.id ?? node.name;

/**
 * The one at the top: whichever somebody chose, or else the one in the middle of the network. That's the one that's read and that
 * leads to the most other switches and routers. A switch full of access points can have more cables than the core. Where nobody reads one, it's a
 * switch that other sites hear.
 */
export function rootOf({ nodes, links }: SiteMap, chosen: string | null): MapNode | undefined {
  const read = nodes.filter((n) => n.polled);
  const picked = read.find((n) => chosen && addressOf(n) === chosen);
  if (picked) return picked;
  const gear = new Set(nodes.filter(isGear).map((n) => n.id));
  const [cables, others] = [new Map<string, number>(), new Map<string, Set<string>>()];
  for (const { a, b, current } of links) {
    if (a.node === b.node) continue;
    for (const [here, there] of [[a.node, b.node], [b.node, a.node]] as const) {
      cables.set(here, (cables.get(here) ?? 0) + 1);
      if (current && gear.has(there)) others.set(here, (others.get(here) ?? new Set()).add(there));
    }
  }
  const leadsTo = (n: MapNode) => others.get(n.id)?.size ?? 0;
  const here = read.filter((n) => !n.otherSite);
  const unread = nodes.filter((n) => !n.polled && !n.otherSite && isGear(n) && leadsTo(n) > 0);
  return (here.length > 0 ? here : unread).toSorted((a, b) => leadsTo(b) - leadsTo(a) || (cables.get(b.id) ?? 0) - (cables.get(a.id) ?? 0) || b.devices - a.devices)[0] ?? read[0];
}

/** What's on a port's plate: the number of the socket. An uplink's is that of another row, so it says which. One without a number has a name. */
export function labelOf(port: string, uplink: boolean): string {
  const number = /\d+$/.exec(port)?.[0];
  if (/^(management|mgmt)/i.test(port)) return `Mgmt${number ?? ""}`;
  const breakout = /^qsfpplus(\d+-\d+)$/i.exec(port);
  if (breakout) return `qs${breakout[1]}`;
  if (!number) return visible(port).slice(0, 5);
  return uplink ? `${/^[A-Za-z]{1,2}/.exec(port)?.[0] ?? ""}${number}` : number;
}

/** The same beside its number, where it isn't on its switch: each one of a stack has a port 24. */
export function portWords(port: string, uplink: boolean, stacked: boolean): string {
  if (stacked && /^\d+:\d+$/.test(port)) return port;
  const unit = stacked ? memberOf(port) : "";
  return unit ? `${unit}/${labelOf(port, uplink)}` : labelOf(port, uplink);
}

/** What a network is made of. The others hang on it. */
export const isGear = ({ kind }: Pick<MapNode, "kind">): boolean => kind === "switch" || kind === "router";

/** More of a kind than this share a box. Somebody goes from switch to switch, so those stay for longer. */
export const mostOf = (kind: MapNode["kind"]): number => (isGear({ kind }) ? 40 : 12);
/** How many neighbors are asked for their own ports. More of them don't fit next to each other anyway. */
export const mostFaces = 12;

export interface Connection {
  key: string;
  link: MapLink;
  /** The end at the switch at the top, and the other one. */
  here: LinkEnd;
  there: LinkEnd;
  node: MapNode;
}

/** The links of the switch at the top. */
export function connectionsOf(map: SiteMap, root: MapNode): Connection[] {
  return map.links.flatMap((link): Connection[] => {
    if (link.a.node === link.b.node || (link.a.node !== root.id && link.b.node !== root.id)) return [];
    const [here, there] = link.a.node === root.id ? [link.a, link.b] : [link.b, link.a];
    const node = map.nodes.find((n) => n.id === there.node);
    return node ? [{ key: linkKey(link), link, here, there, node }] : [];
  });
}

/** The ports of the switch at the top. If nobody could read them, they're those that the map knows of. */
export function topOf(root: MapNode, connections: Connection[], ports?: SwitchPorts): Front[] {
  const read = ports ? frontsOf(ports.ports) : [];
  if (read.length > 0) return read;
  const known = new Set([...root.ports.map((p) => p.name), ...connections.flatMap(({ here }) => (here.members.length > 0 ? here.members : here.port ? [here.port] : []))]);
  const inOrder = new Intl.Collator("en", { numeric: true });
  return frontsOf([...known].sort(inOrder.compare).map((name) => ({ name, physical: true, attachedCount: 1, status: "up" })));
}

/** How many lines those behind a neighbor take. */
const roomFor = (n: number): number => 2 * Math.min(mostBeyond, n) + Number(n > mostBeyond);

/** What there is to draw below the switch at the top, and the cables that lead there. */
export function wiring(connections: Connection[], fronts: Front[], frontOfNode: (node: MapNode) => Front | undefined, behind?: (node: MapNode) => number): { neighbors: Neighbor[]; cables: Cable[] } {
  const drawn = new Set(fronts.flatMap((f) => [...f.ports, ...f.uplinks].map((p) => p.name)));
  const taken = new Set<string>();
  const cables = connections.map(({ key, here, there, node }): Cable => {
    // Two links can say the same port, if something in between passes on what it shouldn't.
    const ports = (here.members.length > 0 ? here.members : [here.port]).filter((p) => drawn.has(p) && !taken.has(p));
    ports.forEach((p) => taken.add(p));
    return { id: key, to: node.id, ports, toPort: there.members[0] ?? (there.port || undefined) };
  });
  const nodes = [...new Map(connections.map((c) => [c.node.id, c.node])).values()];
  return { neighbors: nodes.map((node) => ({
    id: node.id, front: frontOfNode(node),
    notes: Number(node.stale || connections.every((c) => c.node.id !== node.id || !c.link.current)) + roomFor(behind?.(node) ?? 0),
  })), cables };
}

export interface Beyond {
  node: MapNode;
  /** Its own port, where it hears the switch in between. */
  port: string;
}

/**
 * Those at other sites that hear the same switch as one of this map does, by that switch. Nobody reads it, and it belongs to neither site: it's the way
 * between them. The switch at the top is never behind it.
 */
export function beyondOf({ nodes, links }: SiteMap, root: MapNode): Map<string, Beyond[]> {
  const known = new Map(nodes.map((n) => [n.id, n]));
  const out = new Map<string, Beyond[]>();
  for (const { a, b, current } of links) {
    for (const [between, other] of [[a, b], [b, a]] as const) {
      const node = known.get(other.node);
      if (!current || !node?.otherSite || node.id === root.id || known.get(between.node)?.polled !== false) continue;
      out.set(between.node, [...(out.get(between.node) ?? []), { node, port: other.members[0] ?? other.port }]);
    }
  }
  return out;
}

/** More than these are only counted below a neighbor. */
export const mostBeyond = 2;

/** Ports in few words: "24 to 26 and 40". They're the numbers beside the sockets, such as 1/24, in the switch's order. */
export function portRanges(ports: string[]): string {
  const parts = ports.map((p) => /^(.*?)(\d+)$/.exec(p)).filter((m) => m !== null);
  const ranges: { before: string; from: number; to: number }[] = [];
  for (const [, before, number] of parts) {
    const last = ranges.at(-1);
    if (last && last.before === before && Number(number) === last.to + 1) last.to++;
    else if (!last || last.before !== before || Number(number) !== last.to) ranges.push({ before: before!, from: Number(number), to: Number(number) });
  }
  const said = ranges.flatMap(({ before, from, to }) => (to > from + 1 ? [`${before}${from} to ${before}${to}`] : from === to ? [`${before}${from}`] : [`${before}${from}`, `${before}${to}`]));
  return said.length > mostRanges ? `${said.slice(0, mostRanges).join(", ")} and others` : list(said);
}
const mostRanges = 4;

/** The ports at the top that a cable is in. */
export const portsOf = ({ here }: Connection): string[] => (here.members.length > 0 ? here.members : [here.port]);

/** What's new or wrong at the other end of a cable, or behind that. */
export function troubleAt(connection: Connection, trouble: Map<string, Trouble>): Trouble | undefined {
  const found = [...new Set([connection.here.port, ...connection.here.members])].flatMap((port) => trouble.get(port) ?? []);
  return found[0] && { names: [...new Set(found.flatMap((t) => t.names))], why: found[0].why };
}

/** Whether it says itself what's on it. Many access points and small switches are read and don't. Of one at another site, the map only knows that it's there. */
const tells = (node: MapNode): boolean => node.polled && !node.otherSite && node.devices > 0;

/** What to say about a neighbor below its name. Nobody reads most of them, but the switch knows what's on its own port. */
export function aboutNode(node: MapNode, on: { behind?: number; inVlan?: number }, vlan?: number): string {
  const where = node.otherSite ? `, at ${node.otherSite.name}` : "";
  if (tells(node)) {
    if (vlan === undefined) return counted(node.devices, "device");
    const found = inVlan(node, vlan);
    return found === undefined ? `VLAN ${vlan} not listed` : `${found || "None"} in VLAN ${vlan}`;
  }
  if (node.kind === "eye") return "Eye";
  if (node.kind === "router") return "Router";
  if (vlan !== undefined && on.inVlan) return `${on.inVlan.toLocaleString("en")} in VLAN ${vlan}`;
  return on.behind && vlan === undefined ? `${on.behind.toLocaleString("en")} behind it` : `${kinds[node.kind].one}${where}`;
}

/**
 * What's on a port: how many devices besides the one that it leads to, and how many of a VLAN. Only the switch's own ports (read) say whether that
 * one has been seen on its port and is counted there. Many access points never are.
 */
export function onPort(root: MapNode, { here, node }: Connection, vlan?: number, read?: SwitchPort[]): { behind?: number; inVlan?: number } {
  // Several that work as one can have a name of their own, which has it all.
  const whole = root.ports.filter((p) => p.name === here.port);
  const own = whole.length > 0 ? whole : root.ports.filter((p) => here.members.includes(p.name));
  const itself = read?.some((p) => (p.name === here.port || here.members.includes(p.name)) && p.role !== "uplink" && ((p.pluggedIn && p.attachedCount > p.pluggedIn.behind) || p.attached.some((a) => a.current && a.device.id !== "" && a.device.id === node.device?.id)));
  return {
    behind: own.length > 0 && read ? Math.max(0, own.reduce((n, p) => n + p.devices, 0) - Number(itself)) : undefined,
    inVlan: own.reduce((n, p) => n + (p.vlans.find((v) => v.id === vlan)?.devices ?? 0), 0),
  };
}

/** Whether a VLAN is on a cable, going by what's on its port. */
export const carries = (root: MapNode, connection: Connection, vlan: number): boolean => (onPort(root, connection, vlan).inVlan ?? 0) > 0;

/** Whether a VLAN is at a neighbor, as far as anybody knows: the neighbor itself says so, or the port that leads there. */
export function hasVlan(root: MapNode, node: MapNode, own: Connection[], vlan: number): boolean {
  if (tells(node)) return inVlan(node, vlan) !== 0;
  return own.some((c) => carries(root, c, vlan));
}

/** What's wrong with a neighbor, in a few words. */
export function wrongWith({ link, node }: Connection): string | undefined {
  if (!link.current) return link.lastSeen ? `Gone since ${shortTime(link.lastSeen)}` : "Gone";
  return node.stale ? "Doesn't answer" : undefined;
}

export const kinds: Record<MapNode["kind"], { one: string; many: string }> = {
  switch: { one: "Switch", many: "switches" },
  router: { one: "Router", many: "routers" },
  access_point: { one: "Access point", many: "access points" },
  eye: { one: "Eye", many: "eyes" },
  unknown: { one: "Unknown kind", many: "others" },
};
