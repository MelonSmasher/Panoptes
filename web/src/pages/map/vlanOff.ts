// What to say if a VLAN were off, everywhere or on one port. As with a pull, whoever is cut off comes first. Whoever isn't affected isn't
// mentioned, and nothing here calls a VLAN unused.

import { capital, counted, list } from "../../parts/words";
import { visible } from "../../text/untrusted";
import type { SwitchPort, SwitchVlan } from "../search/data/network";
import { devicesOf, nameBeside } from "../search/parts/names";
import { untaggedOn } from "../search/parts/ports";
import type { InVlan, Machines, MapVlan, Need, Pulled, PulledDevice, PulledGroup, PulledMachine, VlanOff, VlanServer } from "./data/types";
import { doesntSay, enumerate, isPoint, it, nameOf, names, uncapitalOne, whatTheyAre } from "./pulled";

/** Everywhere that it's connected, or only on one port. */
export type Where = "all" | "port";

const many = (n: number) => n.toLocaleString("en");
const machinesOf = ({ switches, accessPoints }: Machines) => switches + accessPoints;
const lostBy = ({ lose, loseRestUnknown }: VlanOff) => lose + loseRestUnknown;

/** Those that the headline names: the first two that are critical or that others need. */
const named = ({ servers }: VlanOff, fates: InVlan["fate"][]) =>
  servers.filter((s) => s.device.critical || s.needs.length > 0).slice(0, 2).filter((s) => fates.includes(s.device.inVlan?.fate ?? "cut_off")).map((s) => visible(s.device.device.name)).filter(Boolean);

/** "38 switches and 96 access points", or their names if there are only a few. */
function machineWords(of: Machines): string {
  const all = machinesOf(of);
  if (all <= 2 && of.list.length === all) return list(of.list.map((m) => visible(nameOf(m))));
  return list([...(of.switches > 0 ? [counted(of.switches, "switch", "switches")] : []), ...(of.accessPoints > 0 ? [counted(of.accessPoints, "access point")] : [])]);
}

/** Who loses it, as in "dc-01, dhcp-1 and 35 other devices would be cut off", "12 would lose VLAN 20" and "40 more may". */
function devicesLose(p: Pulled, off: VlanOff): string[] {
  const out: string[] = [];
  const say = (total: number, who: string[], does: (first: boolean) => string, more = "") => {
    if (total === 0) return;
    const first = out.length === 0;
    const rest = total - who.length;
    const atLeast = first && p.atLeast ? "at least " : "";
    const others = first ? `${atLeast}${counted(rest, who.length > 0 ? "other device" : "device")}` : `${many(rest)}${who.length > 0 ? it(rest, " other", " others") : more}`;
    const all = enumerate([...who, ...(rest > 0 ? [others] : [])]);
    out.push(`${who.length > 0 ? all : capital(all)} ${does(first)}`);
  };
  const lose = lostBy(off);
  say(p.devices, named(off, ["cut_off"]), () => "would be cut off");
  say(lose, named(off, ["loses", "rest_unknown"]), () => `would lose VLAN ${off.vlan}`);
  say(off.mayLose, named(off, ["may"]), (first) => (first ? `may lose VLAN ${off.vlan}` : lose > 0 ? "may" : "may be"), " more");
  return out;
}

/** What comes of it, in one line. */
export function headlineOff(p: Pulled, off: VlanOff, where: Where): string {
  const vlan = `VLAN ${off.vlan}`;
  if (p.down) return "Nothing goes through it now";
  if (off.twoParts) return `${vlan} would be in two parts`;
  const says = devicesLose(p, off);
  if (off.routers.length > 1) says.push(`${enumerate(namesOr(off.routers.map((r) => r.machine)))} would lose this link`);
  else if (machinesOf(off.managed) > 0) says.push(`${machineWords(off.managed)} would lose ${machinesOf(off.managed) === 1 ? "its" : "their"} management address`);
  if (says.length > 0) return says.length === 1 ? says[0]! : `${says.slice(0, -1).join(", ")}, and ${says.at(-1)}`;
  const points = pointsOf(off);
  if (where === "port" && machinesOf(points) > 0) {
    const wifi = off.wifi.map((w) => w.name);
    return `${machineWords(points)} would lose ${vlan}, which Wi-Fi ${names(wifi)} ${it(wifi.length, "uses", "use")}`;
  }
  const eyes = p.eyes.filter((e) => !e.unknown && !e.onlyHears);
  if (eyes.length > 0) return `${names(eyes.map((e) => e.name))} would be cut off`;
  if (off.nobody === "proven") return `Nobody would lose ${vlan}`;
  if (off.nobody === "unknown") return where === "all" ? `It isn't known who's in ${vlan}` : `It isn't known who would lose ${vlan}`;
  return where === "all" ? `Nobody is seen in ${vlan} now` : `Nobody is seen in ${vlan} on this port`;
}

/** Up to three names, and how many more. */
const namesOr = (machines: PulledMachine[]) => {
  const all = machines.map((m) => visible(nameOf(m)));
  return all.length > 3 ? [...all.slice(0, 2), `${all.length - 2} more`] : all;
};

/** The access points of every Wi-Fi that leads into it, each once. */
function pointsOf({ wifi }: VlanOff): Machines {
  const all = new Map(wifi.flatMap((w) => w.on.list).map((m) => [m.node || m.device || m.name, m]));
  return { switches: 0, accessPoints: Math.max(all.size, ...wifi.map((w) => machinesOf(w.on))), list: [...all.values()] };
}

/** The one thing that there is to know at once: the other way, or how far it goes. */
export function lineOff(p: Pulled, off: VlanOff, where: Where, home?: string): string | undefined {
  const at = (w: { name: string; port: string }) => (w.port ? `port ${visible(w.port)} of ${visible(w.name)}` : `a port of ${visible(w.name)}`);
  if (where === "all") {
    const through = off.routers.filter((r) => r.defaultRoute).map((r) => `${visible(nameOf(r.machine))}'s`);
    if (through.length > 0) return `${enumerate(through)} default ${it(through.length, "route goes", "routes go")} through it.`;
    // The choice of the parts says it already.
    if (off.otherParts.length > 0) return undefined;
    const others = off.sites.filter((s) => s.id !== home);
    if (off.sites.length < 2 || others.length === 0) return undefined;
    return `${others.length < off.sites.length ? "Also at" : "At"} ${names(others.map((s) => s.name), "more sites")}.`;
  }
  if (p.down) return "It's down or switched off.";
  const blocked = p.ways.find((w) => w.stpBlocked);
  if (blocked) return `${capital(at(blocked))} has it too, but spanning tree blocks it.`;
  const sure = p.ways.find((w) => !w.workedOut && !w.stpUnknown);
  if (sure) return `The other way is ${at(sure)}.`;
  if (p.ways.length > 0) return `There may be another way: ${at(p.ways[0]!)}.`;
  if (p.missingVlans.length > 0) return `${capital(at(p.missingVlans[0]!))} would be another way, but VLAN ${off.vlan} isn't on it.`;
  return off.untagged && p.devices + lostBy(off) + off.mayLose === 0 ? `VLAN ${off.vlan} is untagged on this port.` : undefined;
}

/** What isn't known about it, for whoever opens that. */
export function notKnownOff(p: Pulled, off: VlanOff): string[] {
  const without = p.unknown.filter((u) => u.reason === "no_place").reduce((n, u) => n + u.devices, 0);
  const silent = p.goesBy.filter(doesntSay).map(nameOf);
  return [
    ...(off.mayGoOnTo.length > 0 ? [`VLAN ${off.vlan} may go on to ${names(off.mayGoOnTo)}.`] : []),
    ...(silent.length > 0 ? [`${names(silent)} ${it(silent.length, "doesn't", "don't")} say who's on ${it(silent.length, "it", "them")}.`] : []),
    ...off.serversWithoutPlace.map((name) => `Where ${visible(name)} is isn't known.`),
    ...(without > 0 ? [`${counted(without, "device has", "devices have")} an address in it, and it isn't known where ${it(without, "it's", "they're")} plugged in.`] : []),
    ...(p.quiet > 0 ? [`${many(p.quiet)} of them ${it(p.quiet, "hasn't", "haven't")} said anything lately, and ${it(p.quiet, "is", "are")} where ${it(p.quiet, "it was", "they were")} last heard.`] : []),
  ];
}

/** One line of the table, or of what a line opens to. */
export interface OffRow {
  key: string;
  name: string;
  /** In the inventory. */
  device: string;
  critical: boolean | number;
  /** It only may lose it. */
  may: boolean;
  at?: { port: string; on: string; device: string };
  what: string;
  inVlan: string;
  /** Whom it opens to, how many of them aren't listed, and what finds them. */
  inside: OffRow[];
  more: number;
  query: string;
  /** What a server opens to. */
  needs: { says: string; networks: { cidr: string; says: string }[]; more: number }[];
  /** In which of the two parts it would be. */
  part?: number;
}

const empty = { device: "", critical: false, may: false, inVlan: "", inside: [], more: 0, query: "", needs: [] } satisfies Partial<OffRow>;

const keepsWords = (keeps: number[]) => (keeps.length === 0 ? "" : keeps.length > 4 ? `keeps ${keeps.length} other VLANs` : `keeps VLAN ${list(keeps.map(String))}`);
const tag = (tagged: boolean) => (tagged ? "tagged" : "untagged");
const joined = (...parts: (string | false | undefined)[]) => capital(parts.filter(Boolean).join(", "));

/** Its address there, or how its port has it, and what it keeps. */
const inVlanWords = ({ address, tagged, keeps, fate }: InVlan, where: Where) => joined(where === "all" && address ? address : tag(tagged), keepsWords(keeps), fate === "rest_unknown" && "what else it has isn't known");

const others = (n: number) => counted(n, "other network");

/** How others need it, by whom else they have. */
const sharedWords: Record<"scopes" | "dns", Record<NonNullable<Need["shared"]> | "none", (networks: string) => string>> = {
  scopes: {
    only_one: (n) => `The only known DHCP server for ${n}`, one_of_two: (n) => `One of two DHCP servers for ${n}`, both_lost: (n) => `Both DHCP servers for ${n}`,
    partner_unknown: (n) => `DHCP server for ${n}, and where its partner is isn't known`, none: (n) => `DHCP server for ${n}`,
  },
  dns: {
    only_one: (n) => `The only DNS server handed out in ${n}`, one_of_two: (n) => `One of the DNS servers handed out in ${n}`, both_lost: (n) => `Handed out as a DNS server in ${n}, and no other is left there`,
    partner_unknown: (n) => `Handed out as a DNS server in ${n}`, none: (n) => `Handed out as a DNS server in ${n}`,
  },
};

/** How others need it, and how that's known. */
function needWords({ from, probably, number, shared }: Need): string {
  const says =
    from === "heard"
      ? `Gives out addresses in ${counted(number, "network")} that an eye hears`
      : from === "sign_ins"
        ? `${counted(number, "device")} signed in through it in 7 days`
        : from === "dns" && number === 0
          ? "Handed out as a DNS server"
          : sharedWords[from][shared ?? "none"](others(number));
  return probably ? `Probably ${uncapitalOne(says)}` : says;
}

const services: Record<InVlan["services"][number], string> = { dhcp: "DHCP", dns: "DNS", directory: "Directory", sign_in: "Sign-in", files: "Files", database: "Database", web: "Web" };
/** What a need says already. */
const covers: Record<Need["from"], InVlan["services"][number]> = { scopes: "dhcp", heard: "dhcp", sign_ins: "sign_in", dns: "dns" };

const typeOf = ({ type }: { type: string }) => (type ? capital(devicesOf(type, 1) ?? visible(type)) : "");

function serverRow({ device: d, on, needs }: VlanServer, where: Where): OffRow {
  const said = new Set(needs.map((n) => covers[n.from]));
  const own = (d.inVlan?.services ?? []).filter((s) => !said.has(s)).map((s) => services[s]);
  const [first] = needs;
  const what = [...own, ...(first ? [own.length > 0 ? lower(needWords(first)) : needWords(first)] : [])].join(", ");
  return {
    ...empty, key: `server ${d.device.id}`, name: d.device.name || "A device without a name", device: d.device.id, critical: d.critical, may: d.inVlan?.fate === "may",
    at: d.port ? { port: d.port, on: on.name, device: on.id } : undefined, what: what || typeOf(d), inVlan: d.inVlan ? inVlanWords(d.inVlan, where) : "",
    // If there's nothing more to say than on its line, that leads to the device.
    needs: needs.length < 2 && needs.every((n) => n.networks.length === 0) ? [] : needs.map((n) => ({
      says: n.from === "scopes" && needs.filter((o) => o.from === "scopes").length === 1 ? `${n.probably ? "Probably gives" : "Gives"} out addresses in ${others(n.number)}` : needWords(n),
      networks: n.networks.map(({ cidr, number }) => ({ cidr, says: n.from === "sign_ins" ? counted(number, "device") : n.from === "scopes" ? counted(number, "address given out", "addresses given out") : "" })),
      more: n.from === "sign_ins" ? 0 : Math.max(0, n.networks.length > 0 ? n.number - n.networks.length : 0),
    })),
  };
}

/** Only the first word, and not DHCP, which stays as it is. */
const lower = (says: string) => (/^[A-Z][a-z]/.test(says) ? uncapitalOne(says) : says);

const machineRow = (m: PulledMachine, what: string, inVlan = m.address ?? ""): OffRow => ({
  ...empty, key: `machine ${m.node || m.device || m.name}`, name: nameOf(m), device: m.device, critical: m.critical, at: m.port ? { port: m.port, on: m.on, device: m.onDevice } : undefined, what, inVlan,
});

const kindOf = (m: PulledMachine) => (isPoint(m) ? "Access point" : m.kind === "router" ? "Router" : "Switch");
const criticalIn = (list: { critical: boolean }[]) => list.filter((m) => m.critical).length;

/** Several machines in one line that opens to them. One is a line by itself. */
function machinesRow(key: string, name: string, of: PulledMachine[], all: number, what: (n: number) => string): OffRow[] {
  if (all === 0) return [];
  if (all === 1 && of.length === 1) return [machineRow(of[0]!, joined(kindOf(of[0]!), lower(what(1))))];
  return [{ ...empty, key, name, critical: criticalIn(of), what: what(all), inside: of.map((m) => machineRow(m, kindOf(m))), more: all - of.length }];
}

/** Everybody who loses it, and what else hangs on it. */
export function rowsOff(p: Pulled, off: VlanOff, where: Where): OffRow[] {
  const routers = off.routers.length > 1 ? off.routers.map((r) => r.machine) : [];
  const gateways = p.gateways.filter((g) => g.pulled);
  const gatewayOf = (networks: string[]) => `Gateway of ${names(networks, "more networks")}`;
  const isRouter = (g: { device?: string; name: string }) => routers.some((r) => (g.device ? r.device === g.device : r.name === g.name));
  const points = pointsOf(off);
  return [
    ...off.servers.map((s) => serverRow(s, where)),
    ...routers.map((r) => {
      const its = gateways.find((g) => (g.device ? g.device === r.device : g.name === r.name));
      return machineRow(r, its && its.networks.length > 0 ? gatewayOf(its.networks) : "Router");
    }),
    ...machinesRow("switches", counted(off.managed.switches, "switch", "switches"), off.managed.list.filter((m) => !isPoint(m)), off.managed.switches, (n) => it(n, "Loses its management address", "Lose their management address")),
    ...machinesRow("points", counted(off.managed.accessPoints, "access point"), off.managed.list.filter(isPoint), off.managed.accessPoints, (n) => `${it(n, "Its", "Their")} Wi-Fi may stop`),
    ...gateways.filter((g) => !isRouter(g)).map((g) => ({ ...empty, key: `gateway ${g.name} ${g.address}`, name: g.name || g.address, device: g.device ?? "", what: gatewayOf(g.networks), inVlan: g.name ? g.address : "" })),
    ...(where === "port" && points.list.length === 1 && machinesOf(points) === 1
      ? points.list.map((m) => machineRow(m, joined("Access point", m.devices === 0 && "nobody seen on it"), joined(tag(!off.untagged), keepsWords(m.vlans.filter((v) => v !== off.vlan)))))
      : off.wifi.map((w) => ({ ...empty, key: `wifi ${w.name}`, name: `Wi-Fi ${w.name}`, what: `Leads into it on ${counted(machinesOf(w.on), "access point")}`, inside: w.on.list.map((m) => machineRow(m, kindOf(m))), more: machinesOf(w.on) - w.on.list.length }))),
    ...p.eyes.filter((e) => !e.unknown).map((e) => ({
      ...empty, key: `eye ${e.name}`, name: e.name,
      what: e.onlyHears ? (e.onlyOne ? "Eye, the only one that hears it" : "Eye, wouldn't hear it") : e.switches.length > 0 ? `Eye, cut off: it reads ${e.switches.length > 3 ? counted(e.switches.length, "switch", "switches") : names(e.switches)}` : "Eye, cut off",
    })),
    ...off.scopes.map((s) => ({ ...empty, key: `scope ${s.network}`, name: s.network, what: counted(s.givenOut, "address given out", "addresses given out") })),
    ...(off.quietPorts.ports > 0
      ? [{
          ...empty, key: "quiet ports", name: counted(off.quietPorts.ports, "more port"), what: "Nobody seen in it", more: off.quietPorts.ports - off.quietPorts.list.length,
          inside: off.quietPorts.list.map((q) => ({ ...empty, key: `${q.switch.id} ${q.port}`, name: q.device.name || "A device without a name", device: q.device.id, at: { port: q.port, on: q.switch.name, device: q.switch.id }, what: typeOf(q) })),
        }]
      : []),
    ...p.groups.toSorted((a, b) => (a.part ?? 0) - (b.part ?? 0) || Number(a.may) - Number(b.may) || Number(b.list.some((d) => d.critical)) - Number(a.list.some((d) => d.critical)) || b.devices - a.devices).map((g) => ({
      ...empty, key: `${g.node} ${g.throughNode} ${g.may} ${g.part ?? ""}`, name: g.through || g.name || "On no known port", device: g.device, critical: criticalIn(g.list), may: g.may, what: whatTheyAre(g.devices, g.kinds), part: g.part,
      inVlan: g.lose ? `${many(g.lose)} ${it(g.lose, "keeps", "keep")} another VLAN` : "", inside: g.list.map((d) => deviceRow(d, g, where)), more: g.more, query: g.query,
    })),
  ];
}

const deviceRow = (d: PulledDevice, g: PulledGroup, where: Where): OffRow => ({
  ...empty, key: d.device.id, name: d.device.name || "A device without a name", device: d.device.id, critical: d.critical, may: !g.may && d.inVlan?.fate === "may",
  at: d.port ? { port: d.port, on: g.name, device: g.portsOf } : undefined, what: typeOf(d) || "Not known", inVlan: d.inVlan ? inVlanWords(d.inVlan, where) : "",
});

/** A VLAN on a port, to ask about. */
export interface VlanThere {
  id: number;
  name: string;
  untagged: boolean;
  /** How many are in it there. Not set if nobody can say. */
  devices?: number;
}

/** One end of a cable, or a port: what its switch says of it, and who's heard there. */
export interface PortEnd {
  port?: SwitchPort;
  names?: SwitchVlan[];
  heard?: MapVlan[];
}

/** Every VLAN on a port or at either end of a cable, the untagged one and those with somebody in them first. */
export function vlansThere(ends: PortEnd[]): VlanThere[] {
  const all = new Map<number, VlanThere>();
  for (const { port, names: called = [], heard = [] } of ends) {
    const untagged = port ? untaggedOn(port).filter((id) => id > 0) : [];
    const now = port?.attached.filter((a) => a.current) ?? [];
    // Behind an uplink, a switch lists nobody. And if the list was cut, a number would be too small.
    const complete = port !== undefined && port.role === "edge" && !port.leadsOn && now.length >= port.attachedCount;
    const seen = (id: number) => heard.find((v) => v.id === id)?.devices ?? (complete ? new Set(now.filter((a) => a.vlan === id).map((a) => a.device.id || a.mac)).size : undefined);
    for (const id of new Set([...untagged, ...(port?.tagged ?? []), ...now.flatMap((a) => a.vlan ?? []), ...heard.flatMap((v) => v.id ?? [])])) {
      const was = all.get(id);
      const devices = seen(id);
      all.set(id, {
        id, name: was?.name || nameBeside(id, called.find((v) => v.id === id)?.name ?? "") || nameBeside(id, heard.find((v) => v.id === id)?.name ?? ""), untagged: Boolean(was?.untagged) || untagged.includes(id),
        devices: was?.devices === undefined ? devices : Math.max(was.devices, devices ?? 0),
      });
    }
  }
  return [...all.values()].toSorted((a, b) => Number(b.untagged) - Number(a.untagged) || Number((b.devices ?? 0) > 0) - Number((a.devices ?? 0) > 0) || a.id - b.id);
}

/** Those that fit what's typed: the number itself first, then those that begin with it. */
export function findVlans(all: VlanThere[], typed: string): VlanThere[] {
  const text = typed.trim().toLowerCase();
  const rank = ({ id, name }: VlanThere) => (String(id) === text ? 0 : String(id).startsWith(text) ? 1 : String(id).includes(text) ? 2 : visible(name).toLowerCase().includes(text) ? 3 : 4);
  return all.map((vlan) => ({ vlan, at: rank(vlan) })).filter(({ at }) => at < 4).toSorted((a, b) => a.at - b.at).map(({ vlan }) => vlan);
}
