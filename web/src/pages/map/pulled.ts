// What to say about something that's pulled. Somebody may be holding the cable while they read it: who's cut off comes first, then what they are and
// where. What isn't known about them comes last, and nothing is said about anybody else.

import { capital, counted, list } from "../../parts/words";
import { visible } from "../../text/untrusted";
import { forHowLong } from "../search/parts/Ago";
import { devicesOf } from "../search/parts/names";
import type { Pulled, PulledDevice, PulledGroup, PulledMachine, PulledWay } from "./data/types";

/** Names in a sentence. The rest is counted. */
export function names(all: string[], more = "more", most = 3): string {
  const shown = all.length > most ? [...all.slice(0, most - 1), `${(all.length - most + 1).toLocaleString("en")} ${more}`] : all;
  return list(shown.map(visible));
}

export const nameOf = (m: { name: string; kind: PulledMachine["kind"] }) => m.name || (m.kind === "access_point" ? "an access point" : "a switch");
export const it = (n: number, one: string, many: string) => (n === 1 ? one : many);
export const isPoint = (m: PulledMachine) => m.kind === "access_point";

/** Nobody knows who's on it. For access points, that's said in words of its own. */
export const doesntSay = (m: PulledMachine) => !isPoint(m) && !m.read && !m.stale;

/** Those that this goes by, and that can't say who's on them: nobody reads them, or they've stopped answering. */
const silent = (p: Pulled) => [...p.behind.filter((m) => m.picked), ...p.goesBy].filter((m) => doesntSay(m) || m.stale);

/** The machines that are cut off, or that may be. What's picked itself isn't one of them: whoever pulls it knows that. */
const machines = ({ behind }: Pulled, may: boolean) => behind.filter((m) => !m.picked && Boolean(m.wayUnknown) === may);

/** Of the reasons, the one that isn't about what's cut off: it only says that somebody could be. */
const uncounted = (p: Pulled) => p.unknown.filter((u) => u.reason === "no_place").reduce((n, u) => n + u.devices, 0);
const doubtful = (p: Pulled) => p.unknown.filter((u) => u.reason !== "no_place").reduce((n, u) => n + u.devices, 0);

/** The blocked link is the only known way of somebody. So it can have taken over since that was read, and isn't just a backup. */
const onlyWay = (p: Pulled) => p.stpBlocked === true && (machines(p, true).length > 0 || doubtful(p) > 0);

/** Who it is, as in "sw-annex, 9 devices and 3 access points". */
function who(p: Pulled, may: boolean): string | undefined {
  const all = machines(p, may);
  const switches = all.filter((m) => !isPoint(m));
  const points = all.filter(isPoint);
  const devices = may ? doubtful(p) : p.devices;
  const eyes = p.eyes.filter((e) => !e.onlyHears && (may ? e.unknown && e.notRead : !e.unknown));
  // Up to two switches have their names here, and an access point if it's the only one.
  const alone = switches.length <= 2 && points.length === 1 && points[0]!.name !== "";
  const named = switches.length <= 2 ? [...switches, ...(alone ? points : [])].map((m) => visible(nameOf(m))) : [];
  const parts = [
    ...named,
    ...(devices > 0 ? [`${!may && (p.atLeast || p.sideUnknown) ? "at least " : ""}${counted(devices, "device")}`] : []),
    ...(points.length > 0 && !alone ? [counted(points.length, "access point")] : []),
    ...(switches.length > 2 ? [counted(switches.length, "switch", "switches")] : []),
  ];
  if (parts.length === 0) parts.push(...(eyes.length > 2 ? [counted(eyes.length, "eye")] : eyes.map((e) => visible(e.name))));
  if (parts.length === 0) return undefined;
  // A name stays as it is, whatever it begins with.
  const first = named.length > 0 || devices === 0 ? parts[0]! : capital(parts[0]!);
  return enumerate([first, ...parts.slice(1)]);
}

/** "9 devices and 3 access points", and with more of them, a comma between the others. */
export const enumerate = (parts: string[]) => (parts.length < 2 ? parts.join("") : `${parts.slice(0, -1).join(", ")} and ${parts.at(-1)}`);

/** What comes of it, in one line. */
export function headline(p: Pulled): string {
  if (p.down) return "Nothing goes through it now";
  const cut = who(p, false);
  const may = who(p, true);
  if (cut && may) return `${cut} would be cut off, and ${may} may be`;
  if (cut) return `${cut} would be cut off`;
  if (may) return `${may} may be cut off`;
  // That nobody would be takes a gateway that's known, or a side that's clearly the rest.
  if (silent(p).length > 0 || p.onlyRouterKnows > 0 || p.sideUnknown) return "Nobody knows who would be cut off";
  const uncovered = new Set(p.eyes.filter((e) => e.onlyHears).flatMap((e) => e.networks));
  if (uncovered.size > 0) return uncovered.size === 1 ? "A network would lose coverage" : "Some networks would lose coverage";
  return "Nobody would be cut off";
}

/** What there is to know at once: what saves the others, or why it isn't certain. */
export function lines(p: Pulled): string[] {
  const out: string[] = [];
  const say = (when: unknown, text: () => string) => when && out.push(text());
  const some = p.devices > 0 || machines(p, false).length > 0;

  say(p.down, () => "It's down or switched off.");
  const blocked = p.stpReadAt ? `Spanning tree blocked this link when it was last read, ${forHowLong(p.stpReadAt)} ago` : "Spanning tree blocks this link";
  say(p.stpBlocked && !p.down, () => (onlyWay(p) ? `${blocked}. Traffic can go through it by now.` : `${blocked}, so nothing goes through it.`));
  const [mute, gone] = [silent(p).filter((m) => !m.stale), silent(p).filter((m) => m.stale)];
  say(mute.length > 0, () => `${names(mute.map(nameOf))} ${it(mute.length, "doesn't", "don't")} say who's on ${it(mute.length, "it", "them")}.`);
  for (const m of gone) say(true, () => `${visible(nameOf(m))} has stopped answering${m.lastSeen ? `, and was last read ${forHowLong(m.lastSeen)} ago` : ""}.`);

  for (const e of p.eyes.filter((e) => e.onlyHears && e.networks.length > 0)) {
    out.push(`${visible(e.name)} would stay connected, but no eye would hear ${names(e.networks, "more networks")}.`);
  }
  say(p.sideUnknown && !p.down, () => "It isn't known which side has the gateway.");

  const others = p.anotherWay + p.maybeAnotherWay;
  say(others > 0 && p.ways.length === 0, () => (some ? `For ${counted(others, "other device")}, there's another way.` : p.anotherWay > 0 ? "There's another way." : "There may be another way."));
  if (others > 0 && p.ways.length > 0) {
    const [first, ...more] = [...p.ways.filter((w) => !w.workedOut), ...p.ways.filter((w) => w.workedOut)];
    const reserve = first!.stpBlocked ? ". Spanning tree holds it in reserve" : "";
    const start = some ? `For ${counted(others, "other device")}, there's ${first!.workedOut ? "maybe " : ""}another way:` : first!.workedOut ? "There may be another way:" : more.length > 0 ? "The other ways are" : "The other way is";
    say(true, () => `${start} ${list([first!, ...more].slice(0, 2).map(way))}${reserve}.`);
  }
  for (const [where, those] of [...Map.groupBy(p.missingVlans, port)].slice(0, 2)) {
    say(true, () => `${where} would be another way, but VLAN ${list(those.map((v) => String(v.vlan)))} ${it(those.length, "isn't", "aren't")} on it.`);
  }
  for (const through of new Set([...p.unknown.map((u) => u.notRead), ...machines(p, true).map((m) => m.notRead), ...p.eyes.map((e) => e.notRead)])) {
    say(through, () => `The only other way leads through ${visible(through!)}, which nobody reads.`);
  }
  for (const g of p.gateways.filter((g) => g.pulled)) {
    say(some && g.onlyFor.length > 0, () => `${visible(g.name || g.address)} is the only gateway of ${g.onlyFor.length > 3 ? counted(g.onlyFor.length, "network") : names(g.onlyFor)}.`);
    say(g.virtual, () => `Several routers share an address of ${visible(g.name || g.address)}, so another one may take over.`);
  }
  say(p.anotherGateway > 0, () => `${counted(p.anotherGateway, "device loses", "devices lose")} one gateway, and still ${it(p.anotherGateway, "has", "have")} another.`);
  say(p.apart.length > 1, () => `${list(p.apart.map((s) => visible(s.name)))} wouldn't be connected any more.`);

  const { lag } = p;
  say(lag && lag.left > 0, () => `It's one of ${lag!.cables} cables that work as one. ${lag!.left} of them ${it(lag!.left, "stays", "stay")} up.`);
  say(lag && lag.left === 0 && lag.up > 1, () => `This is about all ${lag!.cables} cables that work as one.`);
  say(lag && lag.left === 0 && lag.up === 1 && !p.down, () => `Of the ${lag!.cables} cables that work as one, this is the only one that's up.`);
  say(p.stack > 1, () => `It's a stack of ${p.stack} switches, and this is about all of them.`);
  return out;
}

/** As much as there's room for. What most devices are in comes first, after whatever says that the number above isn't all. */
const mostUnknown = 3;

/** What isn't known about this, for whoever opens it. */
export function notKnown(p: Pulled): { title: string; lines: string[] } | undefined {
  const always: string[] = [];
  const out: [devices: number, line: string][] = [];
  const say = (n: number, line: (n: string) => string) => n > 0 && out.push([n, line(n.toLocaleString("en"))]);
  const left = uncounted(p);
  if (left > 0) always.push(`${it(left, "It has", "They have")} an address, and it isn't known where ${it(left, "it's", "they're")} plugged in. ${it(left, "It", "They")} could be behind this.`);
  if (p.sitesRead) always.push(`Only ${p.sitesRead} sites were looked at.`);
  const eyes = p.eyes.filter((e) => e.unknown && !e.notRead);
  if (eyes.length > 0) always.push(`It isn't known whether ${names(eyes.map((e) => e.name))} would be cut off.`);
  say(p.onlyRouterKnows, (n) => `${n} ${it(p.onlyRouterKnows, "device was", "devices were")} on it before, and only a router still has ${it(p.onlyRouterKnows, "its address", "their addresses")}.`);
  say(p.quiet, (n) => `${n} of them ${it(p.quiet, "hasn't", "haven't")} said anything lately, and ${it(p.quiet, "is", "are")} where ${it(p.quiet, "it was", "they were")} last heard.`);
  for (const [reason, why] of Object.entries(whyNot)) {
    if (reason === "no_way" && onlyWay(p)) continue; // that's said above
    const n = p.unknown.filter((u) => u.reason === reason).reduce((sum, u) => sum + u.devices, 0);
    if (n > 0) always.push(`${n.toLocaleString("en")} ${it(n, "device is", "devices are")} ${why}.`); // the headline counts them
  }
  const open = p.ways.filter((w) => w.stpUnknown && !w.workedOut).length > 0;
  if (p.anotherWay > 0 && open) out.push([1, "Whether spanning tree has the other way open isn't known."]);
  say(p.vlansUnknown, () => "It isn't known whether every VLAN is on the other way.");
  if (always.length + out.length === 0) return undefined;
  const more = out.toSorted(([a], [b]) => b - a).slice(0, Math.max(0, mostUnknown - always.length)).map(([, line]) => line);
  return { title: left > 0 ? `${counted(left, "device")} ${it(left, "isn't", "aren't")} counted` : "What isn't known", lines: [...always, ...more] };
}

/** Of those that may be cut off, if it isn't because of a switch that nobody reads. That's said above. */
const whyNot: Partial<Record<Pulled["unknown"][number]["reason"], string>> = {
  no_way: "only known to have a way that spanning tree blocks",
  behind_which: "on a port with several switches behind it, and nobody knows behind which",
  which_vlan: "in several VLANs, and nobody knows which one matters",
  other_switch: "on two switches at once, and nobody knows the other one",
  another_router: "in a network with another router, and nobody knows whether they use it",
};

const port = (w: { name: string; port: string }) => (w.port ? `${visible(w.port)} of ${visible(w.name)}` : `A port of ${visible(w.name)}`);
const way = (w: PulledWay) => `${w.port ? `port ${visible(w.port)}` : "a port"} of ${visible(w.name)}, to ${visible(w.to)}`;

/** A line of the table: a switch, an access point or an eye that's cut off, with whoever is on it. */
export interface Row {
  key: string;
  name: string;
  /** In the inventory. */
  device: string;
  /** The switch that its devices' ports are on, and that one's name. */
  portsOf: string;
  portsOn: string;
  /** It is itself, or so many of the devices on it are. */
  critical: boolean | number;
  may: boolean;
  /** Where it's plugged in, if that's known. */
  at?: { port: string; on: string; device: string };
  what: string;
  vlans: number[];
  list: PulledDevice[];
  /** How many of them aren't listed. */
  more: number;
  query: string;
}

/** What the devices of a row are, as in "9 devices: 4 desk phones, 3 computers, 2 printers". */
export function whatTheyAre(devices: number, kinds: { type: string; devices: number }[]): string {
  const known = kinds.filter((k) => k.type !== "");
  const shown = known.length > 3 ? known.slice(0, 2) : known;
  const rest = devices - shown.reduce((n, k) => n + k.devices, 0);
  if (shown.length === 0) return counted(devices, "device");
  const parts = [...shown.map((k) => `${k.devices.toLocaleString("en")} ${devicesOf(k.type, k.devices) ?? visible(k.type)}`), ...(rest > 0 ? [counted(rest, "other")] : [])];
  return devices === 1 ? capital(parts[0]!.replace(/^1 /, "")) : `${counted(devices, "device")}: ${parts.join(", ")}`;
}

export function rowsOf(p: Pulled): Row[] {
  const rows: Row[] = [];
  const left = new Set(p.groups);
  for (const m of p.behind) {
    const own = p.groups.filter((g) => (g.through ? g.throughNode : g.node) === m.node);
    if (m.picked && own.length === 0) continue;
    // Some of its devices can be cut off, and others only may be, if they're in different VLANs.
    const parts = own.length > 0 ? [...Map.groupBy(own, (g) => g.may).values()] : [[]];
    for (const groups of parts) {
      for (const g of groups) left.delete(g);
      const may = groups[0]?.may ?? Boolean(m.wayUnknown);
      const devices = groups.reduce((n, g) => n + g.devices, 0);
      const at = m.port && !m.picked ? { port: m.port, on: m.on, device: m.onDevice } : socketOf(groups, m.picked ? "" : m.device);
      const notes = [
        ...(isPoint(m) ? ["Access point"] : []),
        devices > 0 ? whatTheyAre(devices, sum(groups.flatMap((g) => g.kinds))) : isPoint(m) ? "nobody seen on it" : doesntSay(m) ? "" : "Nobody on it",
        ...(doesntSay(m) ? ["doesn't say who's on it"] : []),
        ...(m.stale ? [m.lastSeen ? `last answered ${forHowLong(m.lastSeen)} ago` : "doesn't answer"] : []),
      ].filter(Boolean);
      rows.push({
        key: `${m.node} ${may}`, name: m.picked ? `Plugged into ${nameOf(m)}` : nameOf(m), device: m.device, portsOf: groups[0]?.portsOf ?? "", portsOn: groups[0]?.name ?? "", critical: m.critical || criticalIn(groups), may,
        at, what: capital(notes.map((n, i) => (i === 0 ? n : uncapitalOne(n))).join(", ")),
        vlans: groups.length > 0 ? all(groups.flatMap((g) => g.vlans)) : m.vlans, list: besides(at, groups), more: groups.reduce((n, g) => n + g.more, 0), query: groups.length === 1 ? groups[0]!.query : "",
      });
    }
  }
  for (const g of left) {
    const at = socketOf([g], g.through ? g.device : "");
    rows.push({
      key: `${g.node} ${g.through} ${g.may}`, name: g.through || `Plugged into ${g.name}`, device: g.device, portsOf: g.portsOf, portsOn: g.name, critical: criticalIn([g]), may: g.may, at, what: whatTheyAre(g.devices, g.kinds), vlans: g.vlans, list: besides(at, [g]), more: g.more, query: g.query,
    });
  }
  for (const e of p.eyes.filter((e) => !e.onlyHears && (!e.unknown || e.notRead))) {
    const does = [...(e.networks.length > 0 ? [`nobody else hears ${names(e.networks, "more networks")}`] : []), ...(e.switches.length > 0 ? [`it reads ${names(e.switches)}`] : [])];
    rows.push({ key: `eye ${e.name}`, name: e.name, device: "", portsOf: "", portsOn: "", critical: false, may: e.unknown, what: does.length > 0 ? `Eye, ${does.join(", and ")}` : "Eye", vlans: [], list: [], more: 0, query: "" });
  }
  const devices = (r: Row) => r.list.length + r.more;
  return rows.toSorted((a, b) => Number(a.may) - Number(b.may) || Number(Boolean(b.critical)) - Number(Boolean(a.critical)) || devices(b) - devices(a));
}

/** The port that all of them come in by, unless it's one of the machine's own (device). */
function socketOf(groups: PulledGroup[], device: string): Row["at"] {
  const [port, ...others] = new Set(groups.flatMap((g) => g.ports));
  const [first] = groups;
  return port && others.length === 0 && first && first.portsOf !== device ? { port, on: first.name, device: first.portsOf } : undefined;
}

/** The devices of a row. A port that the row has already isn't said again with each of them. */
const besides = (at: Row["at"], groups: PulledGroup[]) => groups.flatMap((g) => g.list.map((d) => (at && d.port === at.port && g.portsOf === at.device ? { ...d, port: "" } : d)));

const criticalIn = (groups: PulledGroup[]) => groups.reduce((n, g) => n + g.list.filter((d) => d.critical).length, 0);
export const uncapitalOne = (note: string) => (/^\d/.test(note) ? note : note.charAt(0).toLowerCase() + note.slice(1));
const all = (vlans: number[]) => [...new Set(vlans)].toSorted((a, b) => a - b);

function sum(kinds: { type: string; devices: number }[]) {
  const count = new Map<string, number>();
  for (const { type, devices } of kinds) count.set(type, (count.get(type) ?? 0) + devices);
  return [...count].map(([type, devices]) => ({ type, devices })).toSorted((a, b) => b.devices - a.devices);
}

/** Up to four VLANs, and how many more. */
export const vlanWords = (vlans: number[]): string => (vlans.length > 4 ? `${vlans.slice(0, 3).join(", ")} and ${vlans.length - 3} more` : vlans.join(", "));
