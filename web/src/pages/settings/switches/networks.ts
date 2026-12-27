// What the page of the network gear works out by itself: networks that somebody types, and how the gear in one does.

import { Mistake } from "../../../parts/useSubmit";
import { counted } from "../../../parts/words";
import type { Gear, GearInShort, Login, ManagementNetwork, Switch } from "../data/types";
import { isAddress } from "./addresses";

export const formPath = "/settings/switches/find";
/** A network has a page of its own, for whoever comes from an alert. */
export const networkPath = (network: Pick<ManagementNetwork, "id">) => `${formPath}/${encodeURIComponent(network.id)}`;

interface Block {
  first: number;
  length: number;
}

const sizeOf = (length: number) => 2 ** (32 - length);
const inside = (one: Block, other: Block) => one.length >= other.length && Math.floor(one.first / sizeOf(other.length)) === Math.floor(other.first / sizeOf(other.length));
const written = ({ first, length }: Block) => `${[24, 16, 8, 0].map((bits) => Math.floor(first / 2 ** bits) % 256).join(".")}/${length}`;

/** A network as it's written, also if somebody has written an address in it. Undefined if it's none. */
function blockOf(text: string): Block | undefined {
  const [address = "", length = "32", ...rest] = text.split("/");
  if (rest.length > 0 || !isAddress(address) || !/^\d{1,2}$/.test(length) || Number(length) > 32) return undefined;
  const at = address.split(".").reduce((all, part) => all * 256 + Number(part), 0);
  const size = sizeOf(Number(length));
  return { first: Math.floor(at / size) * size, length: Number(length) };
}

/** The networks in what somebody has typed or pasted, with commas, semicolons, spaces or lines between them. field is where it was typed. */
export function readNetworks(text: string, field: string): string[] {
  return text
    .split(/[\s,;]+/)
    .filter(Boolean)
    .map((part) => {
      if (part.includes(":")) throw new Mistake(`${part} is an IPv6 network, and gear is only looked for in IPv4 networks. Leave it out.`, field);
      const block = blockOf(part);
      if (!block) throw new Mistake(`"${part}" isn't a network. Write it like 192.0.2.0/24.`, field);
      return written(block);
    });
}

/** What's left of a network without some others: itself, nothing, or the parts around them. */
function around(block: Block, others: Block[]): Block[] {
  if (others.some((o) => inside(block, o))) return [];
  if (!others.some((o) => inside(o, block))) return [block];
  const length = block.length + 1;
  return [block.first, block.first + sizeOf(length)].flatMap((first) => around({ first, length }, others));
}

/** Whether two networks have an address in common. */
export function overlap(a: string, b: string): boolean {
  const [one, other] = [blockOf(a), blockOf(b)];
  return one !== undefined && other !== undefined && (inside(one, other) || inside(other, one));
}

/** Each address once: without what's in there twice, and without what has been added before. */
export function sorted(cidrs: string[], added: string[]): string[] {
  const blocks = cidrs.flatMap((cidr) => blockOf(cidr) ?? []);
  const known = added.flatMap((cidr) => blockOf(cidr) ?? []);
  return blocks
    .filter((one, i) => !blocks.some((other, k) => k !== i && inside(one, other) && (one.length > other.length || k < i)))
    .flatMap((one) => around(one, known))
    .sort((a, b) => a.first - b.first)
    .map(written);
}

/** The network knows a record exists. Only the device report says whether it is being read. */
export function withReadings<List extends { all: Gear[] }>(list: List, devices: Map<string, Switch>): List {
  return { ...list, all: list.all.map((g) => {
    if (g.state !== "read") return g;
    const device = g.record && devices.get(g.record.id);
    if (device?.state === "ok") return g;
    if (device?.state === "excluded") return { ...g, state: "alone", why: "its address is excluded" };
    return { ...g, readingProblem: device?.message || "No reading has been reported yet.", partly: device?.state === "warning", needsPerson: device?.needsPerson ?? false };
  }) };
}

export type Doing = "waiting" | "unread" | "partly" | "refused" | "unclear" | "silent" | "alone" | "maybe" | "looking" | "known" | "read" | "excluded" | "left" | "away";

/** What's tried again within that time is still being looked at. */
const soon = 60 * 60_000;

export function doing(g: Gear): Doing {
  if (g.readingProblem) return !g.needsPerson ? "looking" : g.partly ? "partly" : "unread";
  // It's only there, and nothing says that it's gear.
  const only = g.marks.length > 0 && g.marks.every((m) => m === "in_network");
  if (only && (g.state === "unreachable" || g.state === "waits" || g.state === "alone")) return "maybe";
  switch (g.state) {
    case "unreachable":
      return g.scheduled || (g.nextTry && g.nextTry.getTime() - Date.now() < soon) ? "looking" : "silent";
    case "alone":
      // One that could be read all the same is one that somebody has excluded.
      return g.key !== "" ? "excluded" : "alone";
    case "waits":
      return g.group === "maybe" ? "maybe" : g.needsPerson ? "waiting" : "looking";
    case "trying":
      return "looking";
    case "known":
      return g.scheduled ? "looking" : "known";
    default:
      return g.state;
  }
}

export const order: Doing[] = ["unread", "partly", "refused", "waiting", "unclear", "silent", "alone", "maybe", "looking", "known", "read", "excluded", "left", "away"];
/** What isn't as it should be, and doesn't get so without somebody: the server says that. With 400 access points behind a controller, nobody has to do anything. */
export const needsLook = (g: Gear) => g.needsPerson === true && !["maybe", "looking", "known", "read", "excluded", "left", "away"].includes(doing(g));

const words: Record<Doing, (n: number) => string> = {
  unread: (n) => `${n} ${n === 1 ? "isn't" : "aren't"} read`,
  partly: (n) => `${n} read, but something is missing`,
  waiting: (n) => `${n} waiting`,
  refused: (n) => `${n} refused the login`,
  unclear: (n) => `${n} may be known already`,
  silent: (n) => `${n} ${n === 1 ? "doesn't" : "don't"} answer`,
  alone: (n) => `${n} can't be read now`,
  maybe: (n) => `${n} might be network gear`,
  looking: (n) => `${n} ${n === 1 ? "is" : "are"} being looked at`,
  known: (n) => `${n} known, and not read`,
  read: (n) => `${n} ${n === 1 ? "is" : "are"} read`,
  excluded: (n) => `${n} excluded`,
  left: (n) => `${n} left out`,
  away: (n) => `${n} out of service`,
};

export const titleOf = (what: Doing, n: number) => words[what](n);

export function byDoing(all: Gear[]): { what: Doing; gear: Gear[] }[] {
  const groups = Map.groupBy(all, doing);
  return order.flatMap((what) => (groups.has(what) ? [{ what, gear: groups.get(what)! }] : []));
}

/** Each device once. A router is in the list of every network that it has an address in, and one that fails isn't 250. */
export function once(all: Gear[]): Gear[] {
  const seen = new Set<string>();
  return all.filter(({ record }) => !record || (!seen.has(record.id) && seen.add(record.id)));
}

/** In a few words, with what's read first: "14 are read, 3 need a look". */
export function inShort(all: Gear[]): string {
  const [read, look] = [all.filter((g) => doing(g) === "read").length, all.filter(needsLook).length];
  const looking = all.filter((g) => doing(g) === "looking").length;
  const said = [read > 0 && words.read(read), look > 0 && `${look} ${look === 1 ? "needs" : "need"} a look`, looking > 0 && words.looking(looking)].filter(Boolean);
  return said.join(", ") || byDoing(all).map(({ what, gear }) => titleOf(what, gear.length)).join(", ") || "Nothing found yet";
}

/** Up to so many networks are open on the page. With more, each is a line that opens. */
export const mostOpen = 5;

/** Those with something to look at come first, and those that are left alone last. */
export function inOrder<T extends { one: ManagementNetwork; list?: GearInShort }>(networks: T[]): T[] {
  const rank = ({ one, list }: T) => (one.leftAloneAt ? 2 : list?.all.some(needsLook) || list?.isPaused ? 0 : 1);
  return networks.toSorted((a, b) => rank(a) - rank(b));
}

export const namesOf = (names: string[], most = 2) => (names.length > most + 1 ? `${names.slice(0, most).join(", ")} and ${counted(names.length - most, "other", "others")}` : new Intl.ListFormat("en").format(names));

/** Where each device stands on the strip of its network, from 0 to 1. */
export function placeOf(cidr: string, address: string): number | undefined {
  const [network, at] = [blockOf(cidr), blockOf(address)];
  return network && at && inside(at, network) ? (at.first - network.first) / sizeOf(network.length) : undefined;
}

/** Whether whoever can listen in on the way can read what's sent with a login. */
export const isOpen = ({ access }: Pick<Login, "access">) => access.version === "v2c" || access.priv === "none";
export const canListen = "Whoever can listen in this network can read it.";
