import type { GearList, Login, Logins, ManagementNetwork, Named, Range, Switch } from "../data/types";
import { inNetwork, isAddress } from "./addresses";

/** A network that's there, or that's made with the press. */
export type CareNetwork =
  | {
      made: ManagementNetwork;
      /** The logins that are tried on what's handed to it, in that order. SNMPv2c isn't among them. */
      logins: Named[];
      /** How many in its list could be read, and wait for somebody after a first press here. The others are read once they answer. */
      waits: number;
    }
  | { cidr: string; space: Named; siteId: string; eyes: Named[] };

/** Those that somebody has set up by hand, with one login, and that Panoptes can look after. */
export interface CareGroup {
  /** The same as long as it's about the same login. */
  key: string;
  /** Not set if each of them has it as its own. Then they share it from the press on, which changes nothing about it. */
  login?: Named;
  /** With why it isn't looked after yet, if that was tried before. */
  gear: { one: Switch; network: CareNetwork; why?: string }[];
}

export interface Care {
  groups: CareGroup[];
  /** Why the others can't come along, in words without a period at the end. */
  cannot: { one: Switch; why: string }[];
  /** Those that somebody has handed over, and that no login of the network has worked on yet, with how far that is. */
  trying: { one: Switch; why: string }[];
}

/** The server's: more addresses are too many to ask, and more logins too many to try on one device. */
const [largest, mostLogins] = [16, 5];

const lengthOf = (cidr: string) => Number(cidr.split("/")[1]);
const overlap = (a: string, b: string) => within(a, b) || within(b, a);
const within = (cidr: string, other: string) => lengthOf(other) <= lengthOf(cidr) && inNetwork(cidr.split("/")[0]!, other);

export const cidrOf = (n: CareNetwork) => ("made" in n ? n.made.settings.cidr : n.cidr);
export const networkKey = (n: CareNetwork) => ("made" in n ? n.made.id : `${n.space.id} ${n.cidr}`);

interface Known {
  switches: Switch[];
  managed: ManagementNetwork[];
  /** What the server says about each of them, by its ID. One that isn't loaded yet isn't there. */
  lists: Map<string, GearList>;
  ranges: Range[];
  logins: Logins;
}

/**
 * What it takes to have Panoptes look after everything that was set up by hand. The networks come from the ranges that the
 * addresses are in, and the logins from the devices: nobody has to know or enter anything again.
 */
export function careOf({ switches, managed, lists, ranges, logins }: Known): Care {
  const cannot: Care["cannot"] = [];
  const trying: Care["trying"] = [];
  const found: CareGroup["gear"] = [];
  const wanted: { one: Switch; range: Range }[] = [];
  for (const one of switches) {
    const { address, port } = one.settings;
    if (one.outSince || one.displaced || !one.poller || !one.access) continue;
    const no = (why: string) => cannot.push({ one, why });
    // What a network tries is encrypted, so this holds whether or not there's a network for it already.
    if (one.access.version !== "v3") {
      no("it's read with a community string, which anybody on the way can read. Panoptes only looks after gear with an encrypted login for now");
      continue;
    }
    const network = managed.find((m) => m.space.id === one.space.id && inNetwork(address, m.settings.cidr));
    if (network) {
      // The server knows best about a network that's there: who is looked after already, and who can't be.
      const there = lists.get(network.id);
      const row = there?.all.find((g) => g.record?.id === one.id);
      if (!there) no(`what's in ${network.settings.cidr} can't be loaded now`);
      else if (row?.handOverKey) found.push({ one, why: row.why, network: { made: network, logins: there.goesOn.logins, waits: there.goesOn.since ? 0 : there.all.filter((g) => g.state === "waits" && g.key !== "").length } });
      else if (row?.handOverProblem) no(row.handOverProblem);
      // Then the server doesn't say about any of them whether it could be.
      else if (!there.canRead) no(there.cannotRead);
      else if (!row && there.more > 0) no(`there's more in ${network.settings.cidr} than fits in its list. Name smaller networks`);
      else if (!row) no(`it isn't in the list of ${network.settings.cidr} now`);
      // One that the network looks after can say why as well, such as that its login is kept back. Then it isn't read.
      else if (row.state === "read" && row.why && !row.bothAnswer) trying.push({ one, why: row.why });
      continue;
    }
    const range = ranges
      .filter((r) => r.space.id === one.space.id && !r.settings.cidr.includes(":") && inNetwork(address, r.settings.cidr))
      .sort((a, b) => lengthOf(b.settings.cidr) - lengthOf(a.settings.cidr))[0];
    if (!isAddress(address)) no("it's read at an IPv6 address, and a network that Panoptes looks after is an IPv4 one for now");
    else if (port !== 161) no(`it's read on port ${port}, and in a network that Panoptes looks after, only port 161 is asked`);
    else if (one.access.priv === "none") no("its login isn't encrypted, so it isn't for a whole network");
    else if (!range) no("its address is in none of your ranges, so Panoptes doesn't know which network that is. Add a network for it");
    else if (lengthOf(range.settings.cidr) < largest) no(`its range ${range.settings.cidr} is too large to ask every address there. Add a smaller network for it`);
    else {
      // The server doesn't take two that overlap, and would only say so once the logins are shared.
      const other = managed.find((m) => m.space.id === one.space.id && overlap(m.settings.cidr, range.settings.cidr));
      if (other) no(`its range ${range.settings.cidr} overlaps with ${other.settings.cidr}, which Panoptes looks after already. Add a smaller network for it`);
      else wanted.push({ one, range });
    }
  }

  // Two networks can't overlap, so a range within another one that's needed too goes with that.
  const cidrs = (space: string) => wanted.filter((w) => w.one.space.id === space).map((w) => w.range.settings.cidr);
  const made = new Map<string, Extract<CareNetwork, { cidr: string }>>();
  for (const { one, range } of wanted) {
    const cidr = cidrs(one.space.id).filter((c) => within(range.settings.cidr, c)).sort((a, b) => lengthOf(a) - lengthOf(b))[0]!;
    const key = `${one.space.id} ${cidr}`;
    const network = made.get(key) ?? { cidr, space: one.space, siteId: one.site.id, eyes: [] };
    if (!network.eyes.some((e) => e.id === one.poller!.id)) network.eyes.push(one.poller!);
    made.set(key, network);
    found.push({ one, network });
  }

  const groups = new Map<string, CareGroup>();
  for (const { one, network, why } of found) {
    const same = logins.same.find((s) => s.switches.some((x) => x.id === one.id));
    const login = one.access!.login ?? same?.login;
    const key = login ? `login ${login.id}` : same ? `same ${same.switches.map((s) => s.id).toSorted()[0]}` : `own ${one.id}`;
    const group = groups.get(key) ?? { key, login, gear: [] };
    group.gear.push({ one, network, why });
    groups.set(key, group);
  }
  // Each login of a network can be tried on whatever is new there, so there's an end to them.
  const all = [...groups.values()].sort((a, b) => b.gear.length - a.gear.length);
  for (const network of made.values()) {
    for (const group of all.filter((g) => g.gear.some((x) => x.network === network)).slice(mostLogins)) {
      for (const { one } of group.gear.filter((x) => x.network === network)) cannot.push({ one, why: `${network.cidr} would have more than ${mostLogins} logins, and each of them can be tried on whatever is new there` });
      group.gear = group.gear.filter((x) => x.network !== network);
    }
  }
  return { groups: all.filter((g) => g.gear.length > 0), cannot, trying };
}

/** A name for a login that has none yet: the place, if nobody else goes by that, what it is for if it has several, or else its device. */
export function nameFor({ gear }: CareGroup, taken: Pick<Login, "name">[]): string {
  const free = (name: string) => !taken.some((l) => l.name.toLowerCase() === name.toLowerCase());
  const [site, ...others] = new Set(gear.map((g) => g.one.site.name));
  if (others.length === 0 && site && free(site)) return site;
  if (others.length > 0 && free("Network gear")) return "Network gear";
  const first = `Like ${gear[0]!.one.settings.name}`;
  return free(first) ? first : `${first}, ${gear[0]!.one.settings.address}`;
}
