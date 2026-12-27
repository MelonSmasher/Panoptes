import { utcDayWords, whenWords } from "../../../parts/dates";
import { called, list } from "../../../parts/words";
import type { Event, EventFilter, MonitorApi } from "../../monitor/data/types";
import type { DhcpSegment } from "../../settings/data/types";
import { unheardWords } from "../../../shell/Unheard";
import { daysLeft, endsSoon, lastNotice } from "../../settings/sign-in/ends";
import { canList } from "../data/rangeAddresses";
import type { Device, Hit, Named } from "../data/types";
import type { OfflineEye, Unwatched } from "../data/watching";
import { elsewhere } from "../parts/affected";
import { contestWords, isRouters } from "../parts/contest";
import { whyNobody } from "../parts/presence";
import { protocolName } from "../parts/protocols";
import { searchPath, termFor } from "../query/build";

/** Something that somebody should see to. Its words are ours, but the names in them are the network's. */
export interface Item {
  key: string;
  urgent: boolean;
  /** Even before everything else that's urgent: nobody would hear of the rest, or somebody may have the address of a router. */
  first?: boolean;
  /** What it's about, such as a device's name. */
  who: string;
  what: string;
  /** When it was found out, or when it happened. */
  at?: Date;
  to: string;
  /** The networks that it's about, if there are several. */
  networks?: Network[];
}

interface Network {
  id: string;
  cidr: string;
  /** What tells it from the others: what doesn't answer there, and its site if they have several. */
  more: string;
  to: string;
}

export const exploitedQuery = "vuln.kev:true vuln.confidence:likely";
export const expiredQuery = "ssl.cert.expired:true";

const day = 86_400_000;
export const week = 7 * day;
/** Panoptes forgets an unknown DHCP server after that time too. */
export const longAgo = 90 * day;

/** What stays urgent until somebody does something about it. New devices are asked for by themselves, because a day with many of them would push these out. */
export const urgentTypes = ["service.database_open", "device.ip_conflict", "eye.unapproved"];
/** For whoever may not see the list of DHCP servers. */
export const rogueType = "dhcp.rogue_server";

/** How many lines there are before "14 more". */
export const mostItems = 8;
/** How many new devices have a line, and how many are looked into to find those that nobody has said anything about. */
export const mostNew = 3;
export const mostNewAsked = 10;
/** How many devices are asked whether they're still like that. */
export const mostAsked = 40;

const [atOnce, mostPages] = [200, 5];

/** All events of some kinds, and not only the newest page. If there are too many even so, it says that some are missing. */
export async function allEvents(api: MonitorApi, filter: EventFilter, signal?: AbortSignal): Promise<{ events: Event[]; cut: boolean }> {
  const events: Event[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < mostPages; page++) {
    const { events: some, next } = await api.events({ ...filter, atOnce }, cursor, signal);
    events.push(...some);
    if (!next) return { events, cut: false };
    cursor = next;
  }
  return { events, cut: true };
}

const devicePath = (id: string, tab = "") => `/device/${encodeURIComponent(id)}${tab && `/${tab}`}`;

/** The events that only count if the device is still like that: the newest for each device and type, and for each address in a conflict. */
export function toCheck(events: Event[]): Event[] {
  const seen = new Set<string>();
  return events.filter(({ type, device, detail }) => {
    const key = `${type} ${device?.id} ${detail?.kind === "ip_conflict" ? `${detail.space.id} ${detail.ip}` : ""}`;
    if (!device || !["service.database_open", "device.ip_conflict", "device.new"].includes(type) || seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/** Up to three eyes have a line each, and so do up to three DHCP servers on a network. */
const mostEyes = 3;

/** Those that are offline now, however long ago that was. The events about it pass. */
function offlineEyes(offline: OfflineEye[], unwatched: Unwatched[]): Item[] {
  const missedBy = (eye: Named) => unwatched.filter((u) => u.ranges[0]?.notWatched.watchers.some((w) => w.who.id === eye.id));
  // Branches often have the same addresses, so the site says more than those.
  const watches = (missed: Unwatched[]) => {
    const count = missed.reduce((all, u) => all + u.count, 0);
    const one = missed[0]?.ranges[0];
    return one ? `, so nobody is watching ${count === 1 ? `${one.cidr} at ${called(one.site, "site")}` : `${count.toLocaleString("en")} networks`}` : "";
  };
  if (offline.length > mostEyes) {
    const missed = [...new Set(offline.flatMap(({ eye }) => missedBy(eye)))];
    return [{ key: "eyes", urgent: missed.length > 0, who: `${offline.length} eyes`, what: `Are offline${watches(missed)}`, at: offline[0]!.since, to: "/settings/eyes" }];
  }
  return offline.map(({ eye, since }) => ({ key: `eye ${eye.id}`, urgent: missedBy(eye).length > 0, who: called(eye, "eye"), what: `Is offline${watches(missedBy(eye))}`, at: since, to: "/settings/eyes" }));
}

/** So many networks with the same reason have one line. */
const together = 3;

/** Networks that an eye should look at and can't, although it's running. For those of an eye that's offline, that's said about the eye. */
function unreached(unwatched: Unwatched[]): Item[] {
  return unwatched.flatMap(({ count, since, ranges }): Item[] => {
    const watchers = ranges[0]?.notWatched.watchers ?? [];
    if (watchers.length === 0 || watchers.some((w) => w.offline)) return [];
    if (count < together) return ranges.map(({ id, cidr, notWatched: missed }) => ({ key: `range ${id}`, urgent: true, who: cidr, what: `Isn't watched: ${whyNobody(missed, "network")}`, at: missed.since, to: "/settings/ranges" }));
    // Many can be behind the same router. The list may not have all, and then nobody knows.
    const same = ranges.length === count && ranges.every((r) => r.notWatched.watchers.every((w, i) => w.address === watchers[i]!.address));
    const sites = new Set(ranges.map((r) => r.site.id)).size;
    return [{
      key: `range ${watchers.map((w) => `${w.who.id} ${w.why}`).join(" ")}`,
      urgent: true,
      who: `${count.toLocaleString("en")} networks`,
      what: `Aren't watched: ${whyNobody({ watchers: same ? watchers : watchers.map((w) => ({ ...w, address: undefined })) }, "networks")}`,
      at: since,
      to: "/settings/ranges",
      networks: ranges.map(({ id, cidr, site, notWatched: missed }) => {
        const silent = same ? [] : [...new Set(missed.watchers.flatMap((w) => (w.address ? `${w.why === "router" ? "router " : ""}${w.address}` : [])))];
        return { id, cidr, more: [sites > 1 && called(site, "site"), list(silent)].filter(Boolean).join(", "), to: canList(cidr) ? `/range/${encodeURIComponent(id)}` : "/settings/ranges" };
      }),
    }];
  });
}

/** A DHCP server that nobody has allowed, on one network. */
interface Stranger {
  server: string;
  /** Where it was heard, as somebody would say it. */
  on: string;
  site?: Named;
  first?: Date;
  last?: Date;
}

const heardOn = (cidrs: string[], eye: Named) => (cidrs.length > 0 ? ` on ${list(cidrs)}` : `, says ${called(eye, "eye")}`);
const atSite = (site?: Named) => (site && called(site, "site") ? ` at ${called(site, "site")}` : "");

/** From the list, for as long as Panoptes remembers them. While a network is still learning, everybody is allowed. */
const unknownServers = (segments: DhcpSegment[]): { strangers: Stranger[]; crowds: Item[] } => {
  const all = segments.filter((s) => !s.learning).map((s) => ({ ...s, unknown: s.servers.filter((one) => !one.allowed) }));
  const crowded = all.filter(({ unknown, more }) => unknown.length + more > mostEyes);
  return {
    // Somebody makes them up, so what they're called says nothing.
    crowds: crowded.map(({ eye, interface: iface, cidrs, site, unknown, more }) => ({
      key: `rogue ${eye.id} ${iface}`, urgent: true, who: `${(unknown.length + more).toLocaleString("en")} DHCP servers`, what: `Are unknown${heardOn(cidrs, eye)}${atSite(site)}`, at: unknown[0]?.first, to: "/monitor/events",
    })),
    strangers: all.filter((s) => !crowded.includes(s)).flatMap(({ eye, cidrs, site, unknown }) => unknown.map(({ server, first, last }) => ({ server, on: heardOn(cidrs, eye), site, first, last }))),
  };
};

/** From the log, for whoever may not see the list. */
const serversInLog = (events: Event[]): Stranger[] =>
  events.flatMap(({ type, detail, at, site }) => (type === rogueType && detail?.kind === "rogue_dhcp" && !detail.allowed ? [{ server: detail.server, on: heardOn(detail.cidr ? [detail.cidr] : [], detail.eye), site, first: at }] : []));

const mostSites = 2;

/** One line for each server. Branches have the same addresses, so the same one can be in many of them. */
function rogues(strangers: Stranger[]): Item[] {
  return [...Map.groupBy(strangers, (s) => s.server)].map(([server, all]) => {
    const sites = [...new Map(all.flatMap(({ site }) => (site ? [[site.id, called(site, "site")] as const] : []))).values()];
    const places = [...new Set(all.map((s) => s.on))];
    const where = sites.length > 1 ? ` at ${sites.length} sites: ${list(sites.length > mostSites + 1 ? [...sites.slice(0, mostSites), `${sites.length - mostSites} more`] : sites)}` : `${places.length > 1 ? ` on ${places.length} networks` : places[0]!}${atSite(all[0]!.site)}`;
    const last = all.every((s) => s.last) ? Math.max(...all.map((s) => s.last!.getTime())) : undefined;
    const firsts = all.flatMap((s) => (s.first ? [s.first.getTime()] : []));
    return {
      key: `rogue ${server}`,
      urgent: true,
      who: server,
      what: `Is an unknown DHCP server${where}${last !== undefined && Date.now() - last > day ? `. It was last heard ${whenWords(new Date(last))}` : ""}`,
      at: firsts.length > 0 ? new Date(Math.min(...firsts)) : undefined,
      to: "/monitor/events",
    };
  });
}

/** Where to look for a device. The port of the switch isn't its own if it's behind something else: whoever unplugs that cuts off the others too. */
function whereabouts({ locations, site }: Device): string {
  const [place] = locations.filter((l) => !l.to);
  if (!place) return site ? `, at ${site.name}` : "";
  const port = `${called(place.at.device, "switch")} ${place.at.port}`;
  if (place.onAccessPoint) return `, on ${called(place.at.device, "access point")}`;
  if (place.behind) return `, behind ${called(place.behind.device, "access point")}, on ${port}`;
  return place.several || place.at.somewhereBehind ? `, somewhere behind ${port}` : `, on ${port}`;
}

/** What's urgent first. Then one of each kind before the second of any, so that many of one kind don't push out another. */
function inOrder(items: Item[]): Item[] {
  const rank = ({ first, urgent }: Item) => (first ? 0 : urgent ? 1 : 2);
  const count = new Map<string, number>();
  const turns = new Map(
    items.map((item) => {
      const kind = item.key.split(" ")[0]!;
      const turn = count.get(kind) ?? 0;
      count.set(kind, turn + 1);
      return [item, turn] as const;
    }),
  );
  return items.toSorted((a, b) => rank(a) - rank(b) || turns.get(a)! - turns.get(b)!);
}

export interface Found {
  exploited: { id: string; name: string }[];
  exploitedCount: number;
  expired: Hit[];
  events: Event[];
  devices: Map<string, Device>;
  unwatched: Unwatched[];
  offline: OfflineEye[];
  /** Unset for whoever may not see them. Then it goes by the events. */
  dhcp?: DhcpSegment[];
  /** Since when alerts have reached nobody. */
  unheard?: Date | null;
  /** Providers that people sign in through, and the last day of each one's client secret. */
  secrets?: { id: string; name: string; ends: string }[];
}

/**
 * What needs a look, the urgent things first. Events say when something happened, and the devices
 * and searches whether it's still so: nobody should be sent after something that's been fixed.
 */
export function itemsOf({ exploited, exploitedCount, expired, events, devices, unwatched, offline, dhcp, unheard, secrets = [] }: Found): Item[] {
  const items: Item[] = [];
  // Both devices in a conflict can have an event about it.
  const add = (item: Item) => void (items.some((i) => i.key === item.key) || items.push(item));

  if (unheard) add({ key: "unheard", urgent: true, first: true, who: "Alerts", what: `Reach nobody. ${unheardWords(unheard)}`, at: unheard, to: "/monitor/channels" });

  if (exploitedCount > 0) {
    const names = exploited.map(({ name }) => name);
    const more = exploitedCount - names.length;
    const at = events.find((e) => e.type === "vuln.kev")?.at;
    if (exploitedCount === 1) add({ key: "exploited", urgent: true, who: names[0]!, what: `Is likely affected by ${elsewhere}`, at, to: devicePath(exploited[0]!.id, "vulnerabilities") });
    else add({ key: "exploited", urgent: true, who: `${exploitedCount.toLocaleString("en")} devices`, what: `Are likely affected by ${elsewhere}: ${list(more > 0 ? [...names, `${more.toLocaleString("en")} more`] : names)}`, at, to: searchPath(exploitedQuery) });
  }

  const { strangers, crowds } = dhcp ? unknownServers(dhcp) : { strangers: serversInLog(events), crowds: [] };
  [...rogues(strangers), ...crowds].forEach(add);

  // Nothing says whether these two are still so.
  const lately = events.filter((e) => Date.now() - e.at.getTime() < week);
  const intruder = lately.find((e) => e.type === "eye.unapproved");
  if (intruder?.detail?.kind === "eyes") {
    add({ key: "intruder", urgent: true, who: list(intruder.detail.eyes.map((eye) => called(eye, "eye"))), what: "Got new keys without an administrator's token, and nobody let it in", at: intruder.at, to: "/settings/eyes" });
  }

  offlineEyes(offline, unwatched).forEach(add);
  for (const { id, name, ends } of secrets.filter((s) => endsSoon(s.ends))) {
    const left = daysLeft(ends);
    add({ key: `secret ${id}`, urgent: left <= lastNotice, who: name, what: `Its client secret ${left < 0 ? "ended" : "ends"} on ${utcDayWords(new Date(ends))}${left < 0 ? ", so nobody can sign in through it" : ""}`, to: "/settings/sign-in" });
  }
  unreached(unwatched).forEach(add);

  // Two virtual gateways can have the same address without any device that says whether it's still so.
  for (const { device, detail, at } of lately) {
    if (!device && detail?.kind === "ip_conflict" && isRouters(detail)) add({ key: `conflict ${detail.space.id} ${detail.ip}`, urgent: true, first: true, who: detail.ip, what: contestWords(undefined, detail), at, to: "/monitor/events" });
  }

  let fresh = 0;
  for (const { type, device: about, detail, at } of toCheck(events)) {
    const device = about && devices.get(about.id);
    if (!about || !device) continue;
    if (type === "service.database_open") {
      const open = device.services.find((s) => s.noLogin);
      if (open) add({ key: `open ${device.id}`, urgent: true, who: called(about), what: `Its ${protocolName(open.protocol)} on port ${open.port} answers without a password`, at, to: devicePath(device.id, "services") });
    } else if (type === "device.ip_conflict" && detail?.kind === "ip_conflict") {
      if (device.bindings.some((b) => b.ip === detail.ip && b.space.id === detail.space.id && b.contested && !b.to)) {
        add({ key: `conflict ${detail.space.id} ${detail.ip}`, urgent: true, first: isRouters(detail), who: detail.ip, what: contestWords(about, detail), at, to: searchPath(termFor("ip", detail.ip)) });
      }
    } else if (type === "device.new" && !device.edits.known && fresh++ < mostNew) {
      add({ key: `new ${device.id}`, urgent: false, who: called(about), what: `Is new${whereabouts(device)}`, at, to: devicePath(device.id) });
    }
  }

  for (const hit of expired) {
    const service = hit.services.find(({ service: s }) => s.certificate?.expired)?.service;
    const expires = service?.certificate?.expires;
    if (service) add({ key: `expired ${hit.id}`, urgent: false, who: hit.name ?? hit.addresses[0]?.ip ?? called({}), what: `Its certificate on port ${service.port} has expired`, at: expires, to: devicePath(hit.id, "services") });
  }
  return inOrder(items);
}
