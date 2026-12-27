import { Code, ConnectError } from "@connectrpc/connect";
import type { SwitchPort, SwitchPorts } from "../../search/data/network";
import { branches, offlineFor, sampleDevices, type SampleDevice } from "../../search/data/sample/devices";
import { plugIn } from "../../search/data/sample/switches";
import type { Named } from "../../search/data/types";
import type { ListedPort, Mismatch, PortChange, PortFilter, PortHost, PortPage, PortsApi, PortState, Runs, Since, Vlan, VlanNetwork } from "./types";
import { parseNetwork } from "../../search/data/sample/net";

const minute = 60_000;
const day = 24 * 60 * minute;
/** As on the server. */
const [usualPage, storyPage] = [100, 100];

/** For how many days a port has been the way it is, and for how long the switches have been read. */
const ages = [2, 11, 38, 96, 121, 187, 204, 260, 412];
const watched = 140 * day;

/** The same number for the same text, each time. */
const pick = (text: string): number => [...text].reduce((n, c) => (n * 31 + c.charCodeAt(0)) % 9973, 7);

/** All ports of the sample's switches, which are the same as on the switches' own pages. */
export function createSamplePorts({ now = Date.now(), empty = false, full = false }: { now?: number; empty?: boolean; full?: boolean } = {}): PortsApi {
  const devices = empty ? [] : sampleDevices(now, full);
  const { switches, ports } = empty ? { switches: [], ports: new Map<string, SwitchPorts>() } : plugIn(devices, now, full);
  const all = switches.flatMap((of) => ports.get(of.id)!.ports.filter((p) => p.physical).map((p) => listed({ id: of.id, name: of.name! }, of.site!, p)));
  if (full) all.push(...branches.flatMap(({ site }, b) => elsewhere(site, b)));
  const read = new Set(all.map((p) => p.switch.id));
  /** The port at the other end of the cable, if that one sees this one there. */
  const twins = new Map<ListedPort, ListedPort>();
  for (const p of all) join(p);
  // By name, as on the server.
  all.sort((a, b) => (a.switch.name.toLowerCase() < b.switch.name.toLowerCase() ? -1 : a.switch.name.toLowerCase() > b.switch.name.toLowerCase() ? 1 : 0));
  const order = new Map(all.map((p, i) => [p, i]));

  function listed(of: Named, site: Named, p: SwitchPort): ListedPort {
    const state: PortState = p.admin === "down" ? "switched_off" : p.status === "up" ? "up" : "down";
    const [here] = p.attached;
    const host = devices.find((d) => d.id === here?.device.id);
    const at = host?.locations.find((l) => !l.to && l.at.port === p.name);
    const first = new Date(Math.min(...p.attached.map((a) => (cameTo(a.device.id) ?? new Date(now - watched)).getTime())));
    const before = devices.flatMap((d) => d.locations.filter((l) => l.to && l.at.device.id === of.id && l.at.port === p.name).map((l) => ({ d, l })))[0];
    const last: PortHost | undefined = here
      ? { ...here, from: at?.from ?? new Date(now - watched), lastSeen: here.lastSeen }
      : before && { device: { id: before.d.id, name: before.d.name! }, mac: before.l.mac, vlan: before.l.vlan, from: before.l.from, to: before.l.to, lastSeen: before.l.lastSeen, current: false };
    const changed = (): Since => {
      if (here?.current) return upFor(first, since(of, p.name));
      if (here) return { after: new Date(here.lastSeen.getTime()), by: new Date(here.lastSeen.getTime() + 4 * minute) };
      return before ? { after: new Date(before.l.to!.getTime() - 5 * minute), by: before.l.to! } : since(of, p.name);
    };
    return {
      switch: of, site, name: p.name, alias: p.alias, description: p.description, lag: p.lag, state,
      since: changed(),
      bitsPerSecond: p.bitsPerSecond, duplex: state !== "up" ? "" : p.bitsPerSecond < 1e9 && pick(p.name) % 2 ? "half" : "full", untagged: p.untagged, tagged: p.tagged,
      uplink: p.role === "uplink", leadsTo: p.leadsTo,
      neighbors: p.neighbors.map(({ name, mac, port, device, known }) => ({ name, mac, port, device: device?.device ?? known })), pluggedIn: p.pluggedIn,
      query: `switch:${of.name} switch.port:${p.name}`, mismatches: [], lastHost: last, devices: p.attachedCount, watchedSince: new Date(now - watched), errors: p.errors,
    };
  }

  /** Most have been seen changing. The others have been like that ever since somebody looked, or since the switch started. */
  function since(of: Named, port: string): Since {
    const n = pick(`${of.name} ${port}`);
    const by = now - ages[n % ages.length]! * day - (n % 1300) * minute;
    if (n % 6 === 0) return { by: new Date(Math.max(by, now - watched)) };
    return { after: new Date(by - (n % 2 ? 5 * minute : 1000)), by: new Date(by) };
  }

  /** Since when a device is where it is now. */
  function cameTo(id: string): Date | undefined {
    return devices.find((d) => d.id === id)?.locations.find((l) => !l.to)?.from;
  }

  /** It came up just before the first of those who are there. If nobody has seen that, it was up by then. */
  function upFor(first: Date, { after, by }: Since): Since {
    if (!after) return { by: new Date(Math.min(by.getTime(), first.getTime())) };
    const up = first.getTime() - minute;
    return { after: new Date(up - (by.getTime() - after.getTime())), by: new Date(up) };
  }

  /**
   * Nine switches at each other site, whose devices are plugged in one after the other. Makers have their own names for ports: at
   * one site, stacks of two have 1:1 to 1:24 and 2:1 to 2:24. At another one, the last two sockets have four ports each. At a
   * third, the names are long.
   */
  function elsewhere(site: Named, b: number): ListedPort[] {
    const stacks = site.name === "Birchwater";
    const portAt = (i: number): string => {
      if (stacks) return `${1 + Math.floor(i / 24)}:${1 + (i % 24)}`;
      if (site.name === "Coldharbour") return i < 40 ? `Eth1/${i + 1}` : `Eth1/${49 + Math.floor((i - 40) / 4)}/${1 + (i % 4)}`;
      return site.name === "Dunfell" ? `GigabitEthernet1/0/${i + 1}` : `Gi1/0/${i + 1}`;
    };
    const theirs = devices.filter((d) => d.site?.id === site.id && d.macs[0] && !d.macs[0].randomized);
    return Array.from({ length: 9 }, (_, s) => ({ id: `dev_sw_${site.id}_${s + 1}`, name: stacks ? `birchwater-library-2nd-0${s + 1}` : `sw-${site.name.toLowerCase().replace(" ", "-")}-${s + 1}` })).flatMap((of, s, those) =>
      Array.from({ length: 48 }, (_, i): ListedPort => {
        const name = portAt(i);
        const n = pick(`${of.name}${name}`);
        const vlan = [10, 20, 30, 40][n % 4]!;
        // The eye of one site is offline, and the last switch there hasn't answered for longer.
        const silent = !offlineFor[site.id] ? 0 : s === 8 ? 22 * day : offlineFor[site.id]!;
        const asOf = silent > 0 ? new Date(now - silent) : undefined;
        // Nothing is known from after that.
        const before = (at: Date) => new Date(at.getTime() - silent);
        const { after: from, by } = since(of, name);
        // One site has only been read for some weeks. What was before that, its switches say themselves.
        const young = site.name === "Coldharbour" ? 40 : watched / day;
        const base = { asOf, watchedSince: new Date(now - young * day), switch: of, site, name, alias: aliases[n % 11] ?? "", description: "", lag: "", uplink: false, neighbors: [], query: `switch:${of.name} switch.port:${name}`, mismatches: [], devices: 0, since: { after: from && before(from), by: before(by) } };
        if (i === 47) {
          // Each leads to the first one, which has a port for each of them.
          const [far, port] = s === 0 ? [those[1]!, portAt(47)] : [those[0]!, portAt(48 - s)];
          return { ...base, ...uplink(far, port, n), alias: "" };
        }
        if (s === 0 && i > 47 - 8) return { ...base, ...uplink(those[48 - i]!, portAt(47), n), alias: "" };
        const host: SampleDevice | undefined = theirs[s * 13 + i];
        /** It went down when whoever was there last left. */
        const left = (last: PortHost): Pick<ListedPort, "lastHost" | "since"> => ({ lastHost: last, since: { after: last.lastSeen, by: new Date(last.lastSeen.getTime() + 4 * minute) } });
        const quiet = { bitsPerSecond: 0, duplex: "" as const, untagged: [vlan], tagged: [] };
        if (!host || i > 38) return { ...base, ...quiet, state: n % 9 === 0 ? "switched_off" : "down", ...(n % 3 === 0 && left(gone(n, silent, young))) };
        const lastSeen = asOf && asOf < host.lastSeen ? asOf : host.lastSeen;
        const current = (asOf ?? new Date(now)).getTime() - lastSeen.getTime() < 2 * 60 * minute;
        const last: PortHost = { device: { id: host.id, name: host.name! }, mac: host.macs[0]!.mac, vlan, from: host.firstSeen, lastSeen, current };
        if (!current) return { ...base, ...quiet, state: "down", ...left(last) };
        return { ...base, ...quiet, state: "up", bitsPerSecond: n % 17 ? 1e9 : 1e8, duplex: n % 17 ? "full" : "half", lastHost: last, devices: 1, since: upFor(last.from, base.since), errors: n % 41 ? undefined : { count: 3 + n * 7, damaged: n % 2 ? 3 + n * 7 : n } };
      }),
    );
  }

  /** One that isn't in the inventory any more. */
  function gone(n: number, silent = 0, days = watched / day): PortHost {
    const at = new Date(now - (3 + (n % (days - 5))) * day - silent);
    return { device: { id: "", name: "" }, mac: `00:00:5e:00:53:${(n % 256).toString(16).padStart(2, "0")}`, vlan: 10, from: new Date(at.getTime() - 120 * day), to: at, lastSeen: at, current: false };
  }

  function uplink(far: Named, port: string, n: number): Pick<ListedPort, "state" | "uplink" | "leadsTo" | "neighbors" | "pluggedIn" | keyof Runs> {
    return { state: "up", uplink: true, leadsTo: far, neighbors: [{ name: far.name, mac: "", port, device: far }], pluggedIn: { device: far, read: true, behind: 0 }, bitsPerSecond: n % 23 ? 1e10 : 1e9, duplex: "full", untagged: [10], tagged: n % 7 ? [20, 30, 40, 50, 60, 70] : [20, 30, 40] };
  }

  /** Finds the other end of a cable, and what the two don't agree on. */
  function join(p: ListedPort) {
    const [near] = p.neighbors;
    if (p.neighbors.length !== 1 || !near?.device || !read.has(near.device.id)) return;
    const o = all.find((x) => x.switch.id === near.device!.id && x.name === near.port);
    if (!o) return;
    if (o.neighbors.length === 1 && o.neighbors[0]!.device?.id === p.switch.id && o.neighbors[0]!.port === p.name) twins.set(p, o);
    p.otherEnd = { asOf: o.asOf, at: { device: o.switch, port: o.name }, bitsPerSecond: o.bitsPerSecond, duplex: o.duplex, untagged: o.untagged, tagged: o.tagged };
    const [mine, theirs] = [p, o].map(({ tagged, untagged }) => JSON.stringify([tagged, untagged]));
    const both = p.state === "up" && o.state === "up";
    const differ: [Mismatch, boolean][] = [
      ["vlan", mine !== theirs],
      ["speed", both && p.bitsPerSecond > 0 && o.bitsPerSecond > 0 && p.bitsPerSecond !== o.bitsPerSecond],
      ["duplex", p.duplex !== "" && o.duplex !== "" && p.duplex !== o.duplex],
    ];
    p.mismatches = differ.flatMap(([m, is]) => (is ? [m] : []));
  }

  function find({ siteId, switchId, text = "", state, freeDays = 0, vlan, neighbor = "", mismatches = [], withErrors }: PortFilter): Omit<PortPage, "next"> {
    if (switchId && !read.has(switchId)) throw new ConnectError("this device isn't a switch that's polled", Code.NotFound);
    if (vlan !== undefined && vlan > 4094) throw new ConnectError("a VLAN is a number from 1 to 4094", Code.InvalidArgument);
    const has = (where: string, what: string) => where.toLowerCase().includes(what.trim().toLowerCase());
    const fits = all.filter(
      (p) =>
        (!siteId || p.site.id === siteId) &&
        (!switchId || p.switch.id === switchId) &&
        [p.name, p.description, p.alias].some((t) => has(t, text)) &&
        (!vlan || [...p.tagged, ...p.untagged].includes(vlan)) &&
        (!neighbor || p.neighbors.some((n) => has(n.name, neighbor) || has(n.mac, neighbor))) &&
        (!withErrors || errorsOn(p) > 0) &&
        (mismatches.length === 0 || p.mismatches.some((m) => mismatches.includes(m))),
    );
    const start = now - freeDays * day;
    const free = freeDays > 0 ? fits.filter((p) => p.state === "down" && !p.asOf && p.since && p.since.by.getTime() <= start) : fits;
    const unsure = freeDays > 0 ? fits.filter((p) => p.state === "down" && (!p.since || (p.since.by.getTime() <= start && p.asOf) || (p.since.by.getTime() > start && (!p.since.after || p.since.after.getTime() < start)))) : [];
    // A cable is there once, by the end that comes first of those that fit.
    const once = (some: ListedPort[]) => {
      if (mismatches.length === 0) return some;
      const ends = new Set(some);
      return some.filter((p) => !(ends.has(twins.get(p)!) && order.get(twins.get(p)!)! < order.get(p)!));
    };
    const inState = (state: PortState) => once(free.filter((p) => p.state === state));
    const count = (state: PortState) => inState(state).length;
    const found = state ? inState(state) : once(free);
    if (withErrors) found.sort((a, b) => errorsOn(b) - errorsOn(a) || order.get(a)! - order.get(b)!);
    if (freeDays > 0) found.sort((a, b) => a.since!.by.getTime() - b.since!.by.getTime() || order.get(a)! - order.get(b)!);
    return { ports: found, total: found.length, states: { up: count("up"), down: count("down"), switched_off: count("switched_off") }, unsure: unsure.length, fileLimit: 50_000 };
  }

  const at = (switchId: string, port: string): ListedPort => {
    const found = all.find((p) => p.switch.id === switchId && p.name === port);
    if (!found) throw new ConnectError("this device isn't a switch that's polled", Code.NotFound);
    return found;
  };

  return {
    async ports(filter, { cursor = "0", size = usualPage }) {
      const { ports, ...counts } = find(filter);
      const start = Number(cursor);
      return structuredClone({ ports: ports.slice(start, start + size), next: start + size < ports.length ? String(start + size) : undefined, ...counts });
    },
    async hosts({ switchId, port }, cursor = "0") {
      const p = at(switchId, port);
      const hosts = [...hereOrLast(p), ...earlier(p)];
      return { hosts: hosts.slice(Number(cursor), Number(cursor) + storyPage) };
    },
    async changes({ switchId, port }, cursor = "0") {
      const p = at(switchId, port);
      const start = Number(cursor);
      const story = changesOf(p, hereOrLast(p), earlier(p));
      return { changes: story.slice(start, start + storyPage), next: start + storyPage < story.length ? String(start + storyPage) : undefined, leftOut: story.length > storyPage ? 340 : 0 };
    },
    vlans: async (siteId) => vlansAt(siteId),
    // A list of thousands of them would be in the link.
    fileUrl: () => "data:text/csv,switch%2Cport%2Cstate%0A",
  };

  /** What each switch knows. The other sites have some of their own that nobody has needed since. */
  function known(of: Named, site: Named): { id: number; name: string; addresses?: { address: string }[] }[] {
    const own = ports.get(of.id)?.vlans;
    if (own) return own;
    const b = branches.findIndex((x) => x.site.id === site.id);
    const usual = [{ id: 10, name: "clients" }, { id: 20, name: b % 3 === 1 ? "voip" : "voice" }, { id: 30, name: "" }, { id: 40, name: b % 5 === 2 ? "Printers and scanners" : "printers" }];
    return [...usual, ...Array.from({ length: 12 }, (_, k) => ({ id: 100 + b * 20 + k, name: `${site.name.toLowerCase()} floor ${k + 1}` }))];
  }

  function vlansAt(siteId: string): Vlan[] {
    const here = all.filter((p) => !siteId || p.site.id === siteId);
    if (siteId && here.length === 0) return [];
    const found = new Map<number, { names: string[]; networks: VlanNetwork[]; plain: number; tagged: number; switches: Set<string>; devices: Set<string> }>();
    const at = (id: number) => found.get(id) ?? found.set(id, { names: [], networks: [], plain: 0, tagged: 0, switches: new Set(), devices: new Set() }).get(id)!;
    for (const { switch: of, site } of new Map(here.map((p) => [p.switch.id, p])).values()) {
      for (const { id, name, addresses = [] } of known(of, site)) {
        at(id).switches.add(of.id);
        at(id).networks.push(...addresses.map(({ address }) => ({ cidr: parseNetwork(address)!.text, name })));
        if (name) at(id).names.push(name);
      }
    }
    for (const p of here) {
      for (const id of new Set([...p.untagged, ...p.tagged])) {
        const v = at(id);
        v.switches.add(p.switch.id);
        if (p.untagged.includes(id)) v.plain++;
        else v.tagged++;
      }
      const attached = ports.get(p.switch.id)?.ports.find((x) => x.name === p.name)?.attached ?? (p.lastHost ? [p.lastHost] : []);
      for (const { vlan, current, device, mac } of attached) if (vlan && current) at(vlan).devices.add(device.id || mac);
    }
    const site = here[0]?.site.name;
    return [...found].sort(([a], [b]) => a - b).map(([id, { names, networks, plain, tagged, switches, devices }]) => {
      const common = [...Map.groupBy(names, (name) => name)].sort(([a, x], [b, y]) => y.length - x.length || (a < b ? -1 : 1)).map(([name]) => name);
      return { id, names: common, moreNames: 0, wifiNames: [], moreWifiNames: 0, networks: networks.sort((a, b) => common.indexOf(a.name) - common.indexOf(b.name)), moreNetworks: 0, untaggedPorts: plain, taggedPorts: tagged, switches: switches.size, devices: devices.size, query: devices.size > 0 ? `${siteId ? `site:"${site}" ` : ""}vlan:${id}` : "" };
    });
  }

  /** Those that are there now, or else the last one that was. */
  function hereOrLast(p: ListedPort): PortHost[] {
    const here = ports.get(p.switch.id)?.ports.find((x) => x.name === p.name)?.attached ?? [];
    if (here.length > 0) return here.map((a) => ({ ...a, from: cameTo(a.device.id) ?? p.lastHost!.from }));
    return p.lastHost ? [p.lastHost] : [];
  }

  /** Those that were there before that, one after the other. Without a change that anybody saw, there's none. */
  function earlier(p: ListedPort): PortHost[] {
    if (p.uplink || !p.lastHost || !p.since?.after) return [];
    const n = pick(`${p.switch.name} ${p.name}`);
    const first = Math.min(...hereOrLast(p).map((h) => h.from.getTime())) - restless(n) * flap;
    return [gone(n), gone(n + 41)].map((h, i) => {
      const by = new Date(first - (3 + i * 70) * day);
      return { ...h, from: new Date(by.getTime() - 60 * day), to: by, lastSeen: by };
    });
  }
}

const aliases: Record<number, string> = { 1: "desk 2.07", 3: "projector", 4: "left wall", 6: "not patched", 8: "ticket desk, behind the counter" };

const opposite: Record<PortState, [PortChange["what"], PortChange["what"]]> = { up: ["up", "down"], down: ["down", "up"], switched_off: ["switched_off", "switched_on"] };

const errorsOn = ({ errors }: ListedPort): number => errors?.count ?? 0;

const flap = 17 * minute;
/** How often a port has come and gone for no good reason. One of them does it all the time. */
const restless = (n: number): number => (n % 19 === 0 ? 260 : 0);

/** What led to its state. Whoever is on a port comes just after it's up, and it goes down when they leave. */
function changesOf({ state, since, switch: of, name }: ListedPort, last: PortHost[], before: PortHost[]): PortChange[] {
  if (!state || !since?.after) return [];
  const n = pick(`${of.name} ${name}`);
  const [is, was] = opposite[state];
  const took = since.by.getTime() - since.after.getTime();
  const change = (what: PortChange["what"], by: number): PortChange => ({ what, since: { after: new Date(by - took), by: new Date(by) } });
  if (last.length === 0) {
    const step = restless(n) ? flap : (3 + (n % 40)) * day;
    return Array.from({ length: restless(n) || 1 + (n % 6) }, (_, i) => change(i % 2 ? was : is, since.by.getTime() - i * step - (i > 0 ? (n % 700) * minute : 0)));
  }
  const came = Math.min(...last.map((h) => h.from.getTime())) - minute;
  const flaps = Array.from({ length: restless(n) }, (_, i) => change(i % 2 ? "up" : "down", came - (i + 1) * flap));
  const stays = before.flatMap((h) => [change("down", h.to!.getTime() + took + minute), change("up", h.from.getTime() - minute)]);
  return [{ what: is, since }, ...(state === "up" ? [] : [change("up", came)]), ...flaps, ...stays];
}
