import { Code, ConnectError } from "@connectrpc/connect";
import { placeOf, type RangeOccupancy } from "../occupancy";
import { hostOf, type AddressState, type RangeAddresses, type Reservation, type Span, type Stretch } from "../rangeAddresses";
import type { SampleDevice } from "./devices";

const day = 86_400_000;
const windowDays = 30;

/** What there is besides devices, by the last number of the address. Nobody has looked at the lab for long. */
const besides: Record<number, Partial<Stretch>> = {
  60: { state: "unsure", doubt: "listed", on: "1" },
  61: { state: "unsure", doubt: "entered", on: "0", mac: "00:00:5e:00:53:e1" },
  62: { state: "unsure", doubt: "asked_for", on: "1", who: { id: "dev_02", name: "tank" }, mac: "00:00:5e:00:53:02" },
  63: { state: "unsure", doubt: "leased", on: "4" },
  90: { state: "in_use", holder: "somebody", on: "2" },
};

const sam = { id: "user_sam", name: "sam" };
/** What DHCP gives to devices there. See the sample of its servers. */
const givenBy: Record<string, Record<number, "gateway" | "dns_server">> = { range_office: { 11: "dns_server" }, range_warehouse: { 1: "gateway" } };

const within = (host: number, { first, last }: Span) => host >= hostOf(first) && host <= hostOf(last);

/** What people have said. It's by the range's ID, and lasts until the page is loaded again. */
export function sampleSaid(now: number) {
  const reservations: (Reservation & { range: string })[] = [
    { id: "kept_1", range: "range_office", first: "192.0.2.41", last: "192.0.2.44", purpose: "Second file server and its backup", by: sam, at: new Date(now - 6 * day) },
  ];
  let made = 0;
  return {
    dhcp: new Map<string, NonNullable<RangeAddresses["dhcpPart"]>>([["range_office", { spans: [{ first: "192.0.2.100", last: "192.0.2.199" }], by: sam, at: new Date(now - 20 * day) }]]),
    reach: new Map<string, NonNullable<RangeAddresses["allReachable"]>>(),
    gone: new Set<string>(),
    of: (range: string) => reservations.filter((r) => r.range === range),
    reserve(range: string, stretches: Stretch[], which: Span, purpose: string): Reservation {
      const over = (s: Span) => hostOf(s.first) <= hostOf(which.last) && hostOf(s.last) >= hostOf(which.first);
      const kept = reservations.find((r) => r.range === range && over(r));
      if (kept) throw new ConnectError(`${kept.first} is reserved already, for ${kept.purpose}, by ${kept.by.name}`, Code.AlreadyExists);
      const used = stretches.find((s) => s.state === "in_use" && over(s));
      if (used) throw new ConnectError(`${used.first} is in use`, Code.FailedPrecondition);
      const one = { id: `kept_new-${++made}`, range, ...which, purpose, by: sam, at: new Date() };
      reservations.push(one);
      return one;
    },
    cancel(id: string) {
      const at = reservations.findIndex((r) => r.id === id);
      if (at < 0) throw new ConnectError("that reservation isn't there any more", Code.NotFound);
      reservations.splice(at, 1);
    },
  };
}

/** Says it of the sample's ranges. Days in the table above are how long ago that was. */
export function sampleRange(ranges: RangeOccupancy[], devices: SampleDevice[], id: string, now: number, said: ReturnType<typeof sampleSaid>): RangeAddresses {
  const range = ranges.find((r) => r.id === id);
  if (!range) throw new ConnectError("there's no such range", Code.NotFound);
  const { cidr, site, space } = range;
  const net = cidr.replace(/\d+\/\d+$/, "");
  const date = (ago: number) => new Date(now - ago * day).toISOString().slice(0, 10);
  // There, only the server says it.
  const byList = id === "range_warehouse" ? { spans: [{ first: `${net}10`, last: `${net}209` }], servers: ["DHCP East"], others: [] } : undefined;
  const stretches: Stretch[] = [];
  for (let host = 0; host < 256; host++) {
    const ip = `${net}${host}`;
    const held = devices.flatMap((d) => d.bindings.filter((b) => b.space.name === space.name && placeOf(range, b.ip) >= 0 && b.ip === ip).map((b) => ({ d, seen: b.to ?? d.lastSeen, open: !b.to })));
    const [last] = held.toSorted((a, b) => Number(b.open) - Number(a.open) || b.seen.getTime() - a.seen.getTime());
    const base = { first: ip, last: ip, who: { id: "", name: "" }, daysLooked: 0, longestGap: 0 };
    const more = besides[host];
    const kept = said.of(id).find((k) => within(host, k));
    const reservation = kept && { id: kept.id, first: kept.first, last: kept.last, purpose: kept.purpose, by: kept.by, at: kept.at };
    const byDhcp = (said.dhcp.get(id) ?? byList)?.spans.some((s) => within(host, s));
    const excluded = host >= 248 && host <= 251;
    const givenAs = givenBy[id]?.[host];
    let one: Stretch;
    if (last && (last.open || now - last.seen.getTime() < windowDays * day || !said.gone.has(`${id} ${ip}`))) {
      const state: AddressState = last.open || now - last.seen.getTime() < windowDays * day ? "in_use" : "had";
      one = { ...base, state, holder: state === "in_use" ? "device" : undefined, who: { id: last.d.id, name: last.d.name ?? "" }, mac: last.d.macs[0]?.mac, lastSeen: last.seen, remembered: last.open ? last.d.remembered : undefined };
    } else if (givenAs) one = { ...base, state: "unsure", doubt: givenAs };
    else if (reservation) one = { ...base, state: "reserved" };
    else if (byDhcp && more?.state !== "in_use") one = { ...base, state: "dhcp" };
    else if (more) one = { ...base, state: "unsure", ...more, on: date(Number(more.on)) };
    else if (excluded) one = { ...base, state: "unsure", doubt: "left_out" };
    else {
      const noHost = host === 0 || host === 255;
      const looksFree = !noHost && host < 128 && (said.dhcp.has(id) || byList !== undefined);
      one = { ...base, state: "silent", since: date(host < 128 ? 41 : 12), daysLooked: host < 128 ? 35 : 13, longestGap: host < 128 ? 4 : 0, noHost: noHost || undefined, looksFree: looksFree || undefined, freeSince: looksFree ? date(41) : undefined };
    }
    if (reservation) one.reservation = reservation;
    const before = stretches.at(-1);
    if (before && !one.who.id && !one.holder && !one.mac && !before.who.id && !before.holder && before.state === one.state && before.doubt === one.doubt && before.since === one.since && before.on === one.on && before.looksFree === one.looksFree && before.freeSince === one.freeSince && before.noHost === one.noHost && before.reservation?.id === one.reservation?.id) before.last = ip;
    else stretches.push(one);
  }
  const count = (state: AddressState) => stretches.filter((s) => s.state === state).reduce((all, s) => all + Number(s.last.split(".")[3]) - Number(s.first.split(".")[3]) + 1, 0);
  const lacks: RangeAddresses["lacks"] = said.dhcp.has(id) || byList ? [] : ["dhcp_unknown"];
  return { cidr, site, space, windowDays, block: cidr, dhcpPart: said.dhcp.get(id), dhcpListed: said.dhcp.has(id) ? undefined : byList, dhcpHeard: id === "range_lab" ? undefined : { first: `${net}100`, last: `${net}180` }, lacks, daysLeft: 0, allReachable: said.reach.get(id), reliedOnReach: false, routed: false, blocks: [{ cidr, in_use: count("in_use"), had: count("had"), reserved: count("reserved"), dhcp: count("dhcp"), unsure: count("unsure"), silent: count("silent") }], stretches };
}
