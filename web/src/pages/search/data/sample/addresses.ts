import type { AddressApi, Holder } from "../address";
import type { SampleDevice } from "./devices";
import { sampleOccupancy } from "./occupancy";
import { sampleRange, sampleSaid } from "./rangeAddresses";

const [minute, hour, day] = [60_000, 3_600_000, 86_400_000];

/** Who had the sample's addresses. Before somebody had one, a laptop that's gone had it for a while, for those that a DHCP server gives out. */
export function sampleAddresses(devices: SampleDevice[], now: number): AddressApi {
  const said = sampleSaid(now);
  const [one, two] = devices.filter((d) => d.name?.startsWith("old-laptop"));

  function past(ip: string): Holder[] {
    const held = devices.flatMap((d) =>
      d.bindings.filter((b) => b.ip === ip).map((b): Holder => ({
        device: { id: d.id, name: d.name ?? ip }, retired: d.status === "retired", space: b.space, mac: d.macs[0]?.mac, from: b.from, lastSeen: b.to ?? d.lastSeen, to: b.to,
        ended: b.to && "absent", contested: b.contested, certain: false, remembered: b.to ? undefined : d.remembered,
      })),
    );
    const first = Math.min(...held.map((h) => h.from.getTime()));
    const host = Number(ip.split(".")[3]);
    if (!one || !two || !(host >= 100) || !Number.isFinite(first)) return held;
    const before = (d: SampleDevice, from: number, last: number, to: number, ended: Holder["ended"]): Holder => ({
      device: { id: d.id, name: d.name! }, retired: false, space: held[0]!.space, mac: d.macs[0]?.mac, from: new Date(first - from * day), lastSeen: new Date(first - last * day), to: new Date(first - to * day), ended, contested: false, certain: false,
    });
    return [...held, before(one, 24, 5, 4, "absent"), before(two, 71, 24, 24, "taken")];
  }

  // Nobody was looking for four hours, three days ago. And somebody else tried an address that's contested.
  const [dark, light] = [new Date(now - 3 * day - 6 * hour), new Date(now - 3 * day - 2 * hour)];
  const round = (t: number, up: boolean) => (up ? Math.ceil : Math.floor)(t / (5 * minute)) * 5 * minute + 47_000;
  /** Sweeps see it every five minutes, apart from when nobody looks. What's older than two weeks isn't kept. */
  function seenAround(h: Holder, at: Date): Pick<Holder, "seenBefore" | "seenAfter"> {
    if (now - at.getTime() > 14 * day) return {};
    const out = at > dark && at < light;
    const [before, after] = [new Date(out ? dark : round(at.getTime() - 47_000, false)), new Date(out ? light : round(at.getTime(), true))];
    return { seenBefore: before > h.lastSeen ? h.lastSeen : before, seenAfter: after <= h.lastSeen ? after : undefined };
  }

  return {
    rangeAddresses: async (id) => sampleRange(sampleOccupancy(devices, now).ranges, devices, id, now, said),
    async reserve(id, { first, last }, purpose) {
      const { stretches } = sampleRange(sampleOccupancy(devices, now).ranges, devices, id, now, said);
      return structuredClone(said.reserve(id, stretches, { first, last: last || first }, purpose));
    },
    async cancelReservation(id) {
      said.cancel(id);
    },
    async setDhcpPart(id, spans) {
      if (spans) said.dhcp.set(id, { spans, by: { id: "user_sam", name: "sam" }, at: new Date() });
      else said.dhcp.delete(id);
    },
    async setAllReachable(id, reachable) {
      if (reachable) said.reach.set(id, { by: { id: "user_sam", name: "sam" }, at: new Date() });
      else said.reach.delete(id);
    },
    async letGo(id, ip) {
      said.gone.add(`${id} ${ip}`);
    },
    dnsNames: async (_id, ip) => ({ names: ip.endsWith(".40") ? ["old-files.office.example.com"] : [], unanswered: false, nobodyToAsk: false }),
    rangeFile: () => "data:text/csv,address%2Cstate%0A",
    async holders(ip, { at } = {}) {
      const all = past(ip).toSorted((a, b) => (b.to?.getTime() ?? now) - (a.to?.getTime() ?? now) || b.from.getTime() - a.from.getTime());
      const rival = (h: Holder): Holder => ({ ...h, device: { id: "dev_33", name: "spare-pi" }, mac: "00:00:5e:00:53:c3", from: new Date(now - 90 * minute), lastSeen: new Date(now - 4 * minute), to: new Date(now - 4 * minute), ended: "contested", contested: false });
      if (!at) return { holders: all, alsoUsing: all.filter((h) => h.contested && !h.to).map((h) => ({ ...rival(h), to: undefined, ended: undefined, contested: true })) };
      const then = all.filter((h) => h.from <= at && (!h.to || h.to >= at));
      const space = all[0]?.space ?? { id: "", name: "" };
      const eye = { id: "eye_eye-office", name: "eye-office" };
      const unwatched = all.length > 0 && at > dark && at < light ? [{ space, from: dark, to: light, eyes: [eye] }] : [];
      const rivals = then.filter((h) => h.contested && now - at.getTime() < 2 * hour).map(rival);
      const settled = then.some((h) => h.lastSeen >= at);
      const later = settled ? undefined : all.filter((h) => h.from > at).at(-1);
      const earlier = then.length > 0 ? undefined : all.find((h) => h.to && h.to < at);
      return {
        holders: then.map((h) => ({ ...h, ...seenAround(h, at), certain: at.getTime() <= h.lastSeen.getTime() + 15 * minute && unwatched.length + rivals.length === 0 })),
        others: [...rivals, ...[later, earlier].filter((h) => h !== undefined)], unwatched, forgotten: now - at.getTime() > 97 * day,
      };
    },
  };
}
