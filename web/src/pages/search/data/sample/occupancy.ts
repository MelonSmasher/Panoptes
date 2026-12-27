import type { DayState, DeviceDays, Occupancy, Part, RangeOccupancy } from "../occupancy";
import { placeOf } from "../occupancy";
import { branches, offlineFor, type SampleDevice } from "./devices";
import { vulnerabilitiesOf } from "./vulnerabilities";

const day = 86_400_000;

/** The networks that the sample devices are on. */
const networks = [
  { id: "range_office", cidr: "192.0.2.0/24", site: "Office", space: "main" },
  { id: "range_warehouse", cidr: "198.51.100.0/24", site: "Warehouse", space: "main" },
  { id: "range_lab", cidr: "192.0.2.0/24", site: "Lab", space: "lab" },
  { id: "range_guest", cidr: "203.0.113.0/24", site: "Office", space: "guest" },
];

export function sampleOccupancy(devices: SampleDevice[], now: number): Occupancy {
  const eyeAt = new Map([["Lab", { id: "eye_eye-lab", name: "eye-lab" }], ...branches.map(({ site, eye }) => [site.name, eye] as const)]);
  const missed = (id: string) => offlineFor[id.replace(/^range_/, "")];
  const more = branches.map(({ site, space }) => ({ id: `range_${site.id}`, cidr: "192.0.2.0/24", site: site.name, space: space.name }));
  const ranges = [...networks, ...more].flatMap(({ id, cidr, site, space }): RangeOccupancy[] => {
    const parts = Array.from({ length: 256 }, (): Part => ({ inUse: 0, isNew: 0, wrong: 0, gone: 0, openPorts: 0 }));
    const range: RangeOccupancy = { id, cidr, site: { id: `site_${site.toLowerCase()}`, name: site }, space: { id: `aspace_${space}`, name: space }, inUse: 0, isNew: 0, wrong: 0, gone: 0, parts, partPrefix: 32, marks: [], notWatched: missed(id) === undefined ? undefined : { since: new Date(now - missed(id)!), watchers: [{ who: eyeAt.get(site)!, offline: true }] } };
    for (const device of devices) {
      for (const binding of device.bindings) {
        const at = binding.space.name === space ? placeOf(range, binding.ip) : -1;
        const part = parts[at];
        if (!part) continue;
        if (binding.to || device.status === "stale") {
          if (part.inUse === 0) part.gone = 1;
          continue;
        }
        const isNew = !device.visitorSince && now - device.firstSeen.getTime() < day;
        const wrong = binding.contested || device.services.some((s) => s.noLogin || vulnerabilitiesOf(s).some((v) => v.exploited !== undefined));
        const ports = new Set(device.services.filter((s) => s.source === "active").map((s) => `${s.port}/${s.transport}`));
        Object.assign(part, { inUse: 1, gone: 0, isNew: Math.max(part.isNew, Number(isNew)), wrong: Math.max(part.wrong, Number(wrong)), openPorts: Math.max(part.openPorts, ports.size) });
        if (isNew || wrong) range.marks.push({ part: at, ip: binding.ip, device: { id: device.id, name: device.name ?? "" }, wrong, isNew });
      }
    }
    const sum = (of: keyof Part) => parts.reduce((all, p) => all + p[of], 0);
    Object.assign(range, { inUse: sum("inUse"), isNew: sum("isNew"), wrong: sum("wrong"), gone: sum("gone") });
    range.marks.sort((a, b) => Number(b.wrong) - Number(a.wrong));
    return range.inUse + range.gone > 0 ? [range] : [];
  });
  const offline = ranges.flatMap(({ site, notWatched }) => (notWatched?.since ? [{ eye: notWatched.watchers[0]!.who, site, since: notWatched.since }] : []));
  const missing = Map.groupBy(ranges.flatMap(({ id, cidr, site, notWatched }) => (notWatched ? [{ id, cidr, site, notWatched }] : [])), (r) => r.notWatched.watchers[0]!.who.id);
  const unwatched = [...missing.values()].map((some) => ({ count: some.length, since: some[0]!.notWatched.since, ranges: some }));
  return { ranges: ranges.sort((a, b) => b.inUse - a.inUse), more: 0, unwatched, offline: offline.sort((a, b) => a.since.getTime() - b.since.getTime()) };
}

/** Three months of a device. Laptops and phones aren't there at the weekend, and nobody watched on two days. */
export function sampleDays(device: SampleDevice, now: number): DeviceDays {
  const today = Math.floor(now / day);
  const first = Math.floor(device.firstSeen.getTime() / day);
  const last = Math.floor(device.lastSeen.getTime() / day);
  const goesHome = /^(phone|laptop|pixel|ws)-/i.test(device.name ?? "") || device.macs[0]?.randomized;
  const days = Array.from({ length: 90 }, (_, i): DayState => {
    const at = today - 89 + i;
    if (at < first || i === 38 || i === 39) return "unknown";
    if (at > last) return at === today ? "unknown" : "not_seen";
    if (goesHome && [0, 6].includes(new Date(at * day).getUTCDay())) return "not_seen";
    return device.name === "tank" && i >= 52 && i < 58 ? "not_seen" : "seen";
  });
  return { from: new Date((today - 89) * day).toISOString().slice(0, 10), days };
}
