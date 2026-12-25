import type { Waiting, WaitingFilter } from "../network";

const minute = 60_000;
const hour = 60 * minute;

/** Hosts behind the warehouse's switch, which hasn't answered for a while. */
export function sampleWaiting(now: number, { rangeId, deviceId }: WaitingFilter): Waiting {
  const router = { id: "dev_sw_warehouse", name: "sw-warehouse" };
  if ((rangeId && rangeId !== "range_branch") || (deviceId && deviceId !== router.id)) return { total: 0, ranges: [], routers: [], addresses: [] };
  const addresses = [17, 23, 24, 61].map((host, i) => {
    const since = new Date(now - (130 - i * 31) * minute);
    return { ip: `203.0.113.${host}`, space: { id: "aspace_main", name: "main" }, since, lastAnswered: new Date(now - 4 * minute), until: new Date(since.getTime() + 24 * hour), routers: [router] };
  });
  return {
    total: addresses.length,
    ranges: [{ id: "range_branch", count: addresses.length, routers: [router] }],
    routers: [{ router, switchId: "switch_warehouse", count: addresses.length, lastRead: new Date(now - 131 * minute) }],
    addresses,
  };
}
