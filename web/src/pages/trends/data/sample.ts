import { Code, ConnectError } from "@connectrpc/connect";
import { addDays, today } from "../days";
import type { Day, Line, Stretch, Trend, TrendsApi } from "./types";

interface Plan {
  value: string;
  label?: string;
  query: string;
  /** How many there are now, and how many more there are for each day since. */
  now: number;
  growth?: number;
  wobble?: number;
}

const plans: Record<string, { name: string; lines: Plan[] }> = {
  status: {
    name: "Devices by status",
    lines: [
      { value: "active", label: "Seen that day", query: "status:active", now: 53, growth: 0.12, wobble: 4 },
      { value: "stale", label: "Not seen that day", query: "status:stale", now: 8, growth: 0.02, wobble: 2 },
      { value: "provisional", label: "Seen that day, known only by address", query: "status:provisional", now: 3, wobble: 1 },
    ],
  },
  changes: {
    name: "New and gone devices",
    lines: [
      { value: "new", label: "New", query: "first_seen:<30d", now: 2, wobble: 2 },
      { value: "randomized", label: "New, with a randomized address", query: "first_seen:<30d randomized:true", now: 3, wobble: 3 },
      { value: "gone", label: "Gone", query: "", now: 1, wobble: 1 },
    ],
  },
  site: {
    name: "Devices by site",
    lines: [
      { value: "site_office", label: "Office", query: "site:Office", now: 41, growth: 0.08, wobble: 4 },
      { value: "site_warehouse", label: "Warehouse", query: "site:Warehouse", now: 12, growth: 0.03, wobble: 1 },
      { value: "site_lab", label: "Lab", query: "site:Lab", now: 7, wobble: 1 },
    ],
  },
  type: {
    name: "Devices by type",
    lines: [
      { value: "", label: "Unknown type", query: "", now: 31, growth: 0.05, wobble: 3 },
      { value: "general purpose", query: 'device.type:"general purpose"', now: 14, growth: 0.04, wobble: 2 },
      { value: "webcam", query: "device.type:webcam", now: 5 },
    ],
  },
  vendor: {
    name: "Devices by vendor",
    lines: [
      { value: "Raspberry Pi", query: 'vendor:"Raspberry Pi"', now: 9, growth: 0.03, wobble: 1 },
      { value: "Northgate", query: "vendor:Northgate", now: 6 },
    ],
  },
  port: {
    name: "Devices by open port",
    lines: [
      { value: "80/tcp", query: "port:80", now: 18, growth: 0.02, wobble: 1 },
      { value: "443/tcp", query: "port:443", now: 11, growth: 0.05, wobble: 1 },
      { value: "445/tcp", query: "port:445", now: 10, wobble: 1 },
      { value: "3389/tcp", query: "port:3389", now: 9, growth: 0.06 },
      { value: "22/tcp", query: "port:22", now: 8, growth: 0.02 },
      { value: "23/tcp", query: "port:23", now: 0, growth: -0.04 },
    ],
  },
  certificate: {
    name: "Certificates",
    lines: [
      { value: "expired", label: "Expired", query: "ssl.cert.expired:true", now: 1 },
      { value: "30d", label: "Expiring within 30 days", query: "ssl.cert.expires:<30d", now: 2, wobble: 1 },
      { value: "later", label: "Good for longer", query: "ssl.cert.expires:>30d", now: 8, growth: 0.03 },
    ],
  },
};

const mostFilters = 5;
const kept = 400;
/** The sample was installed this long ago, and its server was off for two days since. */
const installed = 120;
const off = [51, 52];
const stopped = 53;
const outage = 1;

/** Made-up courses, which end in the numbers that the sample's devices have now. */
export function createSampleTrends({ now = Date.now(), empty = false }: { now?: number; empty?: boolean } = {}): TrendsApi {
  const last = today(now);
  const first = addDays(last, -installed);
  const tracked = new Map<string, { trend: Trend; since: string }>();
  if (!empty) {
    tracked.set("saved_remote", {
      since: addDays(last, -40),
      trend: { id: "saved_remote", name: "Remote desktops", search: { id: "saved_remote", name: "Remote desktops" }, filters: ["site"], firstDay: addDays(last, -40), lastDay: last },
    });
  }
  const ago = (day: string) => Math.round((Date.parse(last) - Date.parse(day)) / 86_400_000);
  const day = (name: string): Day => {
    const counted = ago(name) >= 0 && name >= first && !off.includes(ago(name));
    return {
      day: name,
      counted: counted ? new Date(Date.parse(name) + 86_399_000) : undefined,
      complete: counted && ago(name) > 0 && ago(name) !== stopped,
      outages: ago(name) === outage ? [{ eye: "eye-lab", site: "Lab", minutes: 170 }, { eye: "eye-warehouse", site: "Warehouse", minutes: 60 }] : [],
    };
  };
  const between = (from: string, until: string) => Array.from({ length: ago(from) - ago(until) + 1 }, (_, i) => addDays(from, i));
  function amount(plan: Plan, name: string, since: string): number | undefined {
    const n = ago(name);
    if (n < 0 || name < since || !day(name).counted) return undefined;
    if (n === 0) return plan.now;
    const wave = Math.sin(n * 1.7 + plan.value.length) + Math.sin(n * 0.61 + plan.now);
    const weekend = [0, 6].includes(new Date(name).getUTCDay()) ? 0.8 : 1;
    return Math.max(0, Math.round(((plan.now - (plan.growth ?? 0) * n) * weekend + (wave * (plan.wobble ?? 0)) / 2)));
  }
  const line = (plan: Plan, days: string[], since: string): Line => {
    const devices = days.map((d) => amount(plan, d, since));
    const known = devices.filter((n) => n !== undefined);
    return { value: plan.value, label: plan.label ?? plan.value, query: plan.query, devices, average: known.length > 0 ? known.reduce((a, b) => a + b, 0) / known.length : undefined };
  };
  function linesOf(trendId: string, filter: string): { lines: Plan[]; since: string } {
    const search = tracked.get(trendId);
    if (search) {
      const lines: Plan[] = filter
        ? [{ value: "Office", query: "port:3389 site:Office", now: 6, growth: 0.05 }, { value: "Lab", query: "port:3389 site:Lab", now: 3 }]
        : [{ value: "devices", label: "Devices", query: "port:3389", now: 9, growth: 0.06 }];
      return { lines, since: search.since };
    }
    const plan = plans[trendId];
    if (!plan) throw new ConnectError("there's no such trend", Code.NotFound);
    return { lines: plan.lines, since: first };
  }

  return {
    async trends() {
      const range = empty ? { firstDay: "", lastDay: "" } : { firstDay: first, lastDay: last };
      return {
        keptDays: kept,
        trends: [...Object.entries(plans).map(([id, { name }]): Trend => ({ id, name, filters: [], ...range })), ...[...tracked.values()].map((t) => t.trend)],
      };
    },
    async course({ trendId, filter, period, compareWith }) {
      const { lines, since } = linesOf(trendId, filter);
      const stretch = ({ from, until }: { from: string; until: string }): Stretch => {
        const days = between(from, until);
        return { days: days.map(day), lines: empty ? [] : lines.map((plan) => line(plan, days, since)) };
      };
      const changed = addDays(last, -15);
      return {
        period: stretch(period),
        compared: compareWith && stretch(compareWith),
        changes: tracked.has(trendId) && trendId === "saved_remote" && period.from <= changed ? [{ day: changed, query: "port:3389" }] : [],
      };
    },
    async compare(from, until) {
      const differences = Object.entries(plans).flatMap(([trendId, { lines }]) =>
        trendId === "changes"
          ? []
          : lines.flatMap((plan) => {
              const [before, after] = [amount(plan, from, first), amount(plan, until, first)];
              if (before === undefined || after === undefined || before === after) return [];
              return [{ trendId, filter: "", value: plan.value, label: plan.label ?? plan.value, before, after, query: plan.query, newQuery: after > before ? `${plan.query} first_seen:>${from}` : "" }];
            }),
      );
      differences.sort((a, b) => Math.abs(b.after - b.before) - Math.abs(a.after - a.before));
      return { from: day(from), until: day(until), differences, more: false, newQuery: `first_seen:>${from}`, goneQuery: `status:stale last_seen:>${from}` };
    },
    // Like the server: what isn't named stays, and there's no room for a sixth one.
    async track(savedSearchId, filters, remove = []) {
      const before = tracked.get(savedSearchId);
      const both = filters.find((f) => remove.includes(f));
      if (both) throw new ConnectError(`${both} can't be added and removed at once`, Code.InvalidArgument);
      const all = [...new Set([...(before?.trend.filters ?? []), ...filters])].filter((f) => !remove.includes(f));
      if (all.length > mostFilters) throw new ConnectError(`a search can be broken down by up to ${mostFilters} filters; remove another one first`, Code.InvalidArgument);
      const name = before?.trend.name ?? savedSearchId.replace(/^saved_/, "").replace(/^./, (c) => c.toUpperCase());
      tracked.set(savedSearchId, {
        since: before?.since ?? last,
        trend: { ...(before?.trend ?? { id: savedSearchId, name, search: { id: savedSearchId, name }, firstDay: "", lastDay: "" }), filters: all },
      });
    },
    async untrack(savedSearchId) {
      if (!tracked.delete(savedSearchId)) throw new ConnectError("this search isn't tracked", Code.NotFound);
    },
  };
}
