import type { SearchApi } from "../../search/data/types";

export const presets = [
  { value: "power", label: "A battery backup runs on battery", limit: 0 },
  { value: "runtime", label: "A battery backup has little time left", limit: 10 },
  { value: "supply", label: "Toner or ink is low", limit: 15 },
  { value: "volume", label: "A disk is nearly full", limit: 90 },
  { value: "stale", label: "Readings have stopped", limit: 0 },
];

export interface ReadingSearch {
  name: string;
  query: string;
}

export function readingSearch(preset: string, limit: string, supply: string): ReadingSearch | undefined {
  switch (preset) {
    case "power": return { name: "On battery", query: "power:battery" };
    case "runtime": return { name: `Less than ${limit} min left`, query: `runtime:<${limit}` };
    case "supply": return { name: `${supply} below ${limit}%`, query: `${supply.toLowerCase()}:<${limit}` };
    case "volume": return { name: `Disk at least ${limit}% full`, query: `volume:>=${limit}` };
    case "stale": return { name: "Missed readings", query: "snmp:stale" };
  }
}

// Recheck on submit, including after a failed attempt to create the rule.
export async function saveReadingSearch(api: SearchApi, { name, query }: ReadingSearch) {
  const all = await api.saved();
  const existing = all.find((s) => s.settings.shared && s.normalized === query);
  if (existing) return existing.id;
  const names = new Set(all.map((s) => s.settings.name.toLowerCase()));
  let title = name;
  for (let n = 2; names.has(title.toLowerCase()); n++) title = `${name} (${n})`;
  const saved = await api.save({ name: title, query, shared: true, tile: false, description: "" });
  return saved.id;
}
