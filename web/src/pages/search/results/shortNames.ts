import { split } from "../../../parts/DeviceName";
import type { ParsedQuery } from "../data/types";

/** One name says nothing about the others, and neither do two. */
const least = 3;

const isAddress = /^\d+\.\d+\.\d+\.\d+$/;
/** What's behind each dot of a name, the longest first: "office.example.com", "example.com", "com". */
function domainsOf(name: string): string[] {
  if (isAddress.test(name)) return [];
  const labels = name.toLowerCase().split(".");
  // Nothing that isn't a domain, whatever a device calls itself.
  if (!labels.every((label) => /^[a-z0-9_-]+$/.test(label))) return [];
  return labels.slice(1).map((_, i) => labels.slice(i + 1).join("."));
}

/** The longest domain that more than half of the names end with. */
function sharedDomain(names: string[]): string | undefined {
  const count = new Map<string, number>();
  for (const name of names) for (const domain of domainsOf(name)) count.set(domain, (count.get(domain) ?? 0) + 1);
  const shared = [...count].filter(([, n]) => n >= least && n * 2 > names.length).map(([domain]) => domain);
  return shared.toSorted((a, b) => b.length - a.length)[0];
}

/** The words that a query looks for in names. Whoever asks for the domain wants to see it. */
const askedFor = ({ alternatives }: ParsedQuery): string[] =>
  alternatives.flatMap((way) => way.device.filter((t) => t.called || ["", "name", "hostname", "all"].includes(t.filter)).flatMap((t) => t.text.toLowerCase().replace(/^[^:]*:/, "").match(/[a-z0-9-]{2,}/g) ?? []));

/**
 * What to call the results in a list, where there's too little room for whole names: without the domain that most of them share,
 * because it says nothing about any of them. Two that would look the same then keep it, and the whole name is still in the title.
 */
export function shortNames(names: string[], query?: ParsedQuery): string[] {
  const parts = names.map((name) => split(name));
  const domain = sharedDomain(parts.map(([plain]) => plain));
  if (domain === undefined || (query && askedFor(query).some((word) => domain.includes(word)))) return names;
  const short = parts.map(([plain, end]) => (domainsOf(plain).includes(domain) ? [plain.slice(0, -domain.length - 1), end].filter(Boolean).join(" ") : [plain, end].filter(Boolean).join(" ")));
  const seen = Map.groupBy(short, (name) => name.toLowerCase());
  return short.map((name, i) => (seen.get(name.toLowerCase())!.length > 1 ? names[i]! : name));
}
