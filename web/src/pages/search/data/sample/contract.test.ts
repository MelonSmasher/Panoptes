import { describe, expect, test } from "vitest";
import type { Issue, QueryObject, Term } from "../types";
import { parseQuery, type SampleQuery } from "./parse";

// The queries that the server's parser is tested with, and what it makes of them. The pages are built
// against the sample, so a query that means something else there is a mistake that nobody sees.
const golden = import.meta.glob<string>("../../../../../../internal/query/testdata/parsed/*.txt", { query: "?raw", import: "default", eager: true });

interface Case {
  query: string;
  want: string[];
}

function read(text: string): Case[] {
  const cases: Case[] = [];
  for (const line of text.split("\n")) {
    if (line.startsWith("> ")) cases.push({ query: line.slice(2), want: [] });
    else if (line.startsWith("  ")) cases.at(-1)!.want.push(line.slice(2));
  }
  return cases;
}

/** What a query means, written like the server's golden files, without the words of mistakes. */
function meaning({ parsed, address }: SampleQuery, window: boolean): string[] {
  const issues = (kind: string, list: Issue[]) => list.map((e) => `${kind} ${e.start}-${e.end} ${e.code}`);
  if (parsed.errors.length > 0) return [...issues("error", parsed.errors), ...issues("warning", parsed.warnings)];
  const term = (t: Term) => t.text + (t.implied ? "*" : "");
  const object = (o: QueryObject): string => `${o.subject}[${[...o.terms.filter((t) => !t.implied).map(term), ...inside(o), ...o.terms.filter((t) => t.implied).map(term)].join(" ")}]`;
  const inside = (o: Pick<QueryObject, "present" | "absent">) => [...(o.present ?? []).map(object), ...(o.absent ?? []).map((x) => `no ${object(x)}`)];
  return [
    ...issues("warning", parsed.warnings),
    ...(address ? [`the device at ${address}, if there's only one`] : []),
    ...parsed.alternatives.map((way) => {
      const device = way.device.filter((t) => window || !t.implied).map(term);
      return [...(device.length > 0 ? [`device[${device.join(" ")}]`] : []), ...inside(way)].join(" ") || "any device";
    }),
  ];
}

const files = Object.entries(golden).map(([path, text]) => [path.split("/").at(-1)!, text] as const);

describe.each(files.filter(([file]) => file !== "unavailable.txt"))("%s", (_, text) => {
  // Some are about a server from before there were such filters.
  const cases = read(text).filter(({ want }) => !want.some((l) => l.includes(" not_available: ")));
  test.each(cases.map(({ query, want }) => [query, want] as const))("%s", (query, want) => {
    const got = meaning(parseQuery(query), want.some((l) => l.includes("last_seen:<30d*")));
    // The sample has fewer filters, and doesn't warn about what can't be found.
    if (got.some((l) => l.endsWith(" unknown_filter")) && !want.some((l) => l.includes(" unknown_filter: "))) return;
    expect(got).toEqual(want.filter((l) => !l.startsWith("= ") && !l.includes(" never_matches: ")).map((l) => l.replace(/^((?:error|warning) \S+ \w+): .*/, "$1")));
  });
});
