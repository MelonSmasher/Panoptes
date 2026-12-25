import type { ParsedQuery, QueryObject } from "../data/types";

/** The CVEs that a query is about, in its order. Those that it rules out aren't. */
export function askedCves(parsed: ParsedQuery): string[] {
  const inside = (o: QueryObject): string[] => [
    ...o.terms.filter((t) => t.filter === "vuln" && t.text.startsWith("vuln:")).flatMap((t) => t.text.slice(5).split(",").map((v) => v.replaceAll('"', "").trim().toUpperCase())),
    ...(o.present ?? []).flatMap(inside),
  ];
  return [...new Set(parsed.alternatives.flatMap((way) => way.present.flatMap(inside)))].filter((v) => /^CVE-\d+-\d+$/.test(v));
}
