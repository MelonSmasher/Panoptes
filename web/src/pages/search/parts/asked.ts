import { useQuery } from "@tanstack/react-query";
import { useSearchApi } from "../data/context";
import { countQuery } from "../data/queries";
import type { ParsedQuery, QueryObject } from "../data/types";
import { addTerm } from "../query/build";
import { askedCves } from "./askedCves";

/** The one CVE that a query is about, if it asks for every device that has or may have it. */
export function askedCve(parsed: ParsedQuery): string | undefined {
  const [cve, ...others] = askedCves(parsed);
  const surely = (o: QueryObject): boolean => o.terms.some((t) => t.filter === "vuln.confidence") || (o.present ?? []).some(surely);
  return others.length === 0 && parsed.alternatives.length === 1 && !parsed.alternatives[0]!.present.some(surely) ? cve : undefined;
}

export const likelyOnly = "vuln.confidence:likely";

/** How many of the devices that a query finds have the CVE that it asks for as far as their version tells. The others only may. */
export function useLikely(query: string, parsed: ParsedQuery, devices: number): number | undefined {
  const { data } = useQuery({ ...countQuery(useSearchApi(), { query: addTerm(query, likelyOnly), facets: [] }), enabled: devices > 0 && askedCve(parsed) !== undefined });
  return data?.devices;
}
