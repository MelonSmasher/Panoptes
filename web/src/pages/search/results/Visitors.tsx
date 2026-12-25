import { useQuery } from "@tanstack/react-query";
import { useContext } from "react";
import { Link } from "react-router";
import { useSearchApi } from "../data/context";
import { countQuery } from "../data/queries";
import type { ParsedQuery } from "../data/types";
import { LeadsTo } from "../parts/Pivot";
import { addTerm } from "../query/build";

const withVisitors = "visitor:true,false";

/**
 * How many visitors a search has left out. It does so unless it asks for them or for one address, but the pages of
 * switches and networks count them, and lead here.
 */
export function useLeftOut(query: string, parsed: ParsedQuery, devices: number): number {
  const asked = parsed.alternatives.some((way) => [...way.device, ...(way.present ?? []).flatMap((o) => o.terms)].some((t) => /^(visitor|ip|mac)$/.test(t.filter)));
  const { data } = useQuery({ ...countQuery(useSearchApi(), { query: addTerm(query, withVisitors), facets: [{ filter: "visitor", size: 2 }] }), enabled: !asked });
  if (!data || data.parsed.errors.length > 0) return 0;
  // Others can have turned up between the two answers. Those are no visitors.
  const visitors = data.facets[0]?.buckets.find((b) => b.value === "true")?.devices ?? 0;
  return Math.max(0, Math.min(visitors, data.devices - devices));
}

export function LeftOut({ query, visitors }: { query: string; visitors: number }) {
  return (
    <span className="found__visitors">
      {visitors === 1 ? "A visitor isn't" : `${visitors.toLocaleString("en")} visitors aren't`} among them. <ShowThem query={query} visitors={visitors} />
    </span>
  );
}

export function ShowThem({ query, visitors }: { query: string; visitors: number }) {
  const pathOf = useContext(LeadsTo);
  return <Link to={pathOf(addTerm(query, withVisitors))}>Show {visitors === 1 ? "the visitor" : "visitors"} too</Link>;
}
