import { useQueries, useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import { placeOf, type RangeOccupancy } from "../data/occupancy";
import { countQuery, occupancyQuery } from "../data/queries";
import type { Facet } from "../data/types";
import { addTerm, searchPath, termFor } from "../query/build";

const most = 3;
/** Some of a site's ranges may have nothing, so a few more are asked about. */
const asked = 5;
/** Every address of a /24, or a good part of a larger range. */
const addresses = 1000;

/** Where in the network the answer is: the matches in ink, and everybody else dim. */
export function Wheres({ query, facets }: { query: string; facets: Facet[] }) {
  const api = useSearchApi();
  const { data } = useQuery(occupancyQuery(api));
  const sites = facets.find((f) => f.filter === "site")?.buckets ?? [];
  const rank = ({ site }: RangeOccupancy) => sites.find((b) => b.value === site.name || b.value === site.id)?.devices ?? 0;
  const ranges = (data?.ranges ?? []).filter((r) => r.parts.length > 0 && rank(r) > 0).toSorted((a, b) => rank(b) - rank(a) || b.inUse - a.inUse).slice(0, asked);
  const within = ({ cidr, space }: RangeOccupancy) => addTerm(query, `${termFor("net", cidr)} ${termFor("aspace", space.name)}`);
  const found = useQueries({ queries: ranges.map((r) => countQuery(api, { query: within(r), facets: [{ filter: "ip", size: addresses }] })) });
  const shown = ranges.flatMap((range, i) => {
    const count = found[i]?.data;
    return count && count.devices > 0 ? [{ range, devices: count.devices, ips: count.facets[0]?.buckets.map((b) => b.value) ?? [] }] : [];
  });
  if (shown.length === 0) return <div className="wheres" />;
  const listed = shown.slice(0, most);
  /** A site can have several. Then its name says nothing, and the addresses do. */
  const isOnly = ({ site }: RangeOccupancy) => listed.filter((s) => s.range.site.id === site.id).length === 1;
  return (
    <ul className="wheres" aria-label="Where they are">
      {listed.map(({ range, devices, ips }) => {
        const hits = new Set(ips.map((ip) => placeOf(range, ip)));
        return (
          <li key={range.id}>
            <Link to={searchPath(within(range))}>
              <span className="wheres__bars" aria-hidden="true">
                {range.parts.map((part, i) =>
                  hits.has(i) ? <i key={i} className="wheres__hit" style={{ left: `${(100 * i) / range.parts.length}%` }} /> : part.inUse > 0 && <i key={i} style={{ left: `${(100 * i) / range.parts.length}%` }} />,
                )}
              </span>
              <strong>{devices.toLocaleString("en")}</strong>{" "}
              {isOnly(range) ? (
                <>
                  <Untrusted text={range.site.name} /> <span className="visually-hidden">in {range.cidr}</span>
                </>
              ) : (
                <>
                  <span className="visually-hidden"><Untrusted text={range.site.name} /></span> in {range.cidr}
                </>
              )}
            </Link>
          </li>
        );
      })}
    </ul>
  );
}
