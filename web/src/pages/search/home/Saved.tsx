import { useQueries, useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { Untrusted } from "../../../text/Untrusted";
import { courseQuery, trendsQuery, useTrendsApi } from "../../trends/data/source";
import { addDays, today } from "../../trends/days";
import { useSearchApi } from "../data/context";
import { countQuery, useFilterIndex } from "../data/queries";
import type { SavedSearch } from "../data/types";
import { searchPath } from "../query/build";
import { Highlighted } from "../query/Highlighted";

/** Each of these takes a request of its own, so the last ones of many go without. */
const mostTrends = 12;

/** Saved searches, with how many devices each of them finds, and what changed this week if somebody counts. */
export function Saved({ searches }: { searches: SavedSearch[] }) {
  const api = useSearchApi();
  const trendsApi = useTrendsApi();
  const filters = useFilterIndex();
  const counts = useQueries({ queries: searches.map(({ normalized, problem }) => ({ ...countQuery(api, { query: normalized, facets: [] }), enabled: !problem })) });
  const { data: trends } = useQuery(trendsQuery(trendsApi));
  const tracked = new Set(trends?.trends.flatMap((t) => (t.search && t.firstDay ? [t.search.id] : [])));
  const until = today();
  const weeks = useQueries({
    queries: searches.map(({ id }, i) => ({ ...courseQuery(trendsApi, { trendId: id, filter: "", period: { from: addDays(until, -7), until } }), enabled: tracked.has(id) && i < mostTrends })),
  });
  return (
    <section className="saved-list" aria-labelledby="tiles">
      <h2 id="tiles">Saved searches</h2>
      <ul className="lines">
        {searches.map(({ id, settings, normalized, problem }, i) => {
          const devices = counts[i]?.data?.devices;
          const before = weeks[i]?.data?.period.lines[0]?.devices[0];
          return (
            <li key={id}>
              <span className="loud num">{problem ? "–" : (devices?.toLocaleString("en") ?? "\u00a0")}</span>
              <div className="saved-list__what">
                <div>
                  <Link to={problem ? "/searches" : searchPath(normalized)}>
                    <strong>
                      <Untrusted text={settings.name} />
                    </strong>
                  </Link>
                  {problem ? <span className="saved-list__problem">Needs fixing</span> : <Highlighted query={settings.query} filters={filters} />}
                </div>
                {devices !== undefined && before !== undefined && (
                  <Link className={devices === before ? "lines__aside" : undefined} to={`/trends?${new URLSearchParams({ of: id })}`}>
                    {change(devices - before)}
                  </Link>
                )}
              </div>
            </li>
          );
        })}
      </ul>
      <Link className="word" to="/searches">
        All saved searches
      </Link>
    </section>
  );
}

const change = (by: number) => (by === 0 ? "Same as last week" : `${Math.abs(by).toLocaleString("en")} ${by > 0 ? "more" : "fewer"} this week`);
