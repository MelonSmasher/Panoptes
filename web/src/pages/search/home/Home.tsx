import { useQuery } from "@tanstack/react-query";
import { lazy, Suspense } from "react";
import { Link } from "react-router";
import { useSession } from "../../../auth/SessionGate";
import { ErrorNotice } from "../../../shell/Notice";
import { useTitle } from "../../../shell/useTitle";
import { NothingYet } from "../../settings/start/NothingYet";
import { useSearchApi } from "../data/context";
import type { Occupancy } from "../data/occupancy";
import { countQuery, occupancyQuery, savedQuery } from "../data/queries";
import { offTitle, WhyOff } from "../parts/SearchOff";
import { searchPath } from "../query/build";
import { QueryBar } from "../query/QueryBar";
import { Saved } from "./Saved";
import { Strips } from "./Strips";
import "./home.css";

// It asks for a lot, and nobody should wait for it to search.
const NeedsALook = lazy(() => import("./NeedsALook"));

/** Every device there is, not only those seen lately. */
const everything = "status:active,stale,provisional";
const newToday = "new:true";
const firstDay = "first_seen:<24h status:active,stale,provisional";

/** Useful on any network, and between them they show most of the query language. */
const starters = [
  { name: "port:22", query: "port:22" },
  { name: "Cameras", query: "device.type:webcam OR port:554" },
  { name: "Printers", query: "device.type:printer OR port:9100" },
  { name: "Open databases", query: "protocol:postgresql,mysql,mssql,mongodb,redis,memcached" },
  { name: "Not seen lately", query: "status:stale" },
];

export function Home() {
  return useSession().session.searchOff ? <WithoutSearch /> : <WithSearch />;
}

function WithSearch() {
  const api = useSearchApi();
  const { data, error, refetch } = useQuery({
    ...countQuery(api, { query: everything, facets: [] }),
    // Somebody is waiting for the first device.
    refetchInterval: (query) => (query.state.data?.devices === 0 ? 10_000 : false),
  });
  const { data: fresh } = useQuery({ ...countQuery(api, { query: newToday, facets: [] }), enabled: data !== undefined && data.devices > 0 });
  // On the first day nothing is new, because everything is: then it says how much there was to find.
  const quiet = fresh?.devices === 0 && data !== undefined;
  const { data: young } = useQuery({ ...countQuery(api, { query: firstDay, facets: [] }), enabled: quiet });
  const firstLook = quiet && data.devices > 0 && young?.devices === data.devices;
  const { data: saved } = useQuery(savedQuery(api));
  const tiles = saved?.filter((search) => search.settings.tile) ?? [];
  useTitle();
  if (data?.devices === 0) return <NothingYet />;
  return (
    <div className="home">
      <section className="ask bleed" aria-label="Search">
        <h1 className="visually-hidden">{data ? `Panoptes knows ${data.devices.toLocaleString("en")} devices` : "Panoptes"}</h1>
        <QueryBar large />
        <ul className="ask__try" aria-label="Searches to start with">
          <li>
            {firstLook ? (
              <Link to={searchPath("")}>{data.devices.toLocaleString("en")} found, nothing new since</Link>
            ) : (
              <Link to={searchPath(newToday)}>New in 24 hours{fresh && (!quiet || young) && `, ${fresh.devices.toLocaleString("en")}`}</Link>
            )}
          </li>
          {starters.map(({ name, query }) => (
            <li key={query}>
              <Link to={searchPath(query)}>{name}</Link>
            </li>
          ))}
          <li>
            <Link to="/filters">All filters</Link>
          </li>
        </ul>
      </section>
      {error && <ErrorNotice error={error} onRetry={() => void refetch()} />}
      {data && (
        <>
          <Strips />
          <div className="home__below">
            <Look />
            {tiles.length > 0 && <Saved searches={tiles} />}
          </div>
        </>
      )}
    </div>
  );
}

const Look = () => (
  <Suspense fallback={<section className="look" />}>
    <NeedsALook />
  </Suspense>
);

/** The ranges come from the database, so they say whether anything has been found. */
const isEmpty = ({ ranges, more }: Occupancy) => more === 0 && ranges.every((r) => r.inUse + r.gone === 0);

/** An installation without a search index still knows its network. Red is for the search, so there's none here. */
function WithoutSearch() {
  const { data, error, refetch } = useQuery({
    ...occupancyQuery(useSearchApi()),
    // Somebody is waiting for the first device.
    refetchInterval: ({ state }) => (state.data && isEmpty(state.data) ? 10_000 : 60_000),
  });
  useTitle();
  if (!data && !error) return null;
  if (data && isEmpty(data)) return <NothingYet />;
  return (
    <div className="home">
      <header className="off bleed">
        <h1 className="loud">{offTitle}</h1>
        <WhyOff />
      </header>
      {error && <ErrorNotice error={error} onRetry={() => void refetch()} />}
      {data && (
        <>
          <Strips />
          <div className="home__below">
            <Look />
          </div>
        </>
      )}
    </div>
  );
}
