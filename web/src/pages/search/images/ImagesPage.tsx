import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { useSession } from "../../../auth/SessionGate";
import { Headline } from "../../../parts/Headline";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { TopBar } from "../../../shell/TopBar";
import { useTitle } from "../../../shell/useTitle";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import { searchQuery } from "../data/queries";
import type { Hit, SearchResult } from "../data/types";
import { LeadsTo, NarrowsQuery, Pivot } from "../parts/Pivot";
import { Thumbnail, pictured } from "../parts/Screenshot";
import { SearchOff } from "../parts/SearchOff";
import { addTerm, hasImage, imagesPath, searchPath } from "../query/build";
import { Issues } from "../query/Explanation";
import { QueryBar } from "../query/QueryBar";
import { Facets } from "../results/Facets";
import { limits, Mistakes, Pager } from "../results/Results";
import { PortPlate } from "../results/ServiceLine";
import "../results/results.css";
import "./images.css";

/** The web pages of what a query finds, as small pictures. The filters work as they do for devices. */
export default function ImagesPage() {
  return useSession().session.searchOff ? <SearchOff /> : <Images />;
}

function Images() {
  const [params] = useSearchParams();
  const query = params.get("q") ?? "";
  const page = Math.max(1, Math.trunc(Number(params.get("page"))) || 1);
  const wanted = addTerm(query, hasImage);
  const { data, error, refetch, isPlaceholderData } = useQuery(searchQuery(useSearchApi(), wanted, page));
  useTitle(`Images of ${query || "all devices"}`);
  return (
    <NarrowsQuery value={query}>
      <LeadsTo value={imagesPath}>
        <TopBar>
          <QueryBar query={query} />
        </TopBar>
        {(error || !data || data.parsed.errors.length > 0) && <h1 className="visually-hidden">Images</h1>}
        {error ? (
          <ErrorNotice error={error} onRetry={() => void refetch()} />
        ) : !data ? (
          <p role="status">Searching…</p>
        ) : data.parsed.errors.length > 0 ? (
          <Mistakes query={wanted} parsed={data.parsed} />
        ) : (
          <div className={isPlaceholderData ? "results results--stale" : "results"} aria-busy={isPlaceholderData}>
            <Found query={query} wanted={wanted} page={page} result={data} />
          </div>
        )}
      </LeadsTo>
    </NarrowsQuery>
  );
}

function Found({ query, wanted, page, result }: { query: string; wanted: string; page: number; result: SearchResult }) {
  const [narrowing, setNarrowing] = useState(false);
  const { devices, facets, hits, lastPage, parsed } = result;
  return (
    <>
      <Headline count={devices} what={`${devices === 1 ? "device" : "devices"} with images`} below={limits(query, parsed, imagesPath)}>
        <div className="found__do">
          {devices > 0 && (
            <button className="word found__filters" type="button" aria-expanded={narrowing} onClick={() => setNarrowing(!narrowing)}>
              {narrowing ? "Hide filters" : "Filters"}
            </button>
          )}
          <Link className="word" to={searchPath(query)}>
            Back to the devices
          </Link>
        </div>
      </Headline>
      <div className="results__body">
      {devices > 0 && (
        <aside className={narrowing ? "results__facets results__facets--open" : "results__facets"} aria-label="Narrow the search">
          <Facets facets={facets} devices={devices} counted={wanted} />
        </aside>
      )}
      <div className="results__list">
        <Issues issues={parsed.warnings} query={wanted} />
        {hits.length > 0 && (
          <ul className="images">
            {hits.flatMap((hit) => tiles(hit))}
          </ul>
        )}
        {devices === 0 && (
          <Notice title="No screenshots here" actions={<Link to={searchPath(query)}>See the devices instead</Link>}>
            <p>
              Workers take them of the web pages that they find, once a day, if screenshots are turned on. The installation guide
              says how.
            </p>
          </Notice>
        )}
        {devices > 0 && hits.length === 0 && (
          <Notice title="The images don't go this far" actions={<Link to={imagesPath(query)}>Back to the first page</Link>} />
        )}
        <Pager query={query} page={page} lastPage={lastPage} />
      </div>
      </div>
    </>
  );
}

/**
 * One for each web page of a device that the search is about. A result has only a few services of a
 * device, so if all of those are here, there can be more.
 */
function tiles(hit: Hit) {
  const name = hit.name ?? hit.addresses[0]?.ip ?? hit.macs[0] ?? hit.id;
  const path = `/device/${encodeURIComponent(hit.id)}`;
  const shown = hit.services.filter(({ matched, service }) => matched && service.screenshot);
  const more = shown.length === hit.services.length && hit.serviceCount > shown.length;
  return [
    ...shown.map(({ service }) => (
      <li key={`${hit.id} ${service.key}`}>
        <Thumbnail screenshot={service.screenshot!} port={service.port} of={pictured(service.protocol)} device={name} path={`${path}/services#${service.key}`} />
        <p className="images__name">
          <Link className="loud" to={path}>
            <Untrusted text={name} />
          </Link>
          <PortPlate port={service.port} small />
        </p>
        {service.page?.title && (
          <p className="images__about">
            <Pivot filter="http.title" value={service.page.title} />
          </p>
        )}
      </li>
    )),
    ...(more
      ? [
          <li key={`${hit.id} more`} className="images__more">
            <Link to={path}>
              All web pages of <Untrusted text={name} />
            </Link>
          </li>,
        ]
      : []),
  ];
}
