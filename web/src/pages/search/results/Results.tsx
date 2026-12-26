import { useQuery } from "@tanstack/react-query";
import { Fragment, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link, useNavigate } from "react-router";
import { mayEdit } from "../../../auth/auth";
import { useSession } from "../../../auth/SessionGate";
import { Headline } from "../../../parts/Headline";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { TopBar } from "../../../shell/TopBar";
import { useTitle } from "../../../shell/useTitle";
import { visible } from "../../../text/untrusted";
import { useSearchApi } from "../data/context";
import { likelySameQuery, searchQuery } from "../data/queries";
import type { Facet, Hit, ParsedQuery, SearchResult } from "../data/types";
import { askedCve, useLikely } from "../parts/asked";
import { LeadsTo, NarrowsQuery } from "../parts/Pivot";
import type { SearchedFor } from "../parts/searchedFor";
import { firstHints, SameHint, SameNews, useDeciding } from "../parts/Same";
import { hiddenPath } from "../hidden/path";
import { addTerm, searchPath } from "../query/build";
import { Issues } from "../query/Explanation";
import { QueryBar } from "../query/QueryBar";
import { HowSure, NobodyKnown } from "./Asked";
import { ChoosingBar } from "./Choosing";
import { DeviceCard, matchedService } from "./DeviceCard";
import { DeviceLine } from "./DeviceLine";
import { Facets } from "./Facets";
import { EitherWay } from "./FoundWords";
import { useFronts } from "./fronts";
import { asksWhose, People } from "./People";
import { Tools } from "./Tools";
import { Chosen, useChoosing } from "./useChoosing";
import { useView } from "./useView";
import { LeftOut, ShowThem, useLeftOut } from "./Visitors";
import { nameOf } from "../parts/names";
import { shortNames } from "./shortNames";
import { Wheres } from "./Wheres";
import { headline } from "./words";
import "./results.css";

/**
 * Typing an address is asking for the device that has it, so the search leads there. If nobody has it any more, it leads
 * to who had it: that isn't the same thing. If several use it, it leads nowhere, because nobody can say whose it is.
 */
export function leadsTo(query: string, { onlyHolder, hits }: SearchResult): { to: string } | undefined {
  if (!onlyHolder) return undefined;
  const address = hits.find((h) => h.id === onlyHolder)?.addresses.find((a) => a.matched);
  if (address?.contested) return undefined;
  return { to: address && !address.lastKnown ? `/device/${encodeURIComponent(onlyHolder)}` : `/address/${encodeURIComponent(query.trim())}` };
}

export function Results({ query, page }: { query: string; page: number }) {
  const api = useSearchApi();
  const navigate = useNavigate();
  const { data, error, refetch, isPlaceholderData } = useQuery(searchQuery(api, query, page));
  useTitle(query || "All devices");

  const holder = data && !isPlaceholderData && leadsTo(query, data);
  useEffect(() => {
    if (holder) void navigate(holder.to, { replace: true, state: { searched: query.trim() } satisfies SearchedFor });
  }, [holder, navigate, query]);

  return (
    <NarrowsQuery value={(!isPlaceholderData && data?.parsed.toNarrow) || query}>
      <TopBar>
        <QueryBar query={query} />
      </TopBar>
      {(error || !data || holder || data.parsed.errors.length > 0) && <h1 className="visually-hidden">Search results</h1>}
      {error ? (
        <ErrorNotice error={error} onRetry={() => void refetch()} />
      ) : !data || holder ? (
        <p role="status">Searching…</p>
      ) : data.parsed.errors.length > 0 ? (
        <Mistakes query={query} parsed={data.parsed} />
      ) : (
        <div className={isPlaceholderData ? "results results--stale" : "results"} aria-busy={isPlaceholderData}>
          <Found query={query} page={page} result={data} />
        </div>
      )}
    </NarrowsQuery>
  );
}

function Found({ query, page, result }: { query: string; page: number; result: SearchResult }) {
  const [narrowing, setNarrowing] = useState(false);
  const pathOf = useContext(LeadsTo);
  const { devices, facets, hits, lastPage, parsed } = result;
  const [view, setView] = useView(devices);
  const frontAt = useFronts(hits.flatMap((h) => h.locations.slice(0, 1)));
  const banners = hits.some(matchedService);
  const visitors = useLeftOut(query, parsed, devices);
  const leftOut = visitors > 0 && devices > 0 && [<LeftOut query={query} visitors={visitors} />];
  const same = useSame(hits);
  const editor = mayEdit(useSession().session);
  const choosing = useChoosing(query);
  const start = useRef<HTMLButtonElement>(null);
  const names = useMemo(() => shortNames(hits.map(nameOf), parsed), [hits, parsed]);
  const sites = new Set(hits.map((h) => h.site?.id)).size > 1;
  const likely = useLikely(query, parsed, devices);
  const either = parsed.alternatives.some((way) => way.device.some((t) => t.called));
  const twice = usedTwice(hits);
  const whose = asksWhose(parsed);
  const below = [twice && <UsedTwice ip={twice} />, either && devices > 0 && <EitherWay query={query} parsed={parsed} />, likely !== undefined && <HowSure query={query} devices={devices} likely={likely} />, devices > 0 && limits(query, parsed, pathOf)].filter(Boolean);
  return (
    <>
      <Headline count={devices} what={visible(headline(parsed, devices))} below={(leftOut || below.length > 0) && [...below, ...(leftOut || [])].map((part, i) => <Fragment key={i}>{i > 0 && " "}{part}</Fragment>)}>
        <Wheres query={query} facets={facets} />
        <Tools query={query} result={result}>
          {devices > 0 && (
            <button className="word found__filters" type="button" aria-expanded={narrowing} onClick={() => setNarrowing(!narrowing)}>
              {narrowing ? "Hide filters" : "Filters"}
            </button>
          )}
        </Tools>
      </Headline>
      <div className="results__body">
        {devices > 0 && (
          <aside className={narrowing ? "results__facets results__facets--open" : "results__facets"} aria-label="Narrow the search">
            <Facets facets={facets} devices={devices} />
          </aside>
        )}
        <div className="results__list">
          <Issues issues={parsed.warnings} query={query} />
          <People query={query} parsed={parsed} />
          {hits.length > 0 && (
            <>
              <div className="view">
                {editor && (
                  <button ref={start} className="view__choose" type="button" aria-pressed={choosing.on} onClick={choosing.on ? choosing.stop : choosing.start}>
                    Choose
                  </button>
                )}
                <div className="view__how" role="group" aria-label="How to show them">
                  {(["full", "lines"] as const).map((one) => (
                    <button key={one} type="button" aria-pressed={view === one} onClick={() => setView(one)}>
                      {one === "full" ? "Full" : "One line each"}
                    </button>
                  ))}
                </div>
                <span className="quiet">{result.namesFirst ? <>Names first<i className="view__then">, then last seen</i></> : "Last seen first"}</span>
              </div>
              {same.gone}
              <Chosen value={choosing.chosen}>
                <div className={choosing.on ? "choosing__list" : undefined}>
                  {view === "lines" ? (
                    <ul className={["rows", sites && "rows--sites", hits.some((h) => h.asked.length > 0) && "rows--asked"].filter(Boolean).join(" ")}>
                      {hits.map((hit, i) => (
                        <Fragment key={hit.id}>
                          <DeviceLine hit={hit} name={names[i]} front={frontAt(hit.locations[0])} sites={sites} whose={whose} />
                          {same.about(hit, (about) => <li className="rows__same">{about}</li>)}
                        </Fragment>
                      ))}
                    </ul>
                  ) : (
                    hits.map((hit) => (
                      <Fragment key={hit.id}>
                        <DeviceCard hit={hit} front={frontAt(hit.locations[0])} banners={banners} />
                        {same.about(hit, (about) => <div className="result__same">{about}</div>)}
                      </Fragment>
                    ))
                  )}
                </div>
              </Chosen>
            </>
          )}
          {devices === 0 && <NothingFound query={query} parsed={parsed} />}
          {devices > 0 && hits.length === 0 && (
            <Notice title="The results don't go this far" actions={<Link to={searchPath(query)}>Back to the first page</Link>} />
          )}
          <Pager query={query} page={page} lastPage={lastPage} />
          <ChoosingBar choosing={choosing} hits={hits} devices={devices} tags={tagsOf(hits, facets)} start={start} />
        </div>
      </div>
    </>
  );
}

/** The tags that somebody is likely to mean: those on this page, and the most common ones. */
function tagsOf(hits: Hit[], facets: Facet[]): string[] {
  const common = facets.find((f) => f.filter === "tag")?.buckets.map((b) => b.value) ?? [];
  return [...new Set([...hits.flatMap((h) => h.tags), ...common])].toSorted();
}

/** What to say below a result: that it's probably the same device as another one, or what came of saying so. */
function useSame(hits: Hit[]) {
  const deciding = useDeciding();
  const { data = [] } = useQuery(likelySameQuery(useSearchApi(), hits.map((h) => h.id)));
  const hints = useMemo(() => firstHints(data), [data]);
  const { news } = deciding;
  return {
    /** What came of it, if the result that it was about isn't here any more. */
    gone: news && !hits.some((h) => h.id === news.at) && <SameNews deciding={deciding} />,
    about(hit: Hit, within: (about: ReactNode) => ReactNode): ReactNode {
      const hint = hints.get(hit.id);
      const isNews = news?.at === hit.id;
      if (!hint && !isNews) return null;
      return within(
        <>
          {isNews && <SameNews deciding={deciding} />}
          {hint && <SameHint brief hint={hint} own={{ ip: hit.addresses[0]?.ip, mac: hit.macs[0], vendor: hit.vendors[0] }} deciding={deciding} />}
        </>,
      );
    },
  };
}

const everyStatus = "status:active,stale,provisional";

/** The number of days a search is limited to, if the user didn't choose it. */
function impliedDays(parsed: ParsedQuery): string | undefined {
  for (const term of parsed.alternatives.flatMap((way) => way.device)) {
    const days = term.implied && /^last_seen:<(\d+)d$/.exec(term.text)?.[1];
    if (days) return days;
  }
  return undefined;
}

/** Says when a search left out devices that haven't been seen lately, and how to include them. */
export function limits(query: string, parsed: ParsedQuery, pathOf: (query: string) => string): ReactNode {
  const days = impliedDays(parsed);
  return (
    (days && (
      <>
        Seen in the last {days} days. <Link to={pathOf(addTerm(query, everyStatus))}>Include older devices</Link>
      </>
    )) ||
    // Even these aren't all of them.
    (query.includes(everyStatus) && (
      <>
        Hidden devices aren't among them. <Link to={hiddenPath(query)}>Look through the hidden ones</Link>
      </>
    ))
  );
}

/** The one address that was searched for, if more than one device uses it. A result's own flag can be about something worse. */
export function usedTwice(hits: Hit[]): string | undefined {
  const found = hits.flatMap((h) => h.addresses.filter((a) => a.matched));
  const [first] = found;
  return first && found.every((a) => a.ip === first.ip) && found.some((a) => a.contested) ? first.ip : undefined;
}

function UsedTwice({ ip }: { ip: string }) {
  return (
    <span className="found__twice">
      More than one device uses {ip}. <Link to={`/address/${encodeURIComponent(ip)}`}>See who had it, and when</Link>
    </span>
  );
}

/** Whether somebody typed nothing but an address, such as one from a firewall's log. */
const isAddress = (query: string) => /^(\d{1,3}\.){3}\d{1,3}$|^(?=.*:.*:)[\da-f:.]+$/i.test(query);

function NothingFound({ query, parsed }: { query: string; parsed: ParsedQuery }) {
  const days = impliedDays(parsed);
  const pathOf = useContext(LeadsTo);
  const cve = askedCve(parsed);
  const visitors = useLeftOut(query, parsed, 0);
  if (visitors > 0) {
    return (
      <Notice title="Only visitors match" actions={<ShowThem query={query} visitors={visitors} />}>
        <p>Searches leave out devices that have only been in networks for visitors.</p>
      </Notice>
    );
  }
  if (cve) return <NobodyKnown cve={cve} more={days && <Link to={pathOf(addTerm(query, everyStatus))}>Search devices that weren't seen in the last {days} days too</Link>} />;
  return (
    <Notice
      title="No device matches"
      actions={
        <>
          {days ? <Link to={pathOf(addTerm(query, everyStatus))}>Search older devices too</Link> : <Link to={pathOf("")}>See every device</Link>} or <Link to={hiddenPath(query)}>look through the hidden ones</Link>
        </>
      }
    >
      <p>
        {days
          ? `Only devices seen in the last ${days} days were searched.`
          : "Every device was searched, except for those that are hidden because nobody has seen them for a while. Use Explain in the search bar to check what the query asks for."}
      </p>
      {isAddress(query.trim()) && (
        <p>
          <Link to={`/address/${encodeURIComponent(query.trim())}`}>See who had {query.trim()} before</Link>
        </p>
      )}
    </Notice>
  );
}

export function Mistakes({ query, parsed }: { query: string; parsed: ParsedQuery }) {
  return (
    <div role="alert">
      <Notice title="This query needs fixing" actions={<Link to="/filters">See every filter</Link>}>
        <Issues issues={parsed.errors} query={query} />
      </Notice>
    </div>
  );
}

export function Pager({ query, page, lastPage }: { query: string; page: number; lastPage: number }) {
  const pathOf = useContext(LeadsTo);
  return <Pages page={page} lastPage={lastPage} pathOf={(page) => pathOf(query, page)} />;
}

/** The way to the other pages of a list, if there are any. */
export function Pages({ page, lastPage, pathOf }: { page: number; lastPage: number; pathOf: (page: number) => string }) {
  if (lastPage <= 1) return null;
  return (
    <nav className="pager" aria-label="Pages">
      {page > 1 && (
        <Link className="word" rel="prev" to={pathOf(page - 1)}>
          Previous
        </Link>
      )}
      <span>
        Page {page.toLocaleString("en")} of {lastPage.toLocaleString("en")}
      </span>
      {page < lastPage && (
        <Link className="word" rel="next" to={pathOf(page + 1)}>
          Next
        </Link>
      )}
    </nav>
  );
}
