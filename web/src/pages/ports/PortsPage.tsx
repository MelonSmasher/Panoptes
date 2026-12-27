import { useInfiniteQuery, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { useSession } from "../../auth/SessionGate";
import { Headline } from "../../parts/Headline";
import { SearchBar } from "../../parts/SearchBar";
import { useMoreRows } from "../../parts/useMoreRows";
import { explainFailure } from "../../parts/useSubmit";
import { ErrorNotice, Notice } from "../../shell/Notice";
import { useTitle } from "../../shell/useTitle";
import { Untrusted } from "../../text/Untrusted";
import { sitesQuery, useMapApi } from "../map/data/source";
import { usePortChoices, type Chosen } from "./choices";
import { portCountQuery, portsQuery, usePortsApi } from "./data/source";
import type { PortPage, PortState } from "./data/types";
import { withoutDoubles } from "./words";
import { Filters, SettledField } from "./Filters";
import { Lines } from "./Lines";
import { PortTabs } from "./PortTabs";
import { States } from "./States";
import "./ports.css";

/** What people ask most: for so many days, a port has to be free. */
const usualDays = 90;

/** The ports of all switches: which are free, what's written on them, and who's there or was. */
export default function PortsPage() {
  const api = usePortsApi();
  const admin = useSession().session.role === "admin";
  const { chosen, filter, about, choose, view, clear } = usePortChoices();
  const { site, switch: on, vlan, neighbor, state, free, differ, errors } = chosen;
  const [filtering, setFiltering] = useState(Boolean(site || on || vlan || neighbor));
  const { data, error, refetch, fetchNextPage, hasNextPage, isFetchingNextPage, isPlaceholderData } = useInfiniteQuery(portsQuery(api, filter));
  // What's on the page is of the question before until the answer comes, and mustn't be taken for it.
  const head = isPlaceholderData ? undefined : data?.pages[0];
  // The counts stay when only one of these is asked for. So they're what a press leads to, and not what's left of it.
  const whole = !state && !free && !differ && !errors;
  const client = useQueryClient();
  const { data: others, isError: uncounted } = useQuery({
    ...portCountQuery(api, about),
    enabled: !whole,
    // The list has often answered the very same question a moment ago.
    placeholderData: () => client.getQueryData(portsQuery(api, about).queryKey)?.pages[0],
  });
  const counts = whole ? head : others;
  const { data: unused } = useQuery(portCountQuery(api, { ...about, freeDays: Number(free) || usualDays }));
  const { data: differing } = useQuery(portCountQuery(api, { ...about, mismatches: ["vlan", "speed", "duplex"] }));
  const { data: worn } = useQuery(portCountQuery(api, { ...about, withErrors: true }));
  const ports = useMemo(() => withoutDoubles(data?.pages.flatMap((page) => page.ports) ?? []), [data]);
  const remaining = Math.max(0, (head?.total ?? 0) - ports.length);
  const showMore = useMoreRows(ports.length, isFetchingNextPage, () => void fetchNextPage());
  // If no port fits, only the map knows what the site is called.
  const { data: sites } = useQuery({ ...sitesQuery(useMapApi()), enabled: site !== "" });
  const [any] = head ? ports : [];
  // Those of before still have the right name for the same switch or site.
  const names = {
    switch: on ? (ports.find((p) => p.switch.id === on) ?? any)?.switch : undefined,
    site: site ? ((ports.find((p) => p.site.id === site) ?? any)?.site ?? sites?.find((s) => s.id === site)) : undefined,
  };
  const chose = Object.values(chosen).some(Boolean);
  useTitle("Ports");
  const nothing = counts?.total === 0 && !chose;
  return (
    <div className="portspage">
      <SearchBar />
      <PortTabs />
      <Headline
        count={error || nothing ? undefined : head?.total}
        what={error || !data || nothing ? "Ports" : <What chosen={chosen} total={head?.total} names={names} />}
        below={
          chose && (
            <>
              {head !== undefined && head.unsure > 0 && `${head.unsure.toLocaleString("en")} more ${head.unsure === 1 ? "is down and hasn't" : "are down and haven't"} been watched long enough to tell. `}
              <button className="portspage__all" type="button" onClick={clear}>
                Show every port
              </button>
            </>
          )
        }
      />
      {!nothing && !(whole ? error : uncounted) && <States counts={counts} chosen={(state as PortState) || (free ? "down" : undefined)} pressed={(state as PortState) || undefined} onChoose={(state) => view({ state })} />}
      {!nothing && (
        <div className="portspage__tools">
          <form className="portspage__find" role="search" aria-label="Find a port" onSubmit={(event) => event.preventDefault()}>
            <SettledField label="Find a port" name="text" placeholder="Its name, or what's written on it" value={chosen.text} onChange={(text) => choose({ text })} />
          </form>
          <p className="portspage__asks">
            <Ask count={unused?.total} pressed={free !== ""} onPress={() => view({ free: free || String(usualDays) })} aside={!free && unused && unused.total === 0 && unused.unsure > 0 ? `${unused.unsure.toLocaleString("en")} not watched long enough` : undefined}>
              free for {free || usualDays} days
            </Ask>
            <Ask count={differing?.total} pressed={differ !== ""} onPress={() => view({ differ: differ || "any" })}>
              {differing?.total === 1 ? "cable" : "cables"} whose ends don't match
            </Ask>
            {/* Nobody has to be asking the switches, so none doesn't say that all is well. */}
            {(errors || (worn && worn.total > 0)) && (
              <Ask count={worn?.total} pressed={errors !== ""} onPress={() => view({ errors: "yes" })}>
                with errors since yesterday
              </Ask>
            )}
          </p>
          <div className="portspage__do">
            <button className="word" type="button" aria-expanded={filtering} onClick={() => setFiltering(!filtering)}>
              Filters
            </button>
            {head !== undefined && head.total > 0 && (
              <a className="word" download="panoptes-ports.csv" href={api.fileUrl(filter)}>
                Save as CSV
              </a>
            )}
            {head !== undefined && head.fileLimit > 0 && head.total > head.fileLimit && <span className="quiet">the first {head.fileLimit.toLocaleString("en")}</span>}
          </div>
          {filtering && <Filters chosen={chosen} names={names} choose={choose} />}
        </div>
      )}
      {error && !data ? (
        <ErrorNotice error={error} onRetry={() => void refetch()} />
      ) : !data ? (
        <p role="status">Loading the ports…</p>
      ) : nothing ? (
        <Notice title="No switch has been read yet" actions={admin && <Link to="/settings/switches">Set up your switches</Link>}>
          <p>Once one has been, all of its ports are listed here.</p>
        </Notice>
      ) : ports.length === 0 ? (
        <Notice title={differ ? "No cable is like that" : "No port is like that"} />
      ) : (
        <>
          <Lines ports={ports} stale={isPlaceholderData} text={chosen.text} freeDays={Number(free) || undefined} calm={differ !== ""} errors={errors !== ""} onSwitch={(id) => choose({ switch: id })} narrowed={on !== ""} />
          {error && (
            <p role="alert">
              <Untrusted text={explainFailure(error).message} />
            </p>
          )}
          {hasNextPage && head && (
            <button className="word portspage__more" type="button" disabled={isFetchingNextPage} onClick={showMore}>
              {isFetchingNextPage ? "Loading…" : `Show more, ${remaining.toLocaleString("en")} ${remaining === 1 ? "is" : "are"} left`}
            </button>
          )}
        </>
      )}
    </div>
  );
}

/** How many there are of what people ask for, once that's known, as something to press. It goes back to all of them when it's pressed again. */
function Ask({ count, pressed, onPress, aside, children }: { count?: number; pressed: boolean; onPress(): void; aside?: string; children: ReactNode }) {
  return (
    <span>
      <button className="portspage__ask" type="button" aria-pressed={pressed} onClick={onPress}>
        {count !== undefined && <span className="loud num">{count.toLocaleString("en")}</span>} <span>{children}</span>
      </button>
      {aside && <span className="quiet">{aside}</span>}
    </span>
  );
}

const stateOf: Record<PortState, string> = { up: "that are up", down: "that are down", switched_off: "that are switched off" };
const differs: Record<string, string> = { any: "whose ends don't match", vlan: "whose ends differ in their VLANs", speed: "whose ends differ in speed", duplex: "with half duplex at one end only" };

/** What the list has, in a sentence after its number: "ports on sw-office, free for at least 90 days". */
function What({ chosen: { site, switch: on, text, vlan, neighbor, state, free, differ, errors }, total, names }: { chosen: Chosen; total?: number; names: { switch?: PortPage["ports"][number]["switch"]; site?: PortPage["ports"][number]["site"] } }) {
  return (
    <>
      {total === undefined ? (differ ? "Cables" : "Ports") : (differ ? "cable" : "port") + (total === 1 ? "" : "s")}
      {on ? <> on {names.switch ? <Untrusted text={names.switch.name} /> : "one switch"}</> : site && <> at {names.site ? <Untrusted text={names.site.name} /> : "one site"}</>}
      {state && ` ${stateOf[state as PortState]}${differ ? " and" : ""}`}
      {differ && ` ${differs[differ]}`}
      {free && ` free for at least ${free} days`}
      {errors && `${free ? "," : ""} with errors since yesterday`}
      {vlan && `, in VLAN ${vlan}`}
      {text && (
        <>
          , with “<Untrusted text={text} />”
        </>
      )}
      {neighbor && (
        <>
          , next to “<Untrusted text={neighbor} />”
        </>
      )}
    </>
  );
}
