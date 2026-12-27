import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { Fragment, useEffect, useMemo, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { useSession } from "../../../auth/SessionGate";
import { Headline } from "../../../parts/Headline";
import { SelectField } from "../../../parts/fields";
import { Log, LogRow } from "../../../parts/Log";
import { useChoices } from "../../../parts/useChoices";
import { explainFailure } from "../../../parts/useSubmit";
import { list } from "../../../parts/words";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { useTitle } from "../../../shell/useTitle";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { elsewhereMany } from "../../search/parts/affected";
import { devicesOf } from "../../search/parts/names";
import { Pivot } from "../../search/parts/Pivot";
import { partQuery, useSettingsApi } from "../../settings/data/source";
import { countQuery, eventsQuery, urgentQuery, useMonitorApi } from "../data/source";
import type { Event, EventFilter, Named, QuietReason, Steps } from "../data/types";
import { Belongs } from "./Belongs";
import { Hours } from "./Hours";
import { limitsOf, periods, stepAt, stepsOf } from "./period";
import { Device, said, type Said } from "./said";
import { typeName } from "./typeNames";
import { grouped, isRecognized, isUrgent, urgentTypes, type Group } from "./urgent";
import "../../../parts/filterbar.css";
import "./events.css";

/** After that, a device isn't new any more. */
const day = 86_400_000;

/** The log of everything that happened. */
export function Events() {
  const api = useMonitorApi();
  const admin = useSession().session.role === "admin";
  const [chosen, choose] = useChoices("type", "site", "since", "first", "device");
  const { type, site, since, first, device } = chosen;
  const filtered = Boolean(type || site || since || device);
  const [filtering, setFiltering] = useState(filtered || first === "shown");
  // To the minute, or every look at the page would ask for something new.
  const now = useMinute();
  const about = useMemo(
    (): EventFilter => ({
      type: type || undefined,
      siteId: site || undefined,
      deviceId: device || undefined,
      // The first time that one device was seen is always worth knowing.
      hideBaseline: first !== "shown" && !device,
    }),
    [type, site, first, device],
  );
  const filter = useMemo((): EventFilter => ({ ...about, ...limitsOf(since, now) }), [about, since, now]);
  const { data, error, refetch, fetchNextPage, hasNextPage, isFetchingNextPage, isPlaceholderData } = useInfiniteQuery({
    ...eventsQuery(api, filter),
    placeholderData: (before) => before,
  });
  const events = useMemo(() => data?.pages.flatMap((page) => page.events) ?? [], [data]);
  const sites = useSites(events);
  const types = data?.pages[0]?.types ?? [];
  useTitle("Events");
  return (
    <section className={since ? "events" : "events events--today"}>
      <Counted about={about} since={since} now={now} onYesterday={() => choose("since", "yesterday")}>
        <div className="found__do">
          <button className="word" type="button" aria-expanded={filtering} onClick={() => setFiltering(!filtering)}>
            Filters
          </button>
          {admin && (
            <Link className="button" to="/monitor/rules/add">
              Add a rule
            </Link>
          )}
        </div>
      </Counted>
      {filtering && (
        <form className="filterbar" role="search" aria-label="Filter the events" onSubmit={(event) => event.preventDefault()}>
          <SelectField label="What" name="type" value={type} onChange={(e) => choose("type", e.target.value)}>
            <option value="">Everything</option>
            {withChosen(types, type).map((type) => (
              <option key={type} value={type}>
                {typeName(type)}
              </option>
            ))}
          </SelectField>
          <SelectField label="Where" name="site" value={site} onChange={(e) => choose("site", e.target.value)}>
            <option value="">At every site</option>
            {sites.map((site) => (
              <option key={site.id} value={site.id}>
                {visible(site.name)}
              </option>
            ))}
            {site && !sites.some((s) => s.id === site) && <option value={site}>At one site</option>}
          </SelectField>
          <SelectField label="When" name="since" value={since} onChange={(e) => choose("since", e.target.value)}>
            {periods.map(({ value, name }) => (
              <option key={value} value={value}>
                {name}
              </option>
            ))}
          </SelectField>
          {!device && (
            <label className="filterbar__check">
              <input type="checkbox" checked={!about.hideBaseline} onChange={(e) => choose("first", e.target.checked ? "shown" : "")} />
              Include what wasn't news
            </label>
          )}
        </form>
      )}
      {device && (
        <p className="filterbar__check">
          <span>
            Only about <DeviceName id={device} events={events} />.
          </span>
          <button className="filterbar__clear" type="button" onClick={() => choose("device", "")}>
            Show every device
          </button>
        </p>
      )}
      {data ? (
        events.length > 0 ? (
          <Log
            items={grouped(events)}
            at={({ event }) => event.at}
            stale={isPlaceholderData}
            more={
              <>
                {error && <p role="alert">{explainFailure(error).message}</p>}
                {hasNextPage && (
                  <button className="word" type="button" disabled={isFetchingNextPage} onClick={() => void fetchNextPage()}>
                    {isFetchingNextPage ? "Loading…" : "Show earlier events"}
                  </button>
                )}
              </>
            }
          >
            {(group) => <Row key={group.event.id} group={group} onSite={(id) => choose("site", id)} narrowed={site !== "" || device !== ""} />}
          </Log>
        ) : (
          <Notice title={filtered ? "No events match these filters" : "No events yet"}>
            {filtered ? (
              <button type="button" className="word" onClick={() => choose({ type: "", site: "", since: "", device: "" })}>
                Clear filters
              </button>
            ) : (
              <p>Events appear here once something changes after the first scan.</p>
            )}
          </Notice>
        )
      ) : error ? (
        <ErrorNotice error={error} onRetry={() => void refetch()} />
      ) : (
        <p role="status">Loading the events…</p>
      )}
    </section>
  );
}

/** How many events there were, and when. If nobody can count them, the page has its name instead. */
function Counted({ about, since, now, onYesterday, children }: { about: EventFilter; since: string; now: Date; onYesterday(): void; children: ReactNode }) {
  const api = useMonitorApi();
  const period = periods.find((p) => p.value === since) ?? periods[0]!;
  const steps = stepsOf(period.value, now);
  const { data: counts, isError } = useQuery(countQuery(api, about, steps));
  // Yesterday is only there to compare today with.
  const compared = period.value === "" && !about.deviceId;
  const { data: yesterday } = useQuery({ ...countQuery(api, about, stepsOf("yesterday", now)), enabled: compared });
  const askedFor = about.type ? [about.type].filter((t) => urgentTypes.includes(t)) : urgentTypes;
  const { data: worst } = useQuery({ ...urgentQuery(api, { ...about, type: undefined, types: askedFor, from: steps.from, until: endOf(steps) }), enabled: askedFor.length > 0 });

  if (isError) return <Headline what="Events">{children}</Headline>;
  const urgent = worst ? grouped(worst.events.filter(isUrgent)) : [];
  // Several that say the same are one row in the list below, so they count as one.
  const joined = counts?.map((n, step) => n - urgent.reduce((all, { others }) => all + others.filter((e) => stepAt(steps, e.at) === step).length, 0));
  const total = joined?.reduce((all, n) => all + n, 0);
  const before = compared && yesterday?.reduce((all, n) => all + n, 0);
  return (
    <>
      <Headline
        count={total}
        what={`${total === 1 ? "event" : "events"} ${period.words}`}
        below={
          (urgent.length > 0 || Boolean(before)) && (
            <>
              {urgent.length > 0 && `${urgent.length === 1 ? "One is" : `${urgent.length} are`} urgent. `}
              {before ? (
                <button className="events__site" type="button" onClick={onYesterday}>
                  Yesterday, {before.toLocaleString("en")}
                </button>
              ) : null}
            </>
          )
        }
      >
        {children}
      </Headline>
      {joined && total! > 0 && (
        <Hours steps={steps} counts={joined} urgent={joined.map((_, step) => urgent.filter(({ event }) => stepAt(steps, event.at) === step).length)} labelEvery={period.labelEvery} now={now} />
      )}
    </>
  );
}

const endOf = ({ from, seconds, count }: Steps) => new Date(from.getTime() + seconds * count * 1000);

/** The time, once a minute. */
function useMinute(): Date {
  const [now, setNow] = useState(() => new Date(Math.floor(Date.now() / 60_000) * 60_000));
  useEffect(() => {
    const timer = setInterval(() => setNow(new Date(Math.floor(Date.now() / 60_000) * 60_000)), 60_000);
    return () => clearInterval(timer);
  }, []);
  return now;
}

/** A type from an old link stays in the list, even if the server has none like it. */
const withChosen = (types: string[], chosen: string) => (chosen && !types.includes(chosen) ? [...types, chosen] : types);

/** Administrators can choose from every site. For anyone else, they're those of the events. */
function useSites(events: Event[]): Named[] {
  const admin = useSession().session.role === "admin";
  const { data: network } = useQuery({ ...partQuery(useSettingsApi(), "network"), enabled: admin });
  return useMemo(() => {
    const all = new Map<string, Named>(network?.sites.map((site) => [site.id, site]));
    for (const { site } of events) if (site && !all.has(site.id)) all.set(site.id, site);
    return [...all.values()].sort((a, b) => a.name.localeCompare(b.name));
  }, [network, events]);
}

/** The name of the device that the log is about, once there's an event that has it. */
function DeviceName({ id, events }: { id: string; events: Event[] }) {
  // A device that was merged into another is in the log under the other's ID.
  return <Device of={events.find((e) => e.device?.id === id)?.device ?? events[0]?.device ?? { id, name: "" }} />;
}

/** Why nobody was told. */
const quiet: Record<QuietReason, string> = {
  first_look: "It was there when this network was first looked at",
  first_scan: "The first scan of this device found it",
  new_data: "Nothing changed on the device: the vulnerability became known",
  new_rules: "Nothing changed on the device: versions are compared by better rules now",
  visitor: "It's a visitor",
  update: "It had been so before, and an update of Panoptes noticed it",
  only_signed_in: "It has only signed in so far",
  other_site: "Another of its sites answers now",
  only_possible: "It isn't certain that the device has it",
};

interface RowProps {
  group: Group;
  narrowed: boolean;
  onSite(id: string): void;
  /** It's one of those that were folded away, right below the line that counts them. */
  inner?: boolean;
}

function Row({ group: { event, others }, narrowed, onSite, inner }: RowProps) {
  const [open, setOpen] = useState(false);
  const edits = useSession().session.role !== "viewer";
  const { type, site, baseline, quietBecause, detail } = event;
  const folded = others.length > 0 && isRecognized(event);
  const all = [event, ...others];
  const { who, what } = folded ? recognized(all) : others.length > 0 ? together(all) : said(event);
  return (
    <>
      <LogRow
        at={event.at}
        who={who ?? ""}
        urgent={isUrgent(event)}
        inner={inner}
        aside={
          folded ? (
            <button className="word" type="button" aria-expanded={open} onClick={() => setOpen(!open)}>
              {open ? "Hide them" : "Show them"} <span className="visually-hidden">: {who}</span>
            </button>
          ) : (
            <>
              {site && !narrowed && others.length === 0 && (
                <button className="events__site" type="button" title="Only show what happened there" onClick={() => onSite(site.id)}>
                  <Untrusted text={site.name} />
                </button>
              )}
              {detail?.kind === "rogue_dhcp" && !detail.allowed && edits && <Belongs detail={detail} />}
            </>
          )
        }
      >
        <p>
          {["device.new", "gateway.new"].includes(type) && !baseline && Date.now() - event.at.getTime() < day ? (
            <>
              <span className="flag">New</span> {type === "device.new" && detail?.kind !== "joined" ? "Seen for the first time" : what}
            </>
          ) : inner && detail?.kind === "classified" ? (
            // The line above has the words.
            <Pivot filter="device.type" value={detail.to} />
          ) : (
            what
          )}
          {baseline && !inner && `. ${quietBecause ? quiet[quietBecause] : "It wasn't news"}`}
        </p>
      </LogRow>
      {open && all.map((one) => <Row key={one.id} group={{ event: one, others: [] }} narrowed={narrowed} onSite={onSite} inner />)}
    </>
  );
}

/** More types than this are only counted. */
const mostTypes = 4;

/** What several devices turned out to be, the most common first. */
function recognized(events: Event[]): Said {
  const types = [...Map.groupBy(events, ({ detail }) => (detail?.kind === "classified" ? detail.to : "")).entries()].map(([type, those]) => ({ type, n: those.length })).toSorted((a, b) => b.n - a.n);
  const rest = types.slice(mostTypes).reduce((sum, { n }) => sum + n, 0);
  const words = types.slice(0, mostTypes).map(({ type, n }) => `${n} ${devicesOf(type, n) ?? type}`);
  return { who: `${events.length} devices`, what: <>Were recognized: <Untrusted text={list(rest > 0 ? [...words, `${rest} more`] : words)} /></> };
}

/** Several devices with the same trouble, in one sentence. */
function together(events: Event[]): Said {
  const devices = [...new Map(events.flatMap((e) => (e.device ? [[e.device.id, e.device] as const] : []))).values()];
  return {
    who: `${devices.length} devices`,
    what: (
      <>
        Are likely affected by {elsewhereMany}:{" "}
        {devices.map((device, i) => (
          <Fragment key={device.id}>
            {i > 0 && (i === devices.length - 1 ? " and " : ", ")}
            <Device of={device} />
          </Fragment>
        ))}
      </>
    ),
  };
}
