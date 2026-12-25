import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { mayEdit } from "../../auth/auth";
import { useSession } from "../../auth/SessionGate";
import { Checks, SelectField, TextField } from "../../parts/fields";
import { Form } from "../../parts/Form";
import { SearchBar } from "../../parts/SearchBar";
import { Entries, Entry, Part, Section, useDone } from "../../parts/Section";
import { Table } from "../../parts/Table";
import { usePhone } from "../../parts/usePhone";
import { Words } from "../../parts/Words";
import { called, duration, list } from "../../parts/words";
import { ErrorNotice, Notice } from "../../shell/Notice";
import { visible } from "../../text/untrusted";
import { Untrusted } from "../../text/Untrusted";
import { useSearchApi } from "../search/data/context";
import { filtersQuery, savedQuery, useFilterIndex } from "../search/data/queries";
import type { SavedSearch } from "../search/data/types";
import { searchPath } from "../search/query/build";
import { Highlighted } from "../search/query/Highlighted";
import { Loaded } from "../settings/parts";
import { Chart } from "./Chart";
import { compareQuery, courseQuery, trendsQuery, useTrendsApi, useTrendsChange } from "./data/source";
import type { Course, Day, Stretch, Trend } from "./data/types";
import { addDays, inPart, longDay, partly, today, unknown } from "./days";
import "../../parts/filterbar.css";
import "./trends.css";

/** How the numbers of devices went, day by day. */
export default function TrendsPage() {
  const edits = mayEdit(useSession().session);
  return (
    <div className="trends area">
      <SearchBar />
      <Section title="Trends" intro="How many devices there were each day. Days are in UTC." add={edits ? { name: "Track a search", panel: (close) => <Track close={close} /> } : undefined}>
        <Loaded query={trendsQuery(useTrendsApi())} what="the trends">
          {({ trends, keptDays }) =>
            trends.some((t) => t.firstDay) ? (
              <>
                <Courses trends={trends} keptDays={keptDays} />
                <Changes trends={trends} />
                <Tracked trends={trends.filter((t) => t.search)} />
              </>
            ) : (
              <>
                <Notice title="Nothing has been counted yet">
                  <p>Panoptes counts your devices every hour, from the first one on. Come back tomorrow for the first line.</p>
                </Notice>
                <Tracked trends={trends.filter((t) => t.search)} />
              </>
            )
          }
        </Loaded>
      </Section>
    </div>
  );
}

const lengths = [7, 30, 90, 365];
function Courses({ trends, keptDays }: { trends: Trend[]; keptDays: number }) {
  const [params, setParams] = useSearchParams();
  const trend = trends.find((t) => t.id === params.get("of")) ?? trends[0]!;
  const filter = trend.filters.find((f) => f === params.get("by")) ?? "";
  const length = lengths.find((n) => n === Number(params.get("days"))) ?? 30;
  const comparing = params.get("compare") === "1";
  const until = today();
  const period = { from: addDays(until, 1 - length), until };
  const compareWith = comparing ? { from: addDays(period.from, -length), until: addDays(period.from, -1) } : undefined;
  const { data: course, error, refetch, isPlaceholderData } = useQuery(courseQuery(useTrendsApi(), { trendId: trend.id, filter, period, compareWith }));
  const [at, setAt] = useState<number>();
  const firstDay = course ? startOf(course, trend.firstDay, filter) : trend.firstDay;
  const change = (next: Record<string, string>) => {
    setAt(undefined);
    setParams((was) => {
      const all = new URLSearchParams(was);
      for (const [key, value] of Object.entries(next)) value ? all.set(key, value) : all.delete(key);
      return all;
    }, { replace: true });
  };

  return (
    <>
      <div className="filterbar">
        <SelectField label="What" name="of" value={trend.id} onChange={(event) => change({ of: event.target.value, by: "" })}>
          {trends.map((t) => (
            <option key={t.id} value={t.id}>
              {visible(t.name)}
            </option>
          ))}
        </SelectField>
        {trend.filters.length > 0 && (
          <SelectField label="Broken down by" name="by" value={filter} onChange={(event) => change({ by: event.target.value })}>
            <option value="">Nothing</option>
            {trend.filters.map((f) => (
              <option key={f} value={f}>
                {f}
              </option>
            ))}
          </SelectField>
        )}
        <Words
          label="Over"
          value={String(length)}
          onChange={(days) => change({ days })}
          options={lengths.filter((n) => n <= keptDays || n === 7).map((n) => ({ value: String(n), name: n === 365 ? "A year" : `${n} days` }))}
        />
        <label className="filterbar__check">
          <input type="checkbox" checked={comparing} onChange={(event) => change({ compare: event.target.checked ? "1" : "" })} />
          Compare with the {length} days before
        </label>
      </div>
      <Broken trend={trend} />
      {error && !course ? (
        <ErrorNotice error={error} onRetry={() => void refetch()} />
      ) : !course ? (
        <p role="status">Loading the numbers…</p>
      ) : course.period.lines.length === 0 ? (
        <Notice title="There are no numbers for this">
          <p>
            {trend.firstDay
              ? "Either nobody counted in that time, or no device had any of these."
              : trend.problem
                ? "It was never counted, for the reason above."
                : "It's counted every hour, and hasn't been yet."}
          </p>
        </Notice>
      ) : (
        <div className={isPlaceholderData ? "trends__body trends__body--stale" : "trends__body"} aria-busy={isPlaceholderData}>
          <div className={course.period.lines.length === 1 ? "trends__charts trends__charts--one" : "trends__charts"}>
            {course.period.lines.map((line, i) => (
              <Chart
                key={line.value}
                line={line}
                before={course.compared?.lines[i]}
                course={course}
                firstDay={firstDay}
                wholePeriod={trend.id === "changes"}
                alone={course.period.lines.length === 1}
                at={at}
                onPoint={setAt}
              />
            ))}
          </div>
          <Notes course={course} trend={trend} filter={filter} firstDay={firstDay} />
          <Numbers course={course} trend={trend} firstDay={firstDay} />
        </div>
      )}
    </>
  );
}

/** Says why nobody counts a tracked search any more, and where to put that right. */
export function Broken({ trend: { problem } }: { trend: Trend }) {
  if (!problem) return null;
  return (
    <p className="entry__alarm">
      It isn't counted any more: <Untrusted text={problem.replace(/[.\s]+$/, "")} />. <Link to="/searches">See your saved searches</Link>
    </p>
  );
}

const mostOutages = 5;
const mostEyes = 3;
const mostParts = 5;

/** Which eyes were offline on a day, and each for how long. */
function outagesOf({ outages }: Day): string {
  const worst = outages.toSorted((a, b) => b.minutes - a.minutes);
  const named = worst.slice(0, mostEyes).map(({ eye, minutes }) => `${eye} for ${duration(minutes * 60)}`);
  return list(worst.length > mostEyes ? [...named, `${worst.length - mostEyes} more for less`] : named);
}

function Outages({ days }: { days: Day[] }) {
  return (
    <>
      {days.slice(-mostOutages).map((d, i) => (
        <span key={d.day}>
          {i > 0 && "; "}
          <Untrusted text={outagesOf(d)} /> on {longDay(d.day)}
        </span>
      ))}
      {days.length > mostOutages && `, and ${days.length - mostOutages} days before that`}
    </>
  );
}

/**
 * The first day that somebody counted this. A filter can have been added later than its search, and
 * the days before that aren't ones on which nobody was there to count.
 */
export function startOf({ period, compared }: Course, firstDay: string, filter: string): string {
  if (filter === "") return firstDay;
  const first = [...(compared?.days ?? []), ...period.days].find((d) => d.counted !== undefined)?.day;
  return first !== undefined && first > firstDay ? first : firstDay;
}

/** How many lines there are if there could be more. */
const mostLines = 10;
/** These count whoever was seen on a day. The others have words of their own. */
const seenSeries = new Set(["status", "site", "vendor", "product", "port", "type", "vulnerability", "certificate", "visitors"]);
/** Searches for these go by words, so one for "Example" finds "Example Labs" too. */
const byWords = new Set(["vendor", "product"]);

/** What to know about the lines before drawing conclusions from them. */
function Notes({ course: { period, compared, changes }, trend, filter, firstDay }: { course: Course; trend: Trend; filter: string; firstDay: string }) {
  const index = useFilterIndex();
  const offline = (days: Day[] = []) => days.filter((d) => d.outages.length > 0);
  const [outages, outagesBefore] = [offline(period.days), offline(compared?.days)];
  const unfinished = (days: Day[] = []) => days.filter((d) => inPart(d) && d.day < today());
  // Only this time has bars, and so hollow ones.
  const [parts, partsBefore] = [unfinished(period.days), unfinished(compared?.days)];
  const gaps = new Set([period, compared].flatMap((s) => (s ? s.lines.flatMap((l) => s.days.filter((_, i) => l.devices[i] === undefined)) : [])).map((d) => unknown(d, firstDay)));
  const phone = usePhone();
  const notes = (
    <ul className="trends__notes">
      <li>Each chart has a scale of its own, from 0 up.{period.lines.length === 1 ? "" : " Point at one to see that day in all of them."}</li>
      {trend.search ? (
        <li>
          Each number is what the search found when it ran for the last time that day, just after midnight UTC. Devices that had stopped matching by then aren't in it, even if
          they did earlier.
        </li>
      ) : (
        seenSeries.has(trend.id) && <li>A device counts for every day on which it was seen, however briefly.</li>
      )}
      {trend.id === "visitors" && <li>That's hardware addresses, and phones make up another one now and then. So it isn't how many people there were.</li>}
      {period.lines.length === mostLines && <li>These are the {mostLines} with the most devices in that time.</li>}
      {byWords.has(filter || trend.id) && <li>A search for a {filter || trend.id} goes by the words in its name, so it can find more devices than the number says.</li>}
      {compared && <li>The marks across the bars are the time before.</li>}
      {gaps.has("Not counted yet") && <li>This has been counted since {longDay(firstDay)}.</li>}
      {gaps.has("Nobody counted") && <li>A gap in every chart is a day on which nobody counted.</li>}
      {gaps.has("Not listed") && <li>A gap in one chart is a day on which it was among the small numbers, which aren't kept.</li>}
      {parts.length > 0 && (
        <li>
          {parts.length === 1 ? "A hollow bar is a day that wasn't" : "Hollow bars are days that weren't"} counted to the end, so there may have been more devices:{" "}
          {list(parts.slice(-mostParts).map((d) => longDay(d.day)))}
          {parts.length > mostParts && `, and ${parts.length - mostParts} before that`}.
        </li>
      )}
      {partsBefore.length > 0 && (
        <li>
          In the time before, {list(partsBefore.slice(-mostParts).map((d) => longDay(d.day)))} {partsBefore.length === 1 ? "wasn't" : "weren't"} counted to the end, so there may have been more devices then.
        </li>
      )}
      {outages.length > 0 && (
        <li>
          On the days with a mark below them an eye was offline, so fewer devices may have been seen: <Outages days={outages} />.
        </li>
      )}
      {outagesBefore.length > 0 && (
        <li>
          In the time before, an eye was offline too, so what looks like growth may not be any: <Outages days={outagesBefore} />.
        </li>
      )}
      {changes.map(({ day, query }) => (
        <li key={day}>
          The search was changed on {longDay(day)}, {period.days.some((d) => d.day === day) ? "where the upright line is" : "in the time before"}, so the numbers from before that
          are about something else. Since then it's{" "}
          <Highlighted query={query} filters={index} />
        </li>
      ))}
    </ul>
  );
  // On a phone they're longer than the charts.
  if (!phone) return notes;
  return (
    <details className="trends__fold">
      <summary>How to read the charts</summary>
      {notes}
    </details>
  );
}

function Numbers({ course: { period, compared }, trend, firstDay }: { course: Course; trend: Trend; firstDay: string }) {
  return (
    <details className="more">
      <summary>The numbers as a table</summary>
      <NumbersOf stretch={period} firstDay={firstDay} name={visible(trend.name)} />
      {compared && (
        <>
          <p>
            <strong>The time before</strong>
          </p>
          <NumbersOf stretch={compared} firstDay={firstDay} name={`${visible(trend.name)}, the time before`} />
        </>
      )}
    </details>
  );
}

function NumbersOf({ stretch: { days, lines }, firstDay, name }: { stretch: Stretch; firstDay: string; name: string }) {
  return (
    <div className="trends__table" tabIndex={0} role="group" aria-label={`The numbers: ${name}`}>
      <table className="table" aria-label={name}>
        <thead>
          <tr>
            <th scope="col">Day</th>
            {lines.map((line) => (
              <th key={line.value} scope="col">
                <Untrusted text={line.label} />
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {days
            .map((d, i) => (
              <tr key={d.day}>
                <th scope="row">
                  {longDay(d.day)}
                  {inPart(d) && <span className="entry__aside">, {partly(d.day)}</span>}
                </th>
                {lines.map((line) => (
                  <td key={line.value}>{line.devices[i]?.toLocaleString("en") ?? unknown(d, firstDay)}</td>
                ))}
              </tr>
            ))
            .reverse()}
        </tbody>
      </table>
    </div>
  );
}

/** What's different between two days. */
function Changes({ trends }: { trends: Trend[] }) {
  const last = today();
  const [from, setFrom] = useState(addDays(last, -7));
  const [until, setUntil] = useState(addDays(last, -1));
  const right = from !== "" && until !== "" && from < until;
  const { data, error, refetch } = useQuery({ ...compareQuery(useTrendsApi(), from, until), enabled: right });
  const nameOf = (id: string, filter: string) => `${called(trends.find((t) => t.id === id) ?? {}, "search")}${filter ? `, by ${filter}` : ""}`;
  return (
    <Part title="What changed">
      <div className="filterbar">
        <TextField label="From the end of" name="from" type="date" value={from} max={addDays(last, -1)} onChange={(event) => setFrom(event.target.value)} />
        <TextField label="To the end of" name="until" type="date" value={until} max={last} onChange={(event) => setUntil(event.target.value)} />
      </div>
      {!right ? (
        <p className="entry__alarm" role="alert">
          The first day has to be before the second one.
        </p>
      ) : error && !data ? (
        <ErrorNotice error={error} onRetry={() => void refetch()} />
      ) : !data ? (
        <p role="status">Comparing the days…</p>
      ) : (
        <>
          <p>
            Devices that were {data.newQuery ? <Link to={searchPath(data.newQuery)}>seen for the first time</Link> : "seen for the first time"} since, and those that{" "}
            {data.goneQuery ? <Link to={searchPath(data.goneQuery)}>haven't been seen again</Link> : "haven't been seen again"}.
          </p>
          {(!data.from?.counted || !data.until?.counted) && <p>Nobody counted on one of these days, so there's nothing to compare.</p>}
          {[data.from, data.until].map(
            (d) =>
              d &&
              inPart(d) && (
                <p key={d.day} className="entry__alarm">
                  {d.day < today() ? `${longDay(d.day)} wasn't counted to its end, so there may have been more devices than it says.` : "Today isn't over, so its numbers can still grow."}
                </p>
              ),
          )}
          {[data.from, data.until].some((d) => d?.outages.length) && <p className="entry__alarm">An eye was offline on one of these days, so a smaller number may only mean that nobody looked.</p>}
          {data.differences.length > 0 ? (
            <Table label="What changed" columns={["What", "Before", "After", "Difference"]}>
              {data.differences.map((d) => (
                <tr key={`${d.trendId} ${d.filter} ${d.value}`}>
                  <th scope="row">
                    {d.query ? (
                      <Link to={searchPath(d.query)}>
                        <Untrusted text={d.label} />
                      </Link>
                    ) : (
                      <Untrusted text={d.label} />
                    )}{" "}
                    <span className="entry__aside">
                      <Untrusted text={nameOf(d.trendId, d.filter)} />
                    </span>
                  </th>
                  <td data-label="Before">{d.before.toLocaleString("en")}</td>
                  <td data-label="After">{d.after.toLocaleString("en")}</td>
                  <td>
                    {difference(d.after - d.before)}
                    {d.newQuery && (
                      <>
                        {" "}
                        <Link to={searchPath(d.newQuery)}>
                          See the new ones <span className="visually-hidden">of {visible(d.label)}</span>
                        </Link>
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </Table>
          ) : (
            data.from?.counted && data.until?.counted && <p>All of the numbers are the same.</p>
          )}
          {data.more && <p className="entry__aside">There are more, smaller differences.</p>}
          {data.differences.some((d) => byWords.has(d.filter || d.trendId)) && (
            <p className="entry__aside">Searches for vendors and products go by the words in their names, so they can find more devices than the numbers say.</p>
          )}
        </>
      )}
    </Part>
  );
}

const signed = new Intl.NumberFormat("en", { signDisplay: "exceptZero" });
/** With a real minus sign, which is as wide as the plus. */
const difference = (n: number) => signed.format(n).replace("-", "\u2212");

const mostFilters = 5;
/** What most people want to know about their devices. The rest is one click further away. */
const common = ["site", "vendor", "port", "product", "tag", "os", "vlan"];

/** Asks which saved search to count from now on, or what else to count about one that is. */
function Track({ close }: { close: () => void }) {
  return (
    <Loaded query={trendsQuery(useTrendsApi())} what="the tracked searches">
      {({ trends }) => (
        <Loaded query={savedQuery(useSearchApi())} what="the saved searches">
          {(saved) => {
            const mine = saved.filter((s) => s.editable);
            return mine.length > 0 ? (
              <TrackForm searches={mine} tracked={new Map(trends.flatMap((t) => (t.search ? [[t.search.id, t]] : [])))} close={close} />
            ) : (
              <p>
                There's no saved search that you may change. Search for something first, and save it. <Link to="/searches">Saved searches</Link>
              </p>
            );
          }}
        </Loaded>
      )}
    </Loaded>
  );
}

function TrackForm({ searches, tracked, close }: { searches: SavedSearch[]; tracked: Map<string, Trend>; close: () => void }) {
  const track = useTrendsChange((api, id: string, filters: string[], remove: string[]) => api.track(id, filters, remove));
  const done = useDone();
  const { data: filters = [] } = useQuery(filtersQuery(useSearchApi()));
  const [search, setSearch] = useState((searches.find((s) => !tracked.has(s.id)) ?? searches[0]!).id);
  const now = tracked.get(search);
  const [chosen, setChosen] = useState(now?.filters ?? []);
  // Whatever has values to count. Every moment is another one, so times don't.
  const countable = [...new Set([...filters.filter((f) => f.facet && f.type !== "time").map((f) => f.name), ...(now?.filters ?? [])])];
  const [usual, others] = [countable.filter((name) => common.includes(name)), countable.filter((name) => !common.includes(name)).toSorted()];
  const choices = { value: chosen, onChange: setChosen };
  const lost = now?.filters.filter((f) => !chosen.includes(f)) ?? [];
  return (
    <Form
      action={lost.length > 0 ? "Save, and delete those numbers" : now ? "Save" : "Track it"}
      busyAction={now ? "Saving…" : "Starting…"}
      danger={lost.length > 0}
      disabled={chosen.length > mostFilters}
      onCancel={close}
      submit={async () => {
        await track(search, chosen, lost);
        done(lost.length > 0 ? `Saved, and the numbers by ${list(lost)} are deleted.` : now ? "Saved. What's new is counted from today on." : "It's counted from today on. The first line shows up tomorrow.");
        close();
      }}
    >
      <SelectField
        label="Search"
        name="search"
        value={search}
        onChange={(event) => {
          setSearch(event.target.value);
          setChosen(tracked.get(event.target.value)?.filters ?? []);
        }}
        hint={now ? (now.firstDay ? `It has been counted since ${longDay(now.firstDay)}.` : "It's tracked already.") : "There are no numbers for the time before today."}
      >
        {searches.map((s) => (
          <option key={s.id} value={s.id}>
            {visible(s.settings.name)}
            {tracked.has(s.id) && ", tracked already"}
          </option>
        ))}
      </SelectField>
      <Checks label="Break it down by" name="filters" {...choices} options={usual.map((name) => ({ value: name, label: name }))} hint={`Up to ${mostFilters}. Nothing is fine too.`} />
      {others.length > 0 && (
        <details className="more" open={now?.filters.some((f) => others.includes(f))}>
          <summary>More to break it down by</summary>
          <Checks label="Other filters" name="filters" {...choices} options={others.map((name) => ({ value: name, label: name }))} />
        </details>
      )}
      {lost.length > 0 && (
        <p className="entry__alarm" role="status">
          The numbers by {list(lost)} so far are deleted, and nobody can work them out again.
        </p>
      )}
    </Form>
  );
}

function Tracked({ trends }: { trends: Trend[] }) {
  const edits = mayEdit(useSession().session);
  if (trends.length === 0) return null;
  return (
    <Part title="Tracked searches">
      <Entries>
        {trends.map((trend) => (
          <Entry key={trend.id} name={trend.name} actions={edits ? [{ name: "Stop tracking", panel: (close) => <Untrack trend={trend} close={close} /> }] : []}>
            <p>
              {trend.firstDay ? `Counted since ${longDay(trend.firstDay)}` : "Not counted yet"}
              {trend.filters.length > 0 && `, by ${new Intl.ListFormat("en").format(trend.filters)}`}
            </p>
            <Broken trend={trend} />
          </Entry>
        ))}
      </Entries>
    </Part>
  );
}

function Untrack({ trend, close }: { trend: Trend; close: () => void }) {
  const untrack = useTrendsChange((api, id: string) => api.untrack(id));
  const done = useDone();
  return (
    <Form
      action="Stop tracking it"
      busyAction="Stopping…"
      danger
      onCancel={close}
      submit={async () => {
        await untrack(trend.search!.id);
        done(`${trend.name} isn't tracked any more.`);
        close();
      }}
    >
      <p>Its numbers are deleted, and nobody can work them out again. The saved search stays.</p>
    </Form>
  );
}
