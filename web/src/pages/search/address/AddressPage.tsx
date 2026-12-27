import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { useId, useState, type FormEvent, type ReactNode } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import { dayWords, momentWords } from "../../../parts/dates";
import { useOpeningRow } from "../../../parts/OpeningRow";
import { Table } from "../../../parts/Table";
import { called, capital, duration, list } from "../../../parts/words";
import { ErrorNotice } from "../../../shell/Notice";
import { TopBar } from "../../../shell/TopBar";
import { useTitle } from "../../../shell/useTitle";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { endings, type Holder, type Holders, type Unwatched } from "../data/address";
import { useSearchApi } from "../data/context";
import type { Named } from "../data/types";
import { Name } from "../device/Name";
import { Ago } from "../parts/Ago";
import { notItself } from "../parts/presence";
import { QueryBar } from "../query/QueryBar";
import { Around } from "./Around";
import { forField, timeIn } from "./when";
import "../../../parts/form.css";
import "../device/device.css";
import "./address.css";

/** Who has an address, who had it before, and who had it at some time, such as one in a firewall's log. */
export default function AddressPage() {
  const { ip = "" } = useParams();
  const [params] = useSearchParams();
  const asked = new Date(params.get("at") ?? "");
  const at = Number.isNaN(asked.getTime()) ? undefined : asked;
  const api = useSearchApi();
  useTitle(`Who had ${ip}`);
  const { data, error, refetch, fetchNextPage, hasNextPage, isFetchingNextPage } = useInfiniteQuery({
    queryKey: ["holders", ip],
    queryFn: ({ pageParam, signal }) => api.holders(ip, { cursor: pageParam }, signal),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: ({ next }) => next,
  });
  const holders = data?.pages.flatMap((p) => p.holders) ?? [];
  const rivals = data?.pages[0]?.alsoUsing ?? [];
  const then = useQuery({ queryKey: ["holders", ip, "at", at?.getTime()], queryFn: ({ signal }) => api.holders(ip, { at }, signal), enabled: at !== undefined, retry: false });
  return (
    <>
      <TopBar>
        <QueryBar />
      </TopBar>
      <div className="device__head">
        <Name name={ip} />
        {holders.length > 0 && <Now holders={holders} rivals={rivals} />}
      </div>
      {error && !data ? (
        <ErrorNotice error={error} onRetry={() => void refetch()} />
      ) : !data ? (
        <p role="status">Looking for who had it…</p>
      ) : (
        <>
          <When at={at} />
          <div aria-live="polite">
            {then.error ? <ErrorNotice error={then.error} onRetry={() => void then.refetch()} /> : at && then.data && <Answers at={at} said={then.data} />}
          </div>
          {holders.length === 0 ? (
            <p className="held__nobody">Nobody was ever seen with this address.</p>
          ) : (
            <Everybody holders={holders} rivals={rivals} at={at} then={then.data} />
          )}
          {hasNextPage && (
            <button className="word held__more" type="button" disabled={isFetchingNextPage} onClick={() => void fetchNextPage()}>
              {isFetchingNextPage ? "Loading…" : "Show who had it before that"}
            </button>
          )}
        </>
      )}
    </>
  );
}

const DeviceLink = ({ device }: { device: Named }) => (
  <Link to={`/device/${encodeURIComponent(device.id)}`}>
    <Untrusted text={called(device)} />
  </Link>
);

/** What's special about who has it now. Who that is stands in the table. */
function Now({ holders, rivals }: { holders: Holder[]; rivals: Holder[] }) {
  const now = holders.filter((h) => !h.to);
  const spaces = [...new Map(now.map((h) => [h.space.id, h.space])).values()];
  if (now.length === 0) return <p className="device__now">Nobody is known to have it now</p>;
  const several = spaces.flatMap((space) => {
    const all = [...now, ...rivals].filter((h) => h.space.id === space.id);
    return all.length > 1 || all.some((h) => h.contested) ? [{ space, unknown: all.length === 1 }] : [];
  });
  return (
    <div className="device__now">
      {spaces.length > 1 && <p>In use in {spaces.length.toLocaleString("en")} address spaces</p>}
      {several.map(({ space, unknown }) => (
        <p key={space.id} className="held__several">
          In use by more than one device
          {spaces.length > 1 && <> in <Untrusted text={called(space, "address space")} /></>}
          {unknown && ", one of them unknown"}
        </p>
      ))}
    </div>
  );
}

const zoneName = () => new Intl.DateTimeFormat("en", { timeZoneName: "short" }).formatToParts(new Date()).find((p) => p.type === "timeZoneName")?.value ?? "";

/** Asks who had it at some time. */
function When({ at }: { at?: Date }) {
  const id = useId();
  const [, setParams] = useSearchParams();
  const [utc, setUtc] = useState(false);
  const [mistake, setMistake] = useState<string>();

  function ask(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const when = timeIn(String(new FormData(event.currentTarget).get("at")), utc);
    if (!when) return setMistake("That isn't a time. Write it like 2026-12-23 14:05:12.");
    if (when.getTime() > Date.now()) return setMistake(`That's ${momentWords(when)}, which is still to come. Is the log in another time zone?`);
    setMistake(undefined);
    setParams({ at: when.toISOString() });
  }

  return (
    <section className="held__when" aria-labelledby={`${id}-ask`}>
      <h2 id={`${id}-ask`}>Who had it at a certain time?</h2>
      <form onSubmit={ask} noValidate>
        <label className="field">
          <span>The time, or a line from a log</span>
          <input
            key={at?.getTime()} className="input mono" name="at" autoComplete="off" spellCheck={false} defaultValue={at && forField(at, utc)} aria-describedby={mistake ? `${id}-mistake` : undefined} aria-invalid={mistake ? true : undefined}
          />
        </label>
        <label className="field">
          <span>If it doesn't say the time zone</span>
          <select className="input" value={utc ? "utc" : "here"} onChange={(e) => setUtc(e.target.value === "utc")}>
            <option value="here">It's my time, {zoneName()}</option>
            <option value="utc">It's UTC</option>
          </select>
        </label>
        <button className="button" type="submit">Find out</button>
        {mistake && <p id={`${id}-mistake`} className="held__mistake" role="alert">{mistake}</p>}
      </form>
    </section>
  );
}

const exact = new Intl.DateTimeFormat("en", { month: "long", day: "numeric", year: "numeric", hour: "numeric", minute: "2-digit", second: "2-digit" });
const inUtc = new Intl.DateTimeFormat("en", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23", timeZone: "UTC" });

/** So many doubtful answers are shown at once. */
const mostDoubts = 3;

/** One of them had it, somebody was looking, and nobody else used it. */
const isSure = (holders: Holder[], others: Holder[]) => holders.length === 1 && holders[0]!.certain && !others.some((o) => o.ended === "contested");

/**
 * Whoever surely had it is marked in the table, and that's all there is to say. Where there's a doubt, this says which. Address spaces
 * are different networks, so each has an answer of its own.
 */
function Answers({ at, said: { holders, others = [], unwatched = [], forgotten = false } }: { at: Date; said: Holders }) {
  const [all, setAll] = useState(false);
  const spaces = [...new Map([...holders, ...others, ...unwatched].map(({ space }) => [space.id, space])).values()];
  const of = <T extends { space: Named }>(some: T[], space: Named) => some.filter((x) => x.space.id === space.id);
  const known = spaces.filter((space) => of(holders, space).length > 0);
  const sure = known.filter((space) => isSure(of(holders, space), of(others, space)));
  // Where nobody had it doesn't matter as long as somebody had it elsewhere.
  const doubtful = known.length > 0 ? known.filter((space) => !sure.includes(space)) : spaces;
  const shown = all ? doubtful : doubtful.slice(0, mostDoubts);
  return (
    <div className="held__then">
      <p className="quiet">
        <time dateTime={at.toISOString()}>On {exact.format(at)}</time>, which is {inUtc.format(at)} UTC
      </p>
      {sure.length > 0 && <p className="visually-hidden">{list(sure.map((space) => visible(called(of(holders, space)[0]!.device))))} had it.</p>}
      {spaces.length === 0 && (
        <>
          <p className="held__answer">Nobody knows</p>
          <p>Nobody was seen with it then.</p>
        </>
      )}
      {shown.map((space) => (
        <Answer key={space.id} at={at} space={spaces.length > 1 ? space : undefined} holders={of(holders, space)} others={of(others, space)} unwatched={of(unwatched, space)[0]} forgotten={forgotten} />
      ))}
      {shown.length < doubtful.length && (
        <button className="word" type="button" onClick={() => setAll(true)}>
          Show {(doubtful.length - shown.length).toLocaleString("en")} more doubtful answers
        </button>
      )}
    </div>
  );
}

const apart = (a: Date, b: Date) => duration(Math.max(1, Math.abs(a.getTime() - b.getTime()) / 1000));
const sameMinute = (a: Date | undefined, b: Date) => a !== undefined && Math.abs(a.getTime() - b.getTime()) < 60_000;

/** When it was seen there, from what's still known of that. */
export function seen({ from, lastSeen, to, seenBefore, seenAfter }: Holder, at: Date): string {
  if (sameMinute(seenBefore, at) || sameMinute(seenAfter, at)) return "It was seen with the address in that very minute.";
  if (seenBefore && seenAfter) return `It was seen with the address ${apart(at, seenBefore)} before, and again ${apart(seenAfter, at)} after.`;
  if (seenBefore) return `It was seen with the address ${apart(at, seenBefore)} before${to ? ", and never again after that" : ", and not since"}.`;
  if (seenAfter) return `It was seen with the address ${apart(seenAfter, at)} after.`;
  if (lastSeen >= at) return `It was seen with the address from ${momentWords(from)} on, and last on ${momentWords(lastSeen)}.`;
  return `It was last seen with the address on ${momentWords(lastSeen)}, ${apart(at, lastSeen)} before.`;
}

/** The same in the few words that a table has room for. */
export function seenShort({ from, lastSeen, to, seenBefore, seenAfter }: Holder, at: Date): string {
  if (sameMinute(seenBefore, at) || sameMinute(seenAfter, at)) return "seen in that minute";
  if (seenBefore && seenAfter) return `seen ${apart(at, seenBefore)} before, ${apart(seenAfter, at)} after`;
  if (seenBefore) return `seen ${apart(at, seenBefore)} before, ${to ? "never again" : "not since"}`;
  if (seenAfter) return `seen ${apart(seenAfter, at)} after`;
  return lastSeen >= at && from <= at ? "had it" : `seen ${apart(at, lastSeen)} before`;
}

interface About {
  at: Date;
  space?: Named;
  holders: Holder[];
  others: Holder[];
  unwatched?: Unwatched;
  forgotten: boolean;
}

function Answer({ at, space, holders, others, unwatched, forgotten }: About) {
  const rivals = others.filter((o) => o.ended === "contested");
  const later = others.find((o) => o.ended !== "contested" && o.from > at);
  const earlier = others.find((o) => o.ended !== "contested" && o.to && o.to < at);
  const certain = holders.some((h) => h.certain);
  return (
    <div className="held__one-space">
      {space && <h3><Untrusted text={called(space, "address space")} /></h3>}
      <p className="held__answer">
        {holders.length === 0 && "Nobody knows"}
        {/* If two used it, one is as good as the other. */}
        {[...holders, ...(holders.length > 0 ? rivals : [])].map((h, i, all) => (
          <span key={`${h.device.id} ${h.from.getTime()}`}>
            {i > 0 && " or "}
            {!certain && all.length === 1 && "Probably "}
            <DeviceLink device={h.device} />
          </span>
        ))}
      </p>
      <Around at={at} holders={holders} others={others} unwatched={unwatched} />
      <ul className="held__why">
        {holders.length === 0 && <li>Nobody was seen with it then.</li>}
        {holders.map((h) => (
          <li key={h.from.getTime()}>
            {holders.length + rivals.length > 1 && <><DeviceLink device={h.device} />: </>}
            {seen(h, at)}
          </li>
        ))}
        {rivals.map((o) => (
          <li key={o.device.id}>
            <DeviceLink device={o.device} /> used the address too, {span(o.from, o.to)}.
          </li>
        ))}
        {unwatched && <li>{missed(unwatched)}</li>}
        {later && (
          <li>
            <DeviceLink device={later.device} /> was first seen with it {apart(later.from, at)} after.
          </li>
        )}
        {earlier && (
          <li>
            <DeviceLink device={earlier.device} /> was last seen with it {apart(at, earlier.lastSeen)} before.
          </li>
        )}
        {forgotten && <li>Whether an eye was looking then is only kept for three months.</li>}
      </ul>
    </div>
  );
}

/** From when to when something was, with the day once if it's the same. */
export const span = (from: Date, to: Date = new Date()): ReactNode => spanWords(from, to);

function spanWords(from: Date, to: Date): string {
  if (apart(from, to) === apart(from, from)) return `on ${momentWords(from)}`;
  const sameDay = from.toDateString() === to.toDateString();
  return `from ${momentWords(from)} to ${sameDay ? whenClock(to) : momentWords(to)}`;
}
const whenClock = (at: Date) => at.toLocaleTimeString("en", { hour: "numeric", minute: "2-digit" });

/** That no eye was looking, since when, until when, and which ones should have. */
export function missed({ from, to, eyes }: Unwatched): string {
  const time = from && to ? span(from, to) : from ? `since ${momentWords(from)}` : to ? `before ${momentWords(to)}` : "at that time";
  if (eyes.length === 0) return `No eye was meant to look at this address ${time}.`;
  return `No eye was looking at this address ${time}: ${visible(list(eyes.map((e) => called(e, "eye"))))} ${eyes.length > 1 ? "were" : "was"} offline, or lost what ${eyes.length > 1 ? "they" : "it"} saw.`;
}

const hadThen = ({ from, to }: Holder, at?: Date) => at === undefined || (from <= at && (!to || to >= at));
const keyOf = (h: Holder) => `${h.space.id} ${h.device.id} ${h.from.getTime()}`;

/** Everybody who had it, a line each. Whoever had it at the time that was asked for comes first, with a plate. */
function Everybody({ holders, rivals, at, then: said }: { holders: Holder[]; rivals: Holder[]; at?: Date; then?: Holders }) {
  const now = Date.now();
  const start = Math.min(...holders.map((h) => h.from.getTime()));
  const place = (t: number) => (100 * (Math.min(Math.max(t, start), now) - start)) / Math.max(1, now - start);
  // They can be from so long ago that they aren't in the list yet.
  const too = said?.others?.filter((o) => o.ended === "contested") ?? [];
  const then = [...(said?.holders ?? []), ...too];
  const spaces = new Set([...holders, ...then].map((h) => h.space.id)).size;
  const had = new Set(then.map(keyOf));
  // One that comes and goes has had it dozens of times, which is one line. The newest comes first.
  const others = [...Map.groupBy([...rivals, ...holders].filter((h) => !had.has(keyOf(h))), (h) => `${h.space.id} ${h.device.id}`).values()];
  const rows: [newest: Holder, ...before: Holder[]][] = [...then.map((h): [Holder] => [h]), ...others.map(([h, ...before]): [Holder, ...Holder[]] => [h!, ...before])];
  const over = rows.some(([h]) => h.ended && h.to);
  const often = rows.some(([, ...before]) => before.length > 0);
  const columns = ["Device", ...(at ? ["At that time"] : []), ...(spaces > 1 ? ["Address space"] : []), ...(often ? ["How often"] : []), "From", "Until", ...(over ? ["After that"] : []), "MAC address"];
  return (
    <section className="held" aria-labelledby="everybody">
      <h2 id="everybody">Everybody who had it</h2>
      {spaces === 1 && holders.length > 1 && (
        <div aria-hidden="true">
          <div className="held__band">
            {holders.map((h) => {
              const [left, right] = [place(h.from.getTime()), place(h.to?.getTime() ?? now)];
              return <i key={h.from.getTime()} className={hadThen(h, at) ? "held__part" : "held__part held__part--other"} style={{ left: `${left}%`, width: `${right - left}%` }} />;
            })}
            {at && at.getTime() >= start && <b style={{ left: `${place(at.getTime())}%` }} />}
          </div>
          <p className="days__ends quiet">
            <span>{dayWords(new Date(start))}</span>
            <span>Now</span>
          </p>
        </div>
      )}
      <div className={[over && "held__ends", at && "held__asked"].filter(Boolean).join(" ")}>
        <Table label="Everybody who had it" columns={columns}>
          {rows.map(([h, ...before], i) => (
            <Times key={`${keyOf(h)} ${rivals.includes(h)}`} all={[h, ...before]} columns={columns.length} current={i < then.length}>
              {(times) => (
                <>
                  <th scope="row">
                    <span className={i < then.length ? "held__plate" : undefined}>
                      <DeviceLink device={h.device} />
                    </span>
                    {!h.to && (h.contested || rivals.includes(h)) && <span className="flag">Used twice</span>}
                    {h.retired && <span className="quiet"> hidden</span>}
                  </th>
                  {at && <td>{too.includes(h) ? "Used it too" : i < then.length && (h.certain || too.length > 0 ? capital(seenShort(h, at)) : `Probably, ${seenShort(h, at)}`)}</td>}
                  {spaces > 1 && <td><Untrusted text={called(h.space, "address space")} /></td>}
                  {often && <td>{times}</td>}
                  <td className="held__when-exactly" data-label="From">{momentWords((before.at(-1) ?? h).from)}</td>
                  <td className="held__when-exactly" data-label="Until">{h.to ? momentWords(h.lastSeen) : <Still of={h} />}</td>
                  {over && <td data-label="After that">{h.to && h.ended && endings[h.ended]}</td>}
                  <td className="mono">{h.mac && visible(h.mac)}</td>
                </>
              )}
            </Times>
          ))}
        </Table>
      </div>
    </section>
  );
}

/** A line of the table, which opens to each time if there were several. */
function Times({ all, columns, current, children }: { all: Holder[]; columns: number; current: boolean; children(times: ReactNode): ReactNode }) {
  const { open, id, button, onRow } = useOpeningRow();
  const several = all.length > 1;
  return (
    <>
      <tr className={several ? (open ? "opening opening--open" : "opening") : undefined} aria-current={current ? "true" : undefined} onClick={several ? onRow : undefined}>
        {children(several && <button className="opening__name" {...button}>{all.length.toLocaleString("en")} times</button>)}
      </tr>
      {open && (
        <tr className="opened" id={id}>
          <td colSpan={columns}>
            <ol className="held__times">
              {all.map((h) => (
                <li key={h.from.getTime()}>{h.to ? capital(spanWords(h.from, h.lastSeen)) : `Since ${momentWords(h.from)}`}</li>
              ))}
            </ol>
          </td>
        </tr>
      )}
    </>
  );
}

/** Whoever still has it, and when it was last seen. If only the router says so, nobody has seen the device itself since. */
const Still = ({ of: { remembered, lastSeen } }: { of: Holder }) => (
  <>
    <strong>Now</strong>
    <span className="quiet">
      , {remembered ? <span title={notItself(remembered)}>says only the router, </span> : ""}seen <Ago date={remembered ?? lastSeen} />
    </span>
  </>
);
