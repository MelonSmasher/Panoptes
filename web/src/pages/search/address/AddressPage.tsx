import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { useId, useState, type FormEvent, type ReactNode } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import { dayWords, momentWords, whenWords } from "../../../parts/dates";
import { called, duration, list } from "../../../parts/words";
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
          <When ip={ip} at={at} />
          {holders.length === 0 ? (
            <p className="held__nobody">Panoptes has never seen anybody with this address.</p>
          ) : (
            <Everybody holders={holders} rivals={rivals} at={at} />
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

/** Who has it now, for those who only want to know that. If several use it, none of them is the one. */
function Now({ holders, rivals }: { holders: Holder[]; rivals: Holder[] }) {
  const now = holders.filter((h) => !h.to);
  const spaces = new Map(now.map((h) => [h.space.id, h.space]));
  if (now.length === 0) return <p className="device__now">Nobody is known to have it now</p>;
  return (
    <div className="device__now">
      {[...spaces.values()].map((space) => {
        const all = [...now, ...rivals].filter((h) => h.space.id === space.id);
        const contested = all.length > 1 || all.some((h) => h.contested);
        const where = spaces.size > 1 && <> in <Untrusted text={called(space, "address space")} /></>;
        if (!contested) {
          return (
            <p key={space.id}>
              It's the address of <DeviceLink device={all[0]!.device} />{where}
              {all[0]!.remembered ? <span className="quiet">Only the router still says so. {notItself(all[0]!.remembered)}</span> : <span className="quiet">Last seen with it <Ago date={all[0]!.lastSeen} /></span>}
            </p>
          );
        }
        return (
          <div key={space.id}>
            <p className="held__several">In use by more than one device{where}</p>
            {all.map((h) => (
              <p key={h.device.id}>
                <DeviceLink device={h.device} />, <span className="held__last quiet">last seen with it <Ago date={h.remembered ?? h.lastSeen} /></span>
              </p>
            ))}
            {all.length === 1 && <p className="quiet">Panoptes can't name the other one.</p>}
          </div>
        );
      })}
    </div>
  );
}

const zoneName = () => new Intl.DateTimeFormat("en", { timeZoneName: "short" }).formatToParts(new Date()).find((p) => p.type === "timeZoneName")?.value ?? "";

/** Asks who had it at some time, and says so. */
function When({ ip, at }: { ip: string; at?: Date }) {
  const api = useSearchApi();
  const id = useId();
  const [, setParams] = useSearchParams();
  const [utc, setUtc] = useState(false);
  const [mistake, setMistake] = useState<string>();
  const { data, error, refetch } = useQuery({ queryKey: ["holders", ip, "at", at?.getTime()], queryFn: ({ signal }) => api.holders(ip, { at }, signal), enabled: at !== undefined, retry: false });

  function ask(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const when = timeIn(String(new FormData(event.currentTarget).get("at")), utc);
    if (!when) return setMistake("Panoptes can't read that as a time. Write it like 2026-12-23 14:05:12, or paste the line from the log.");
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
      <div aria-live="polite">
        {error ? <ErrorNotice error={error} onRetry={() => void refetch()} /> : at && data && <Answers at={at} said={data} />}
      </div>
    </section>
  );
}

const exact = new Intl.DateTimeFormat("en", { month: "long", day: "numeric", year: "numeric", hour: "numeric", minute: "2-digit", second: "2-digit" });
const inUtc = new Intl.DateTimeFormat("en", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23", timeZone: "UTC" });

/** One answer for each address space that has something to say. They're different networks, so it isn't one or the other. */
function Answers({ at, said: { holders, others = [], unwatched = [], forgotten = false } }: { at: Date; said: Holders }) {
  const spaces = [...new Map([...holders, ...others, ...unwatched].map(({ space }) => [space.id, space])).values()];
  const of = <T extends { space: Named }>(all: T[], space: Named) => all.filter((x) => x.space.id === space.id);
  return (
    <>
      <p className="held__at quiet">
        <time dateTime={at.toISOString()}>On {exact.format(at)}</time>, which is {inUtc.format(at)} UTC
      </p>
      {spaces.length === 0 && (
        <>
          <p className="held__answer">Nobody knows</p>
          <p>Panoptes has never seen anybody with this address, neither before that time nor after it.</p>
        </>
      )}
      {spaces.map((space) => (
        <Answer key={space.id} at={at} space={spaces.length > 1 ? space : undefined} holders={of(holders, space)} others={of(others, space)} unwatched={of(unwatched, space)[0]} forgotten={forgotten} />
      ))}
    </>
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
  if (lastSeen >= at) return `It was seen with the address from ${momentWords(from)} on, and last on ${momentWords(lastSeen)}. When exactly in between isn't kept for longer than two weeks.`;
  return `It was last seen with the address on ${momentWords(lastSeen)}, ${apart(at, lastSeen)} before.`;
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
        {holders.length === 0 && <li>Nobody was seen with the address at that time.</li>}
        {holders.map((h) => (
          <li key={h.from.getTime()}>
            {holders.length + rivals.length > 1 && <><DeviceLink device={h.device} />: </>}
            {seen(h, at)}
            {h.mac && <> Its MAC address there was <span className="mono">{visible(h.mac)}</span>.</>}
          </li>
        ))}
        {rivals.map((o) => (
          <li key={o.device.id}>
            <DeviceLink device={o.device} /> used the address too, {span(o.from, o.to)}. Nobody can say which of them it was.
          </li>
        ))}
        {unwatched && <li>{missed(unwatched)} Nobody would have noticed another device there.</li>}
        {later && (
          <li>
            <DeviceLink device={later.device} /> was first seen with it {apart(later.from, at)} after{holders.length > 0 && ", so it could have been that one already"}.
          </li>
        )}
        {earlier && (
          <li>
            <DeviceLink device={earlier.device} /> was last seen with it {apart(at, earlier.lastSeen)} before.
          </li>
        )}
        {forgotten && <li>Whether an eye was looking then isn't known any more. That's kept for three months.</li>}
      </ul>
    </div>
  );
}

/** From when to when something was, with the day once if it's the same. */
export function span(from: Date, to: Date = new Date()): ReactNode {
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

/** Everybody who had it: one band for the time, and a line for each. Whoever had it at the time that was asked for stays black. */
function Everybody({ holders, rivals, at }: { holders: Holder[]; rivals: Holder[]; at?: Date }) {
  const now = Date.now();
  const start = Math.min(...holders.map((h) => h.from.getTime()));
  const place = (t: number) => (100 * (Math.min(Math.max(t, start), now) - start)) / Math.max(1, now - start);
  const spaces = new Set(holders.map((h) => h.space.id)).size;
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
      <ul className="held__list">
        {rivals.map((h) => (
          <li key={`${h.space.id} ${h.device.id} too`}>
            <strong><DeviceLink device={h.device} /></strong>
            <span>
              Uses it too, since {whenWords(h.from).replace(/^(at|on) /, "")}, last seen <Ago date={h.lastSeen} />
              {spaces > 1 && <>, in <Untrusted text={called(h.space, "address space")} /></>}
            </span>
            <span className="mono">{h.mac && visible(h.mac)}</span>
          </li>
        ))}
        {holders.map((h) => (
          <li key={`${h.space.id} ${h.device.id} ${h.from.getTime()}`} aria-current={at && hadThen(h, at) ? "true" : undefined}>
            <strong><DeviceLink device={h.device} /></strong>
            <span>
              {h.to ? <>Had it {span(h.from, h.lastSeen)}</> : <>Has it since {whenWords(h.from).replace(/^(at|on) /, "")}, last seen <Ago date={h.remembered ?? h.lastSeen} /></>}
              {spaces > 1 && <>, in <Untrusted text={called(h.space, "address space")} /></>}
              <span className="quiet">{[h.ended && endings[h.ended], h.contested && "another device uses it too", h.retired && "hidden by now"].filter(Boolean).map((w) => `, ${w}`)}</span>
            </span>
            <span className="mono">{h.mac && visible(h.mac)}</span>
          </li>
        ))}
      </ul>
    </section>
  );
}
