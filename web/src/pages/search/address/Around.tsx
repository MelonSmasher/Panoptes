import type { ReactNode } from "react";
import { momentWords } from "../../../parts/dates";
import { called } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import type { Holder, Unwatched } from "../data/address";
import type { Named } from "../data/types";

const minute = 60_000;

/** Seen all along, or not seen in between. */
export interface Stretch {
  from: number;
  to: number;
  seen: boolean;
}

/** What's known of a device at the address, from the first to the last time. A gap of a quarter of an hour is worth showing. */
export function stretches({ from, lastSeen, to, seenBefore, seenAfter }: Holder, now: number): Stretch[] {
  const [first, last, end] = [from.getTime(), lastSeen.getTime(), to?.getTime() ?? now];
  const [before, after] = [seenBefore?.getTime(), seenAfter?.getTime()];
  const gap = before !== undefined && after !== undefined && after - before > 15 * minute;
  return [
    ...(gap ? [{ from: first, to: before, seen: true }, { from: before, to: after, seen: false }, { from: after, to: last, seen: true }] : [{ from: first, to: last, seen: true }]),
    ...(end - last > 15 * minute ? [{ from: last, to: end, seen: false }] : []),
  ].filter((s) => s.to >= s.from);
}

/** How far to look before and after the time: a bit farther than what matters is away, and an hour at least. */
export const reach = (at: number, times: (Date | undefined)[]): number => 1.3 * Math.max(60 * minute / 1.3, ...times.flatMap((t) => (t ? [Math.abs(t.getTime() - at)] : [])));

/** What to look for around the time: when somebody was seen there last and next. When all of it began can be years ago. */
const nearby = ({ from, lastSeen, to, seenBefore, seenAfter, ended }: Holder, at: Date) =>
  ended === "contested" ? [] : from > at ? [from] : [seenBefore, seenAfter, ...(lastSeen < at ? [lastSeen, to && to > at ? to : undefined] : [])];

/**
 * The hours around a time, with a line for everybody who may have had the address then. Solid while it was seen there,
 * and hollow while it wasn't, though nobody else was. The words below say the same, so it's hidden from those who listen.
 */
export function Around({ at, holders, others, unwatched }: { at: Date; holders: Holder[]; others: Holder[]; unwatched?: Unwatched }) {
  const now = Date.now();
  const t = at.getTime();
  const wide = reach(t, [...[...holders, ...others].flatMap((h) => nearby(h, at)), unwatched?.from, unwatched?.to]);
  const [start, end] = [t - wide, Math.min(now, t + wide)];
  const place = (x: number) => (100 * (Math.min(Math.max(x, start), end) - start)) / (end - start);
  const bar = ({ from, to }: { from: number; to: number }, name: string) =>
    to >= start && from <= end && <i key={`${from} ${name}`} className={`around__${name}`} style={{ left: `${place(from)}%`, width: `${place(to) - place(from)}%` }} />;
  const line = (name: ReactNode, key: string, bars: ReactNode) => (
    <div key={key} className="around__line">
      <span>{name}</span>
      <div>{bars}</div>
    </div>
  );
  const device = (h: Holder & { device: Named }) => line(<Untrusted text={called(h.device)} />, `${h.device.id} ${h.from.getTime()}`, stretches(h, now).map((s) => bar(s, s.seen ? "seen" : "quiet")));
  if (holders.length + others.length === 0) return null;
  return (
    <div className="around" aria-hidden="true">
      <div className="around__lines">
        {[...holders, ...others].map(device)}
        {unwatched && line("An eye was looking", "eyes", [
          bar({ from: start, to: unwatched.from?.getTime() ?? start }, "looking"), bar({ from: unwatched.to?.getTime() ?? end, to: end }, "looking"),
        ])}
        <div className="around__at"><b style={{ left: `${place(t)}%` }} /></div>
      </div>
      <p className="around__ends quiet">
        <span>{momentWords(new Date(start))}</span>
        <span>{end === now ? "Now" : momentWords(new Date(end))}</span>
      </p>
    </div>
  );
}
