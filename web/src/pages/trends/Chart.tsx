import type { PointerEvent } from "react";
import { Link } from "react-router";
import { visible } from "../../text/untrusted";
import { Untrusted } from "../../text/Untrusted";
import { searchPath } from "../search/query/build";
import { Bars } from "./Bars";
import type { Course, Line } from "./data/types";
import { inPart, partly, shortDay, unknown } from "./days";
import { summary, topOf } from "./plot";

interface Props {
  line: Line;
  /** The same value in the period to compare with. */
  before?: Line;
  course: Course;
  /** The first day that this was counted. */
  firstDay: string;
  /** Its search finds what there was in the whole period, and not on one day. */
  wholePeriod?: boolean;
  /** It's the only one, so it gets all the room. */
  alone?: boolean;
  /** The day that's pointed at, in this chart or another one, as its place in the period. */
  at?: number;
  onPoint(at: number | undefined): void;
}

/** How one value went, day by day. It has a scale of its own, because it's about its own course. */
export function Chart({ line, before, course: { period, compared, changes }, firstDay, wholePeriod = false, alone = false, at, onPoint }: Props) {
  const { days } = period;
  const latest = line.devices.findLastIndex((n) => n !== undefined);
  const shown = at ?? (latest < 0 ? undefined : latest);
  const value = shown === undefined ? undefined : line.devices[shown];
  const earlier = shown === undefined ? undefined : before?.devices[shown];

  function follow(event: PointerEvent<HTMLDivElement>) {
    const { left, width } = event.currentTarget.getBoundingClientRect();
    if (width === 0) return;
    onPoint(Math.min(days.length - 1, Math.max(0, Math.floor(((event.clientX - left) / width) * days.length))));
  }

  return (
    <figure className="trend" aria-label={`${visible(line.label)}: ${summary(line, days, before)}`}>
      <figcaption>
        <span className="trend__name">{line.query && !wholePeriod ? <Link to={searchPath(line.query)}><Untrusted text={line.label} /></Link> : <Untrusted text={line.label} />}</span>
        <span className="trend__number loud num">{value === undefined ? "–" : value.toLocaleString("en")}</span>
        <span className="trend__when">
          {shown === undefined ? "Not counted yet" : value === undefined ? `${shortDay(days[shown]!.day)}: ${unknown(days[shown]!, firstDay).toLowerCase()}` : `${shortDay(days[shown]!.day)}${inPart(days[shown]!) ? `, ${partly(days[shown]!.day)}` : ""}`}
          {earlier !== undefined && `, and ${earlier.toLocaleString("en")} before${compared?.days[shown!] && inPart(compared.days[shown!]!) ? ", counted in part" : ""}`}
        </span>
        {wholePeriod && line.query && (
          <Link className="trend__all" to={searchPath(line.query)}>
            Find those of all {days.length} days <span className="visually-hidden">: {visible(line.label)}</span>
          </Link>
        )}
      </figcaption>
      <div className="trend__plot" aria-hidden="true">
        <span className="trend__top">{topOf(line, before).toLocaleString("en")}</span>
        <div onPointerMove={follow} onPointerDown={follow} onPointerLeave={() => onPoint(undefined)}>
          <Bars line={line} days={days} before={before} at={at} height={alone ? 240 : 96} changes={changes.map((c) => c.day)} />
        </div>
        <span className="trend__days">
          <span>{days[0] && shortDay(days[0].day)}</span>
          <span>{days.at(-1) && shortDay(days.at(-1)!.day)}</span>
        </span>
      </div>
    </figure>
  );
}
