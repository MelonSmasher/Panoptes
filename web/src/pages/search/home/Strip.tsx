import { useQuery } from "@tanstack/react-query";
import { useMemo, useRef, useState, type CSSProperties, type KeyboardEvent, type PointerEvent } from "react";
import { Link, useNavigate } from "react-router";
import { useSession } from "../../../auth/SessionGate";
import { usePhone } from "../../../parts/usePhone";
import { useSettled } from "../../../parts/useSettled";
import { useWidth } from "../../../parts/useWidth";
import { counted } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { useSearchApi } from "../data/context";
import { partOf, type RangeOccupancy } from "../data/occupancy";
import { holderQuery } from "../data/queries";
import { searchPath, termFor } from "../query/build";
import { AddressBars } from "./AddressBars";
import { clearOf, heightOf, inWords, labels, look, nameHeight, nearest, step, wasUsed, widthOf } from "./bars";

/** How tall the bars are in strips.css, in pixels. */
const tallest = 56;
/** How many addresses a finger opens at once. */
const windowSize = 16;

/**
 * A range, with a bar for each of its addresses. It's one target: the pointer, a finger and the
 * arrow keys go from device to device, and a line says which one it is. A finger opens sixteen of them,
 * because one is too narrow for it. Where the page is narrow, so does anything else: there's no room for a line.
 */
export function Strip({ range }: { range: RangeOccupancy }) {
  const navigate = useNavigate();
  const [bars, width] = useWidth<HTMLDivElement>(1020);
  const [at, setAt] = useState<number>();
  const phone = usePhone();
  // A click doesn't say everywhere what it was made with. Safari's are only from a mouse.
  const finger = useRef(false);
  const [near, setNear] = useState(false);
  const { parts } = range;
  const names = useMemo(() => labels(range, width), [range, width]);
  const holder = useHolder(range, at);
  const first = nearest(parts, 0);
  const go = (part: number) => void navigate(pathTo(range, part, holder?.id));

  function follow(event: PointerEvent<HTMLDivElement>) {
    const { left, width: wide } = bars.current!.getBoundingClientRect();
    return nearest(parts, Math.max(0, Math.min(parts.length - 1, Math.floor(((event.clientX - left) / wide) * parts.length))));
  }

  function onKeyDown(event: KeyboardEvent) {
    if (first === undefined) return;
    const now = at ?? first;
    const next = { ArrowRight: () => (at === undefined ? first : step(parts, now, 1)), ArrowLeft: () => step(parts, now, -1), Home: () => first, End: () => nearest(parts, parts.length - 1)! }[event.key];
    if (next) {
      setAt(next());
      setNear(phone);
    } else if (event.key === "Enter" && at !== undefined) go(at);
    else if (event.key === "Escape") {
      setAt(undefined);
      setNear(false);
    } else return;
    event.preventDefault();
  }

  const shown = at === undefined ? names : [];
  // Names only take room where they stand over a tall bar.
  const above = Math.max(0, ...names.map((l) => l.bottom + nameHeight - tallest));
  return (
    <>
      <div
        className="strip"
        style={{ "--above": `${above}px` } as CSSProperties}
        role="slider"
        tabIndex={0}
        aria-label={`${visible(range.site.name)}, ${range.cidr}: ${inWords(range)}`}
        aria-valuemin={0}
        aria-valuemax={parts.length - 1}
        aria-valuenow={at ?? first ?? 0}
        aria-valuetext={at === undefined ? inWords(range) : say(range, at, holder?.name)}
        onKeyDown={onKeyDown}
        onBlur={() => !near && setAt(undefined)}
        onPointerDown={(event) => (finger.current = event.pointerType === "touch")}
        onPointerMove={(event) => event.pointerType !== "touch" && !phone && setAt(follow(event))}
        onPointerLeave={(event) => event.pointerType !== "touch" && !near && setAt(undefined)}
        onClick={(event) => {
          const part = follow(event as unknown as PointerEvent<HTMLDivElement>);
          if (part === undefined) return;
          if (!finger.current && !phone) return go(part);
          setNear(true);
          setAt(part);
        }}
      >
        {shown.map(({ text, from, left, bottom }) => (
          <span key={from} className="strip__name" style={{ left, bottom }}>
            {visible(text)}
          </span>
        ))}
        {shown.map(({ from, to }) => to > from && <span key={from} className="strip__bracket" style={{ bottom: Math.max(...parts.slice(from, to + 1).map((part) => heightOf(range, part))) + 2, left: ((from - 0.2) * width) / parts.length, width: ((to - from + 1.4) * width) / parts.length }} />)}
        {at !== undefined && !near && <Readout text={say(range, at, holder?.name)} range={range} at={at} width={width} />}
        <div ref={bars} className="bars" aria-hidden="true">
          <AddressBars range={range} width={width} at={at} />
        </div>
        {near && at !== undefined && <span className="strip__window" style={{ left: `${(100 * windowOf(at)) / parts.length}%`, width: `${(100 * windowSize) / parts.length}%` }} />}
      </div>
      {near && at !== undefined && <Window range={range} at={at} onChoose={setAt} name={holder?.name} to={pathTo(range, at, holder?.id)} />}
    </>
  );
}

const windowOf = (at: number) => Math.floor(at / windowSize) * windowSize;

/** Straight to the device if it's known which one it is, and otherwise to a search for what's there. */
function pathTo(range: RangeOccupancy, at: number, id?: string): string {
  if (id) return `/device/${encodeURIComponent(id)}`;
  const place = partOf(range, at);
  return searchPath(`${termFor(range.partPrefix === 32 ? "ip" : "net", place)} ${termFor("aspace", range.space.name)}`);
}

/** Who has an address. Marks have their names already, and for the others, somebody has to stop there. */
function useHolder(range: RangeOccupancy, at?: number): { id: string; name: string } | undefined {
  const { searchOff } = useSession().session;
  const settled = useSettled(at, 120);
  const mark = at === undefined ? undefined : range.marks.find((m) => m.part === at);
  const wanted = !searchOff && at !== undefined && settled === at && !mark && range.partPrefix === 32;
  const { data } = useQuery({ ...holderQuery(useSearchApi(), wanted ? partOf(range, at) : "", range.space.name), enabled: wanted });
  return mark?.device ?? (wanted ? (data ?? undefined) : undefined);
}

function say(range: RangeOccupancy, at: number, name?: string): string {
  const part = range.parts[at]!;
  const place = partOf(range, at);
  const who = name ? `${visible(name)}, ${place}` : place;
  // Without anybody looking, it's only how things were.
  const [had, then, wrong] = range.notWatched ? ["had ", " when somebody last looked", "something was wrong"] : ["", "", "something's wrong"];
  if (range.partPrefix < 32) return `${place}, ${part.inUse.toLocaleString("en")} in use${then}`;
  const gone = look(part) === "gone";
  const state = part.wrong > 0 ? `, ${wrong}` : part.isNew > 0 ? ", new in 24 hours" : gone ? ", not seen lately" : "";
  return `${who}${gone ? "" : `, ${had}${counted(part.openPorts, "port")} open`}${state}${gone ? "" : then}`;
}

function Readout({ text, range, at, width }: { text: string; range: RangeOccupancy; at: number; width: number }) {
  const wide = widthOf(text);
  const left = Math.max(0, Math.min(((at + 0.5) * width) / range.parts.length - wide / 2, width - wide));
  return (
    <span className="strip__readout" style={{ left, bottom: clearOf(range, left, wide, width) }}>
      {text}
    </span>
  );
}

/** Sixteen addresses, large enough for a finger, and what's at the one that was chosen. */
function Window({ range, at, onChoose, name, to }: { range: RangeOccupancy; at: number; onChoose(at: number): void; name?: string; to: string }) {
  const from = windowOf(at);
  const some = range.parts.slice(from, from + windowSize);
  return (
    <div className="window">
      <div
        className="window__bars"
        aria-hidden="true"
        onClick={(event) => {
          const { left, width } = event.currentTarget.getBoundingClientRect();
          const near = nearest(some, Math.floor(((event.clientX - left) / width) * some.length));
          if (near !== undefined) onChoose(from + near);
        }}
      >
        {some.map((part, i) => (
          <i key={i} className={`bars__${look(part)}${wasUsed(range, part) ? " bars__was" : ""}${from + i === at ? " window__at" : ""}`} style={{ "--height": `${heightOf(range, part)}px` } as CSSProperties} />
        ))}
      </div>
      <p className="window__ends">
        <span>{partOf(range, from)}</span>
        <span>{partOf(range, from + some.length - 1)}</span>
      </p>
      <Link className="window__link" to={to}>
        {say(range, at, name)}
      </Link>
    </div>
  );
}
