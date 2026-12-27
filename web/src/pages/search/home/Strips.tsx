import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import { useWidth } from "../../../parts/useWidth";
import { counted } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import type { RangeOccupancy } from "../data/occupancy";
import { canList } from "../data/rangeAddresses";
import { occupancyQuery } from "../data/queries";
import { nobodyLooks } from "../parts/presence";
import { searchPath, termFor } from "../query/build";
import { AddressBars } from "./AddressBars";
import { inWords } from "./bars";
import { Strip } from "./Strip";
import "./strips.css";

/** The network at a glance: the ranges with news in full, and the others behind a button. */
export function Strips() {
  const { data } = useQuery(occupancyQuery(useSearchApi()));
  const [all, setAll] = useState(false);
  // What needs a look comes below, and should start above the fold.
  const [most] = useState(() => (window.innerHeight < 1000 ? 3 : 4));
  if (!data || data.ranges.length === 0) return null;
  // That nobody is looking is the greatest news.
  const news = ({ isNew, wrong, notWatched }: RangeOccupancy) => isNew + wrong + (notWatched ? 1000 : 0);
  // Where nobody could look and nothing was ever found, there's nothing to draw. What needs a look says why.
  const drawn = data.ranges.filter((r) => !r.notWatched || r.inUse + r.gone > 0);
  const full = new Set((drawn.length > 0 ? drawn : data.ranges).toSorted((a, b) => news(b) - news(a)).slice(0, most));
  const spaces = new Set(data.ranges.map((r) => r.space.id)).size;
  const rest = data.ranges.filter((r) => !full.has(r));
  return (
    <section className="strips bleed" aria-label="Your ranges">
      <ul>
        {data.ranges.map((range) =>
          full.has(range) ? (
            <li key={range.id} className={range.notWatched ? "strips__range strips__range--was" : "strips__range"}>
              <Link className="strips__name" to={pathOf(range)}>
                <span className="loud">
                  <Untrusted text={range.site.name} />
                </span>{" "}
                <span className="mono">
                  {range.cidr}
                  {spaces > 1 && range.space.name !== data.ranges[0]!.space.name && <Untrusted text={` ${range.space.name}`} />}
                </span>{" "}
                {range.isNew + range.wrong > 0 && <span className="strips__news">{[range.isNew > 0 && `${range.isNew} new`, range.wrong > 0 && `${range.wrong} wrong`].filter(Boolean).join(", ")}</span>}
                {range.parts.length > 0 && range.partPrefix < 32 && <span className="strips__scale">Each bar is a /{range.partPrefix}</span>}
              </Link>
              <div className="strips__strip">
                {range.parts.length > 0 ? <Strip range={range} /> : <p>{inWords(range)}</p>}
                {range.notWatched && (
                  <p className="strips__missed">
                    <Untrusted text={nobodyLooks(range.notWatched)} />
                  </p>
                )}
              </div>
              <Count range={range} />
            </li>
          ) : null,
        )}
      </ul>
      <div className="strips__foot">
        {rest.length > 0 ? (
          <button className="word" type="button" aria-expanded={all} onClick={() => setAll(!all)}>
            {all ? "Fewer ranges" : counted(rest.length + data.more, "more range")}
          </button>
        ) : null}
        <p className="strips__key" aria-hidden="true">
          <span>Taller with more open ports</span>
          <span>
            <i className="bars__used" /> In use
          </span>
          <span>
            <i className="bars__marked" /> New or wrong
          </span>
          <span>
            <i className="bars__gone" /> Not seen lately
          </span>
          <span>
            <i className="strips__free" /> Nobody seen
          </span>
        </p>
      </div>
      {all && (
        <ul className="strips__rest">
          {rest.map((range) => (
            <Line key={range.id} range={range} />
          ))}
        </ul>
      )}
      {all && data.more > 0 && <p>{counted(data.more, "smaller range")} aren't listed.</p>}
    </section>
  );
}

const pathOf = ({ cidr, space }: RangeOccupancy) => searchPath(`${termFor("net", cidr)} ${termFor("aspace", space.name)}`);

/** Leads to who has each address, if there aren't too many to list them. */
function Count({ range }: { range: RangeOccupancy }) {
  if (!canList(range.cidr)) {
    return (
      <span className="strips__count loud num">
        {range.inUse.toLocaleString("en")} <span className="visually-hidden">in use</span>
      </span>
    );
  }
  return (
    <Link className="strips__count loud num" to={`/range/${encodeURIComponent(range.id)}`} title="See every address">
      {range.inUse.toLocaleString("en")} <span className="visually-hidden">in use in {range.cidr}, see every address</span>
    </Link>
  );
}

/** How high the bars of a line are, next to those of a strip. */
const lineScale = 1 / 4.67;

/** A range without news, in one line. */
function Line({ range }: { range: RangeOccupancy }) {
  const [bars, width] = useWidth<HTMLSpanElement>(1020);
  return (
    <li className={range.notWatched ? "strips__line strips__range--was" : "strips__line"}>
      <Link to={pathOf(range)}>
        <strong>
          <Untrusted text={range.site.name} />
        </strong>{" "}
        <span className="mono">{range.cidr}</span>
      </Link>
      <span ref={bars} className="bars" role="img" aria-label={inWords(range)}>
        <AddressBars range={range} width={width} scale={lineScale} />
      </span>
      <Count range={range} />
    </li>
  );
}
