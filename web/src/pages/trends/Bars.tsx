import { topOf } from "./plot";
import { inPart } from "./days";
import type { Day, Line } from "./data/types";
import "./bars.css";

interface Props {
  line: Line;
  days: Day[];
  before?: Line;
  /** The day that's pointed at. The others step back. */
  at?: number;
  /** In pixels. */
  height: number;
  /** Days on which the search itself was changed. */
  changes?: string[];
}

/** From this many days on, there's no room between them. */
const dense = 120;

/**
 * A bar for each day, from 0 up. Solid if the day was counted to its end, hollow if there may have
 * been more, and none if nobody counted. The time before is a mark across each day's bar.
 */
export function Bars({ line, days, before, at, height, changes = [] }: Props) {
  const top = topOf(line, before);
  const n = days.length;
  const [wide, gap] = [1000 / Math.max(1, n), n > dense ? 0 : 1000 / Math.max(1, n) / 5];
  const y = (value: number) => (value / top) * height;
  // Something is more than nothing, however large the scale is.
  const tall = (value: number) => (value === 0 ? 0 : Math.max(2, y(value)));
  return (
    <svg className="bars-of" viewBox={`0 0 1000 ${height + 8}`} height={height + 8} preserveAspectRatio="none" aria-hidden="true">
      {line.devices.map((value, i) => {
        if (value === undefined || value === 0) return null;
        const className = `${days[i] && inPart(days[i]) ? "bars-of__part" : "bars-of__day"}${at !== undefined && at !== i ? " bars-of__rest" : ""}`;
        return <rect key={i} className={className} x={i * wide + gap / 2} y={height - tall(value)} width={wide - gap} height={tall(value)} />;
      })}
      <path className="bars-of__ground" d={`M0 ${height}H1000`} />
      {before?.devices.map((value, i) => value !== undefined && i < n && <path key={i} className="bars-of__before" d={`M${i * wide} ${height - y(value)}H${(i + 1) * wide}`} />)}
      {/* Below the days on which an eye was offline. */}
      {days.map((d, i) => d.outages.length > 0 && <rect key={d.day} className="bars-of__outage" x={i * wide + gap / 2} y={height + 4} width={wide - gap} height={4} />)}
      {changes.map((day) => {
        const i = days.findIndex((d) => d.day === day);
        return i >= 0 && <path key={day} className="bars-of__change" d={`M${i * wide} 0V${height}`} />;
      })}
    </svg>
  );
}
