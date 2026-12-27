import type { DhcpNetwork } from "../api/dhcpLeases";
import { addDays, longDay, today } from "../pages/trends/days";
import { Ago, forHowLong } from "../pages/search/parts/Ago";
import { Untrusted } from "../text/Untrusted";
import type { ReactNode } from "react";
import { list } from "./words";
import "./dhcpfill.css";

const hour = 3_600_000;
const percent = ({ taken, all }: { taken: number; all: number }) => (all === 0 ? 0 : Math.floor((100 * taken) / all));

/** How much of what DHCP can give out in a network is taken, now and on each day before. The children stand beside that. */
export function DhcpFill({ of, days, name, children }: { of: DhcpNetwork; days: number; name: ReactNode; children?: ReactNode }) {
  const { taken, all, reserved, servers, fullSince, read } = of;
  return (
    <div className={fullSince ? "fill fill--full" : "fill"}>
      <div className="fill__name">{name}</div>
      <div className="fill__plate" aria-hidden="true">
        <i style={{ width: `${percent(of)}%` }} />
      </div>
      <strong className="fill__percent num">{percent(of)}%</strong>
      <div className="fill__said">
        <div>
          {fullSince && <p className="fill__full">Nearly full for {forHowLong(fullSince)}</p>}
          <p>{taken.toLocaleString("en")} of {all.toLocaleString("en")} addresses taken{reserved > 0 && `, ${reserved.toLocaleString("en")} reserved`}</p>
          <p className="quiet">
            <Untrusted text={list(servers)} />
            {Date.now() - read.getTime() > hour && <>, heard <Ago date={read} /></>}
          </p>
        </div>
        {children}
      </div>
      <Days of={of} days={days} />
    </div>
  );
}

/** A bar for each day, as high as the network was full. The line above is where nothing is left. */
function Days({ of, days: length }: { of: DhcpNetwork; days: number }) {
  if (of.days.length < 2) return null;
  const from = addDays(today(), 1 - length);
  const shown = of.days.filter(({ day }) => day >= from);
  const most = shown.reduce((a, b) => (percent(b) >= percent(a) ? b : a), shown[0]!);
  if (!most) return null;
  return (
    <figure className="fill__days">
      <svg viewBox={`0 0 ${length} 100`} preserveAspectRatio="none" aria-hidden="true">
        {shown.map((d) => {
          const high = d.taken === 0 ? 0 : Math.max(2, percent(d));
          return <rect key={d.day} x={(Date.parse(d.day) - Date.parse(from)) / (24 * hour) + 0.1} y={100 - high} width={0.8} height={high} />;
        })}
        <path d={`M0 0H${length}M0 100H${length}`} />
      </svg>
      <figcaption className="quiet">{length} days, up to {percent(most)}% on {longDay(most.day)}</figcaption>
    </figure>
  );
}
