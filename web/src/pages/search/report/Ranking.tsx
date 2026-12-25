import type { CSSProperties } from "react";
import { QueryLink } from "../../../parts/QueryLink";
import { capital } from "../../../parts/words";
import type { Breakdown } from "../data/types";
import { Name } from "./Name";
import { filterWords } from "./words";

const percent = new Intl.NumberFormat("en", { style: "percent", maximumFractionDigits: 0 });

/** The values, the most common first. It's a table, so all of the numbers can be read too. */
export function Ranking({ breakdown: { filter, rows }, devices }: { breakdown: Breakdown; devices: number }) {
  const most = Math.max(...rows.map((r) => r.devices), 1);
  return (
    <table className="ranking" aria-label={`Devices by ${filterWords(filter)}`}>
      <thead>
        <tr>
          <th scope="col">{capital(filterWords(filter))}</th>
          <th scope="col" className="ranking__number">
            Devices
          </th>
          <th scope="col" className="ranking__number">
            Share
          </th>
          <td />
        </tr>
      </thead>
      <tbody>
        {rows.map((row, i) => (
          <tr key={row.value}>
            <th scope="row">
              <QueryLink query={row.query}><Name rows={rows} i={i} time={false} filter={filter} /></QueryLink>
            </th>
            <td className="ranking__number">{row.devices.toLocaleString("en")}</td>
            <td className="ranking__number ranking__share">{percent.format(row.devices / Math.max(devices, 1))}</td>
            <td className="ranking__track" aria-hidden="true">
              <span className="ranking__bar" style={{ "--length": `${(100 * row.devices) / most}%` } as CSSProperties} />
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
