import type { CSSProperties } from "react";
import { QueryLink } from "../../../parts/QueryLink";
import { Table } from "../../../parts/Table";
import type { Breakdown } from "../data/types";
import { filterWords } from "./words";
import { isOpen, nameOf, stretchOf, ticks } from "./values";

const mostLabels = 8;

/** The devices over time. Each column leads to its devices, and says what it stands for. */
export function Columns({ breakdown: { filter, rows } }: { breakdown: Breakdown }) {
  const axis = ticks(Math.max(...rows.map((r) => r.devices)));
  const top = axis.at(-1) || 1;
  const every = Math.ceil(rows.length / mostLabels);
  // An open stretch always has its name, because it's not one of the row. The one after it makes room for that.
  const first = rows[0] && isOpen(rows[0]) ? 1 : 0;
  const named = (i: number) => isOpen(rows[i]!) || ((i - first) % every === 0 && (first === 0 || i > 1 || every === 1));
  return (
    <figure className="columns" aria-label={`Devices by ${filterWords(filter)}`}>
      <div className="columns__plot">
        {axis.map((n) => (
          <div key={n} className="columns__line" style={{ "--at": `${(100 * n) / top}%` } as CSSProperties} aria-hidden="true">
            <span>{n.toLocaleString("en")}</span>
          </div>
        ))}
        <ol className="columns__bars">
          {rows.map((row, i) => {
            const devices = `${row.devices.toLocaleString("en")} ${row.devices === 1 ? "device" : "devices"}`;
            return (
              <li key={row.value} className={isOpen(row) ? "columns__open" : undefined}>
                <QueryLink query={row.query} className="columns__column" label={`${stretchOf(row)}: ${devices}`}>
                  <span className="columns__bar" style={{ "--height": `${(100 * row.devices) / top}%` } as CSSProperties} />
                  <span className={i > rows.length / 2 ? "columns__tip columns__tip--left" : "columns__tip"} aria-hidden="true">
                    <strong>{devices}</strong>
                    {stretchOf(row)}
                  </span>
                </QueryLink>
                {named(i) && (
                  <span className={isOpen(row) || (i - first) % (2 * every) === 0 ? "columns__label" : "columns__label columns__label--extra"} aria-hidden="true">
                    {nameOf(rows, i, true)}
                  </span>
                )}
              </li>
            );
          })}
        </ol>
      </div>
      <details className="more">
        <summary>The numbers as a table</summary>
        <Table label={`Devices by ${filterWords(filter)}`} columns={["When", "Devices"]}>
          {rows.map((row, i) => (
            <tr key={row.value}>
              <th scope="row">
                <QueryLink query={row.query}>{stretchOf(row)}</QueryLink>
              </th>
              <td>{row.devices.toLocaleString("en")}</td>
            </tr>
          ))}
        </Table>
      </details>
    </figure>
  );
}
