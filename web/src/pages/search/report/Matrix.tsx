import type { CSSProperties } from "react";
import { QueryLink } from "../../../parts/QueryLink";
import type { Breakdown, FilterType } from "../data/types";
import { capital } from "../../../parts/words";
import { Name } from "./Name";
import { filterWords } from "./words";
import { stretchOf } from "./values";

/** More columns than this don't fit next to each other, and nobody could compare them. */
const mostColumns = 12;

interface Props {
  breakdown: Breakdown;
  typeOf(filter: string): FilterType | undefined;
  /** The number with the longest bar, if that isn't just the highest one in here. */
  most?: number;
}

/** The highest number in a grid. */
export function strongest(breakdown?: Breakdown): number {
  return Math.max(1, ...(breakdown?.rows.flatMap((r) => r.parts?.rows.map((p) => p.devices) ?? []) ?? []));
}

/** One filter down, and another across. The more devices a field has, the longer the bar below its number. */
export function Matrix({ breakdown, typeOf, most = strongest(breakdown) }: Props) {
  const { filter, rows } = breakdown;
  const across = rows.find((r) => r.parts)?.parts?.filter ?? "";
  const [downTime, acrossTime] = [typeOf(filter) === "time", typeOf(across) === "time"];
  const totals = new Map<string, number>();
  const ends = new Map<string, string | undefined>();
  for (const part of rows.flatMap((r) => r.parts?.rows ?? [])) {
    totals.set(part.value, (totals.get(part.value) ?? 0) + part.devices);
    ends.set(part.value, part.until);
  }
  const all = [...totals].sort(([a, x], [b, y]) => (acrossTime ? (a < b ? -1 : 1) : y - x)).map(([value]) => ({ value, until: ends.get(value) }));
  const columns = acrossTime ? all.slice(-mostColumns) : all.slice(0, mostColumns);
  const cut = all.length - columns.length || (rows.some((r) => r.parts?.more) ? -1 : 0);
  return (
    <div className="matrix">
      {/* It can be wider than the page, so it scrolls, and the keyboard has to reach it for that. */}
      <div className="matrix__scroll" tabIndex={0} role="region" aria-label={`Devices by ${filterWords(filter)} and ${filterWords(across)}`}>
        <table aria-label={`Devices by ${filterWords(filter)} and ${filterWords(across)}`}>
          <thead>
            <tr>
              <th scope="col">{capital(filterWords(filter))}</th>
              {columns.map((column, i) => (
                <th key={column.value} scope="col" title={acrossTime ? stretchOf(column) : undefined}>
                  <Name rows={columns} i={i} time={acrossTime} filter={across} />
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((row, i) => (
              <tr key={row.value}>
                <th scope="row">
                  <QueryLink query={row.query}><Name rows={rows} i={i} time={downTime} filter={filter} /></QueryLink>
                </th>
                {columns.map(({ value }) => {
                  const part = row.parts?.rows.find((p) => p.value === value);
                  return (
                    <td key={value}>
                      {part && part.devices > 0 && (
                        <span className="matrix__cell" style={{ "--share": `${(100 * part.devices) / most}%` } as CSSProperties}>
                          <QueryLink query={part.query}>{part.devices.toLocaleString("en")}</QueryLink>
                        </span>
                      )}
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {cut !== 0 && (
        <p className="report__note">
          {cut > 0 ? `${cut.toLocaleString("en")} more ${cut === 1 ? "value" : "values"} of ${across} aren't shown.` : `Not every value of ${across} is shown.`}
        </p>
      )}
    </div>
  );
}
