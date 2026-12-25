import type { Breakdown, BreakdownRow, CountRequest, Facet } from "../types";
import { addTerm, narrow } from "../../query/build";

const hour = 3_600_000;
const day = 24 * hour;
const stretches = [hour, 6 * hour, day, 7 * day, 30 * day, 90 * day, 365 * day];

interface Source {
  /** The facets of what a query finds. */
  facets(request: CountRequest): Facet[];
  /** The times that the devices a query finds have for a filter, one for each device. */
  times(query: string, filter: string): number[];
  isTime(filter: string): boolean;
}

/** Breaks down what a query finds by the first filter, each part of that by the next, and so on. */
export function breakDown(from: Source, query: string, filters: string[], size: number): Breakdown {
  // The parts of a level are cut in the same places, so that they can be compared.
  const cuts = filters.map((filter) => (from.isTime(filter) ? cut(from.times(query, filter), size) : undefined));
  const level = (query: string, depth: number): Breakdown => {
    const [filter, stretches] = [filters[depth]!, cuts[depth]];
    const { rows, more } = stretches ? byTime(from, query, filter, stretches) : byValue(from, query, filter, size);
    return { filter, rows: depth + 1 === filters.length ? rows : rows.map((row) => ({ ...row, parts: level(row.query, depth + 1) })), more };
  };
  return level(query, 0);
}

type Rows = Pick<Breakdown, "rows" | "more">;

function byValue(from: Source, query: string, filter: string, size: number): Rows {
  const [facet] = from.facets({ query, facets: [{ filter, size: size + 1 }] });
  const rows = facet!.buckets.map(({ value, devices }): BreakdownRow => ({ value, devices, query: narrow(query, filter, value) }));
  return { rows: rows.slice(0, size), more: rows.length > size };
}

/** What's further off than this isn't worth a chart, such as the end of a certificate that's good forever. */
const far = 20 * 365 * day;

interface Stretch {
  start: number;
  end: number;
}

/** Cuts the usual time into stretches of the same length, with an open one for whatever comes before or after. */
function cut(all: number[], size: number): Stretch[] {
  const usual = all.filter((t) => Math.abs(t - Date.now()) < far);
  if (usual.length === 0) return [];
  const [first, last] = [Math.min(...usual), Math.max(...usual)];
  const length = stretches.find((s) => Math.floor(last / s) - Math.floor(first / s) < size) ?? 365 * day;
  const begin = Math.floor(first / length) * length;
  const cuts: Stretch[] = all.some((t) => t < begin) ? [{ start: -Infinity, end: begin }] : [];
  let start = begin;
  for (; start <= last; start += length) cuts.push({ start, end: start + length });
  if (all.some((t) => t >= start)) cuts.push({ start, end: Infinity });
  return cuts;
}

function byTime(from: Source, query: string, filter: string, cuts: Stretch[]): Rows {
  const times = from.times(query, filter);
  const written = (t: number) => (Number.isFinite(t) ? new Date(t).toISOString().replace(".000", "") : "");
  const rows = cuts.map(({ start, end }): BreakdownRow => {
    const [value, until] = [written(start), written(end)];
    return {
      value,
      until,
      devices: times.filter((t) => t >= start && t < end).length,
      query: addTerm(query, `${filter}:${[value && `>=${value}`, until && `<${until}`].filter(Boolean).join(",")}`),
    };
  });
  return { rows, more: false };
}
