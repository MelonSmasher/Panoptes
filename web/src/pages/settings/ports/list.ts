import { Mistake } from "../../../parts/useSubmit";

const most = 1000;

/** Writes ports as people do: 22, 80, 8000-8100. */
export function writePorts(ports: number[]): string {
  const runs: [from: number, to: number][] = [];
  for (const port of ports) {
    const last = runs.at(-1);
    if (last && port === last[1] + 1) last[1] = port;
    else runs.push([port, port]);
  }
  return runs.map(([from, to]) => (from === to ? `${from}` : to === from + 1 ? `${from}, ${to}` : `${from}-${to}`)).join(", ");
}

/** Reads them again, in any order. The field is where a mistake is. */
export function readPorts(text: string, field: string): number[] {
  const ports = new Set<number>();
  for (const part of text.replace(/\s*[-–]\s*/g, "-").split(/[\s,;]+/).filter(Boolean)) {
    const [, first, last = first] = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(part) ?? [];
    const [from, to] = [Number(first), Number(last)];
    if (!first || from < 1 || to > 65535 || from > to) throw new Mistake(`"${part}" isn't a port, or a range such as 8000-8100. Ports go from 1 to 65535.`, field);
    for (let port = from; port <= to && ports.size <= most; port++) ports.add(port);
  }
  if (ports.size > most) throw new Mistake(`A list can have up to ${most.toLocaleString("en")} ports.`, field);
  return [...ports].sort((a, b) => a - b);
}
