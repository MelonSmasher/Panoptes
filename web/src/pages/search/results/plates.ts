// In pixels, for the small plates and the count after them. A little more than they take.
const plate = (port: number) => 13 + 7.2 * String(port).length;
const count = (n: number) => 12 + 8 * String(n).length;

const most = 8;

/**
 * How many plates of ports there's room for, with the number of the others after them. A plate that's
 * cut in half would be another port's number. Without room even for the number of all, it's undefined.
 */
export function fitting(ports: number[], unlisted: number, width: number): number | undefined {
  for (let shown = Math.min(most, ports.length); shown > 0; shown--) {
    const more = ports.length - shown + unlisted;
    if (ports.slice(0, shown).reduce((all, port) => all + plate(port), 0) + (more > 0 ? count(more) : 0) <= width) return shown;
  }
  return count(ports.length + unlisted) <= width ? 0 : undefined;
}
