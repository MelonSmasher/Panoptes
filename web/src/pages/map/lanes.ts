// Which way cables go between two rows: down from where they start, along a lane, and down again to
// where they end. No two share a line, and no more of them cross than have to.

export interface Run {
  /** Where it starts at the top, and where it ends at the bottom, in pixels from the left. */
  from: number;
  to: number;
}

/** Two lines that are closer than this look like one. */
export const near = 4;
/** What it costs if two cables would be on one line. No number of crossings is as bad. */
const onOneLine = 10_000;

const isStraight = ({ from, to }: Run) => from === to;
const within = (x: number, { from, to }: Run) => x > Math.min(from, to) && x < Math.max(from, to);

/** How often two cables cross if the first one has its lane above the second one's. */
function cost(above: Run, below: Run): number {
  // The upper one comes down where the lower one hasn't left its own way down yet.
  if (Math.abs(above.to - below.from) < near) return onOneLine;
  return Number(within(below.from, above)) + Number(within(above.to, below));
}

/** Whether their lanes would touch if they were at the same height. */
const beside = (a: Run, b: Run) => Math.min(a.from, a.to) - near * 2 <= Math.max(b.from, b.to) && Math.min(b.from, b.to) - near * 2 <= Math.max(a.from, a.to);

/** The lane of each cable, counted from the top, and how many lanes there are. One that goes straight down needs none. */
export function lanesOf(runs: Run[]): { lanes: number[]; count: number } {
  const bent = runs.flatMap((run, i) => (isStraight(run) ? [] : [i]));
  /** How much worse it is to have the second one above the first one than the other way around. */
  const worse = (first: number, second: number) => cost(runs[second]!, runs[first]!) - cost(runs[first]!, runs[second]!);

  // Always the one next that wants the fewest others above it. If nobody disagrees, that's as good as it gets.
  const wants = new Map(bent.map((i) => [i, bent.reduce((sum, j) => sum + (i === j ? 0 : Math.max(0, worse(j, i))), 0)]));
  const order: number[] = [];
  while (wants.size > 0) {
    let best = -1;
    for (const [i, want] of wants) if (best < 0 || want < wants.get(best)!) best = i;
    wants.delete(best);
    order.push(best);
    for (const [i, want] of wants) wants.set(i, want - Math.max(0, worse(best, i)));
  }
  // Where they do disagree, neighbors in that order change places for as long as it helps.
  for (let helped = true; helped; ) {
    helped = false;
    for (let at = 1; at < order.length; at++) {
      if (worse(order[at - 1]!, order[at]!) >= 0) continue;
      [order[at - 1], order[at]] = [order[at]!, order[at - 1]!];
      helped = true;
    }
  }

  // Those that don't get in each other's way share a height.
  const lanes = runs.map(() => 0);
  order.forEach((i, at) => {
    lanes[i] = Math.max(0, ...order.slice(0, at).flatMap((j) => (beside(runs[i]!, runs[j]!) || worse(j, i) !== 0 ? [lanes[j]! + 1] : [])));
  });
  return { lanes, count: Math.max(0, ...bent.map((i) => lanes[i]! + 1)) };
}

/** How many crossings there are with these lanes. */
export function crossings(runs: Run[], lanes: number[]): number {
  let all = 0;
  for (let i = 0; i < runs.length; i++) {
    for (let j = i + 1; j < runs.length; j++) {
      const [a, b] = [runs[i]!, runs[j]!];
      const [sa, sb] = [isStraight(a), isStraight(b)];
      if (sa && sb) continue;
      if (sa || sb) all += Number(within(sa ? a.from : b.from, sa ? b : a));
      else if (lanes[i] !== lanes[j]) all += lanes[i]! < lanes[j]! ? cost(a, b) : cost(b, a);
    }
  }
  return all;
}
