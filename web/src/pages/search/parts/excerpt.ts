import type { TextRange } from "../../../text/untrusted";

export interface Excerpt {
  text: string;
  marks: TextRange[];
  /** Whether something was left out before or after. */
  before: boolean;
  after: boolean;
}

const mostLines = 6;
const mostText = 480;

/** The part of a banner that fits on a card: its start, or the lines around the first match. */
export function excerpt(data: string, marks: readonly TextRange[], most = mostLines): Excerpt {
  const first = marks.reduce((least, m) => Math.min(least, m.start), Infinity);
  let start = 0;
  if (Number.isFinite(first) && !fits(data.slice(0, first))) {
    const line = data.lastIndexOf("\n", first - 1) + 1;
    start = first - line < mostText / 2 ? line : first - Math.floor(mostText / 4);
  }
  let end = start;
  for (let lines = 0; end < data.length && lines < most; lines++) {
    const next = data.indexOf("\n", end);
    end = next < 0 ? data.length : next + 1;
  }
  end = Math.min(end, start + mostText);
  return {
    text: data.slice(start, end).trimEnd(),
    marks: marks.map((m) => ({ start: Math.max(m.start - start, 0), end: m.end - start })).filter((m) => m.end > 0),
    before: start > 0,
    after: data.slice(end).trim() !== "",
  };
}

function fits(before: string): boolean {
  return before.length < mostText - 80 && before.split("\n").length <= mostLines;
}
