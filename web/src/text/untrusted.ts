// Names, banners and anything else a device on the network supplies can hold characters that
// hide text, reorder it, or do something to whatever displays it. These functions find them,
// so that they can be shown instead of obeyed.

/** A stretch of text in UTF-16 units, from start up to but not including end. */
export interface TextRange {
  start: number;
  end: number;
}

export interface Segment {
  text: string;
  /** Set when text stands for a character that can't be shown as it is. */
  escaped: boolean;
  /** Set when the segment is in one of the ranges to point out. */
  marked: boolean;
}

export interface EscapeOptions {
  /** Keeps line breaks and tabs, for text that is shown on several lines. */
  multiline?: boolean;
}

// Controls, formatting characters (which include every bidirectional control), line and
// paragraph separators, halves of surrogate pairs, and everything else that is invisible.
// Whole emoji come first, because some of them are held together by such characters.
const special =
  /\p{RGI_Emoji}|\r\n|[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}\p{Default_Ignorable_Code_Point}]/gv;
const unsafe = /^[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}\p{Default_Ignorable_Code_Point}]/v;

const short: Record<string, string> = { "\n": "\\n", "\r": "\\r", "\t": "\\t", "\0": "\\0" };

function escape(char: string): string {
  const code = char.codePointAt(0) ?? 0;
  const hex = code.toString(16);
  if (code < 0x100) return short[char] ?? `\\x${hex.padStart(2, "0")}`;
  return code > 0xffff ? `\\u{${hex}}` : `\\u${hex.padStart(4, "0")}`;
}

/**
 * Splits text into segments that are safe to show, with the marked ranges kept apart. Marks may
 * be in any order, overlap, or reach past the end.
 */
export function segments(
  text: string,
  marks: readonly TextRange[] = [],
  { multiline = false }: EscapeOptions = {},
): Segment[] {
  const out: Segment[] = [];
  const push = (s: string, escaped: boolean, marked: boolean) => {
    const last = out.at(-1);
    if (last && !escaped && !last.escaped && last.marked === marked) last.text += s;
    else if (s) out.push({ text: s, escaped, marked });
  };
  const ranges = marks.filter((m) => m.start < m.end).toSorted((a, b) => a.start - b.start);
  const touches = (start: number, end: number) =>
    ranges.some((m) => m.start < end && m.end > start);

  // Plain text is cut wherever a mark starts or ends in it.
  const plain = (start: number, end: number) => {
    const cuts = new Set([start, end]);
    for (const m of ranges) {
      for (const at of [m.start, m.end]) {
        if (at > start && at < end) cuts.add(wholeCharacter(text, at));
      }
    }
    const points = [...cuts].sort((a, b) => a - b);
    for (let i = 0; i + 1 < points.length; i++) {
      const [from, to] = [points[i]!, points[i + 1]!];
      push(text.slice(from, to), false, touches(from, to));
    }
  };

  let at = 0;
  for (const match of text.matchAll(special)) {
    const found = match[0];
    const end = match.index + found.length;
    plain(at, match.index);
    const marked = touches(match.index, end);
    if (found === "\r\n" && multiline) push("\n", false, marked);
    else if (multiline && (found === "\n" || found === "\t")) push(found, false, marked);
    else if (found === "\r\n") for (const c of found) push(escape(c), true, marked);
    else if (unsafe.test(found)) push(escape(found), true, marked);
    else push(found, false, marked);
    at = end;
  }
  plain(at, text.length);
  return out;
}

/** Moves a position out of the middle of a surrogate pair. */
function wholeCharacter(text: string, at: number): number {
  const inPair = /[\uD800-\uDBFF]/.test(text[at - 1] ?? "") && /[\uDC00-\uDFFF]/.test(text[at] ?? "");
  return inPair ? at - 1 : at;
}

/**
 * The text with everything unsafe escaped, for places that only take a string, such as a page
 * title or an accessible name. Anywhere else, use the Untrusted component.
 */
export function visible(text: string): string {
  return segments(text)
    .map((s) => s.text)
    .join("");
}
