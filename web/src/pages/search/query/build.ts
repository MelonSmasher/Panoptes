import { tokenize, type Token } from "./tokens";

/**
 * Writes a value as a query needs it. query.Field.With does the same on the server. A query is one
 * line, and the query bar takes nothing else, so a line break is written as its number.
 */
export function writeValue(value: string): string {
  if (/^[\p{L}\p{Nd}_][\p{L}\p{Nd}_./+:@-]*$/u.test(value)) return value;
  return `"${value.replace(/[\\"]/g, "\\$&").replaceAll("\n", "\\u000a").replaceAll("\r", "\\u000d")}"`;
}

/** The term that finds devices with a value. */
export function termFor(filter: string, value: string): string {
  return `${filter}:${writeValue(value)}`;
}

/** Limits a query further. OR binds tighter than a space, so this works on any query. */
export function addTerm(query: string, term: string): string {
  return query.trim() ? `${query.trim()} ${term}` : term;
}

/**
 * Limits a query to devices with a value. If the query already lists the value among others, as
 * in port:22,445, it takes the place of the list.
 */
export function narrow(query: string, filter: string, value: string): string {
  const term = termFor(filter, value);
  for (const { tokens, start, end } of requiredTerms(query)) {
    const values = tokens.filter((t) => t.kind === "value").map((t) => query.slice(t.start, t.end).toLowerCase());
    const list = tokens[0]!.kind === "name" && tokens[0]!.filter === filter && tokens.every((t) => t.kind !== "comparison");
    if (list && values.length > 1 && values.includes(writeValue(value).toLowerCase())) {
      return query.slice(0, start) + term + query.slice(end);
    }
  }
  return addTerm(query, term);
}

/** Whether a query already says that devices have to match a term. */
export function hasTerm(query: string, term: string): boolean {
  return requiredTerms(query).some(({ start, end }) => query.slice(start, end).toLowerCase() === term.toLowerCase());
}

interface WrittenTerm {
  tokens: Token[];
  start: number;
  end: number;
}

/** The terms that every device a query finds has to match: those outside of any OR or group. */
function requiredTerms(query: string): WrittenTerm[] {
  const tokens = tokenize(query);
  const isOr = (t?: Token) => t?.kind === "operator" && query.slice(t.start, t.end) === "OR";
  const out: WrittenTerm[] = [];
  let depth = 0;
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i]!;
    if (token.kind === "paren") depth += query[token.start] === "(" ? 1 : -1;
    if (token.kind === "paren" || token.kind === "operator") continue;
    // Tokens with no space between them are one term.
    const first = i;
    while (tokens[i + 1]?.start === tokens[i]!.end && tokens[i + 1]!.kind !== "paren") i++;
    if (depth === 0 && !isOr(tokens[first - 1]) && !isOr(tokens[i + 1])) {
      out.push({ tokens: tokens.slice(first, i + 1), start: token.start, end: tokens[i]!.end });
    }
  }
  return out;
}

/** The address of the page that breaks a query's results down. */
export function reportPath(query: string, by: readonly string[] = [], size?: number): string {
  const params = new URLSearchParams({ q: query.trim() });
  for (const filter of by) params.append("by", filter);
  if (size) params.set("size", String(size));
  return `/report?${params}`;
}

/** What every device on the page with the images has to match. */
export const hasImage = "has_screenshot:true";

/** The address of the page with the screenshots of what a query finds. */
export function imagesPath(query: string, page = 1): string {
  return `/images${searchPath(query, page).slice(1)}`;
}

/** The address of the page with a query's results. An empty query finds every device. */
export function searchPath(query: string, page = 1): string {
  const params = new URLSearchParams({ q: query.trim() });
  if (page > 1) params.set("page", String(page));
  return `/?${params}`;
}
