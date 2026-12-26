// Splits a query into its parts for coloring and completion, on every key press. The server
// decides what a query means; this only has to look the same.

export interface Token {
  kind: "name" | "comparison" | "value" | "comma" | "text" | "minus" | "operator" | "paren";
  start: number;
  end: number;
  /** The filter that a name, a value or a comparison belongs to, in lower case. */
  filter?: string;
}

/** The parts of the query in order. Only the spaces between them are left out. */
export function tokenize(query: string): Token[] {
  const out: Token[] = [];
  let at = 0;
  const take = (pattern: RegExp, kind: Token["kind"], filter?: string): boolean => {
    pattern.lastIndex = at;
    const length = pattern.exec(query)?.[0].length ?? 0;
    if (length === 0) return false;
    out.push({ kind, start: at, end: at + length, ...(filter !== undefined && { filter }) });
    at += length;
    return true;
  };
  // Curly quotes come from documents and phones. Single ones only count around something, because names have them too.
  const quoted = /"(?:\\["\\]|[^"])*(?:"|$)|[“”„‟″][^"“”„‟″]*(?:["“”„‟″]|$)|'[^]+?'(?=[\s(),]|$)|[‘’‚‛][^]+?['‘’‚‛](?=[\s(),]|$)/y;

  while (at < query.length) {
    if (/\s/.test(query[at]!)) {
      at++;
      continue;
    }
    if (take(/[()]/y, "paren") || take(/(?:AND|OR|NOT)(?=[\s()"]|$)/y, "operator")) continue;
    if (query[at] === "-" && /^-[^\s)]/.test(query.slice(at, at + 2))) take(/-/y, "minus");
    // Addresses and parts of them have colons too, but no filter's name looks like one.
    if (take(/(?:[0-9a-f]*:[0-9a-f]*:[0-9a-f:./,]*|·?[0-9a-f]{1,2}:[0-9a-f]{2}[0-9a-f:,·]*)(?=[\s()"]|$)/iy, "text")) continue;
    if (take(quoted, "text")) continue;
    if (!take(/[^\s()"“”„‟″:]*:/y, "name")) {
      take(/[^\s()"“”„‟″]+/y, "text");
      continue;
    }
    const name = out.at(-1)!;
    const filter = (name.filter = query.slice(name.start, name.end - 1).toLowerCase());
    do {
      take(/[<>]=?/y, "comparison", filter);
      if (!take(quoted, "value", filter)) take(/[^\s()",“”„‟″]+/y, "value", filter);
    } while (take(/,/y, "comma", filter));
  }
  return out;
}

/** What the text just before the cursor is the start of, and where it starts. */
export interface Typing {
  /** Set while a value is being typed. Otherwise it's a filter's name, or a word. */
  filter?: string;
  from: number;
  /** What's there so far, without quotes. */
  prefix: string;
}

export function typingAt(query: string, cursor: number): Typing {
  const before = query.slice(0, cursor);
  const last = tokenize(before).at(-1);
  if (last?.end === cursor) {
    if (last.kind === "name" || last.kind === "comma" || last.kind === "comparison") {
      return { filter: last.filter, from: cursor, prefix: "" };
    }
    if (last.kind === "value" || last.kind === "text") {
      return { filter: last.filter, from: last.start, prefix: unquote(before.slice(last.start)) };
    }
  }
  return { from: cursor, prefix: "" };
}

/** The value inside quotes, even if they aren't closed yet. internal/query reads them the same way. */
export function unquote(s: string): string {
  const inside = /^"((?:\\["\\]|[^"])*)"?$/.exec(s)?.[1] ?? /^(?:[“”„‟″]([^"“”„‟″]*)["“”„‟″]?|'([^]+)'|[‘’‚‛]([^]+)['‘’‚‛])$/.exec(s)?.slice(1).find((text) => text !== undefined);
  return (
    inside?.replace(/\\(?:(["\\])|u([0-9a-f]{4}))/gi, (all, char?: string, number?: string) => {
      if (char) return char;
      const code = parseInt(number!, 16);
      return code === 0 || (code >= 0xd800 && code < 0xe000) ? all : String.fromCharCode(code);
    }) ?? s
  );
}
