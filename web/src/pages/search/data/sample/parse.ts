// A stand-in for the server's query parser, internal/query. contract.test.ts holds it to what the
// server makes of the same queries, and says what it leaves out.

import { withTLS } from "../../parts/protocols";
import { valuesCalled } from "../../parts/spellings";
import { forVersions, isVersion } from "../../query/build";
import type { Alternative, Issue, ParsedQuery, QueryObject } from "../types";
import { called, dropped, freeText, later, lookup, says, type SampleFilter } from "./filters";
import { contains, isMacPart, parseAddress, parseMac, parseMacPart, parseNetwork } from "./net";

export type Op = "<" | "<=" | ">" | ">=";

export interface SampleTerm {
  filter: SampleFilter;
  negated: boolean;
  /** Any of these will do. */
  values: string[];
  /** All of these have to hold. */
  bounds: { op: Op; value: string }[];
  implied: boolean;
  /** Set if it was excluded in parentheses. It's about the whole device then. */
  apart?: boolean;
  /** What else is in there. The device has nothing that's all of it. */
  with?: SampleTerm[];
}

export interface SampleObject {
  subject: "binding" | "service" | "location" | "vulnerability";
  terms: SampleTerm[];
  /** The vulnerabilities that a service has to have, and mustn't have. */
  present: SampleObject[];
  absent: SampleObject[];
}

export interface SampleAlternative {
  device: SampleTerm[];
  present: SampleObject[];
  absent: SampleObject[];
}

export interface SampleQuery {
  parsed: ParsedQuery;
  alternatives: SampleAlternative[];
  /** Set when the query is nothing but an IP address. */
  address?: string;
}

/** Parentheses in parentheses, at most. */
const maxDepth = 16;

/** Searches cover devices seen in this many days, unless they say otherwise. */
const windowDays = 30;

type Node = SampleTerm | { op: "and" | "or"; kids: Node[] };

export function parseQuery(text: string): SampleQuery {
  const reader = new Reader(text);
  const tree = reader.all(0);
  const { errors, warnings } = reader;
  if (errors.length > 0) {
    return { parsed: { normalized: "", alternatives: [], errors, warnings }, alternatives: [] };
  }
  const ways = expand(tree);
  const free = ways.filter(reachesBack);
  const limited = [...free, ...ways.filter((terms) => !reachesBack(terms)).map((terms) => [...terms, recently])];
  const added = ways.length - free.length;
  const normalized =
    added === 0
      ? write(tree)
      : added === ways.length
        ? write(join("and", [tree, recently]))
        : write(join("or", limited.map((terms) => join("and", terms))));
  const alternatives = limited.flatMap(readWords).map(assign);
  return {
    parsed: { normalized, alternatives: alternatives.map(describe), errors, warnings },
    alternatives,
    address: parseAddress(text.replace(/[\s()]/g, ""))?.text,
  };
}

const recently: SampleTerm = {
  filter: lookup("last_seen")!,
  negated: false,
  values: [],
  bounds: [{ op: "<", value: `${windowDays}d` }],
  implied: true,
};

function reachesBack(terms: SampleTerm[]): boolean {
  return terms.some((t) => t.filter.anyAge || pinpoints(t));
}

class Reader {
  errors: Issue[] = [];
  warnings: Issue[] = [];
  private at = 0;
  /** How many there were so far, with or without mistakes. */
  private terms = 0;
  private spans = new Map<SampleTerm, [number, number]>();
  /** Set once it's no use to go on. */
  private stopped = false;

  constructor(private text: string) {}

  private fail(code: string, start: number, end: number, message: string, hint?: string) {
    this.errors.push({ code, start, end, message, hint });
  }

  private take(pattern: RegExp): string {
    pattern.lastIndex = this.at;
    const found = pattern.exec(this.text)?.[0] ?? "";
    this.at += found.length;
    return found;
  }

  private next(pattern: RegExp): boolean {
    pattern.lastIndex = this.at;
    return pattern.test(this.text);
  }

  all(depth: number): Node {
    const kids: Node[] = [];
    let and = -1;
    for (;;) {
      this.take(/\s*/y);
      const start = this.at;
      if (this.at >= this.text.length || (depth > 0 && this.next(/\)/y))) break;
      if (this.take(/\)/y)) {
        this.fail("syntax", start, this.at, "This parenthesis closes nothing");
        continue;
      }
      const op = this.take(/(?:AND|OR)(?=[\s()"]|$)/y);
      if (op === "AND" && kids.length > 0 && and < 0) {
        and = start;
        continue;
      }
      if (op) {
        this.fail("syntax", start, this.at, `${op} needs a term on both sides`, `to search for the word itself, write "${op}" in quotes`);
        continue;
      }
      and = -1;
      kids.push(this.any(depth));
    }
    if (and >= 0) this.fail("syntax", and, and + 3, "AND needs a term on both sides");
    return join("and", kids);
  }

  private any(depth: number): Node {
    const kids = [this.one(depth)];
    for (;;) {
      this.take(/\s*/y);
      const start = this.at;
      if (!this.take(/OR(?=[\s()"]|$)/y)) break;
      this.take(/\s*/y);
      if (this.at >= this.text.length || this.next(/\)|(?:AND|OR)(?=[\s()"]|$)/y)) {
        this.fail("syntax", start, start + 2, "OR needs a term on both sides");
        break;
      }
      kids.push(this.one(depth));
    }
    return join("or", kids);
  }

  private one(depth: number): Node {
    this.terms++;
    const start = this.at;
    const nothing: Node = { op: "and", kids: [] };
    const not = this.take(/NOT(?=[\s()"]|$)\s*/y) !== "";
    if (not && (this.at >= this.text.length || this.next(/\)|(?:AND|OR)(?=[\s()"]|$)/y))) {
      this.fail("syntax", start, start + 3, "NOT needs a term after it", 'to search for the word itself, write "NOT" in quotes');
      return nothing;
    }
    const negated = not || this.take(/-/y) !== "";
    if (negated && (this.at >= this.text.length || this.next(/[\s)]/y))) {
      this.fail("syntax", start, this.at, "This minus has nothing to exclude", "write it right before the term, like -port:22");
      return nothing;
    }
    if (negated && this.next(/-/y)) {
      this.take(/-+/y);
      this.fail("syntax", start, this.at, "One minus is enough", "to search for text that starts with a minus, put it in quotes");
      this.take(term);
      return nothing;
    }
    const open = this.at;
    if (this.take(/\(/y)) {
      if (depth >= maxDepth) {
        this.fail("too_complex", open, this.at, `Parentheses are nested more than ${maxDepth} deep`);
        this.at = this.text.length;
        this.stopped = true;
        return nothing;
      }
      const empty = this.next(/\s*\)/y);
      const terms = this.terms;
      const inside = empty ? nothing : this.all(depth + 1);
      if (this.take(/\s*\)/y)) {
        if (this.terms === terms) this.fail("syntax", start, this.at, "There's nothing inside these parentheses");
      } else if (!this.stopped) this.fail("syntax", start, open + 1, "This parenthesis is never closed");
      return negated ? this.without(start, inside) : inside;
    }
    const one = this.term(start, negated);
    if (one) this.spans.set(one, [start, this.at]);
    return one ?? nothing;
  }

  /** Excludes what's in parentheses. Of several alternatives, none may be there. */
  private without(start: number, inside: Node): Node {
    const nothing: Node = { op: "and", kids: [] };
    if (this.errors.length > 0) return nothing;
    const none: SampleTerm[] = [];
    for (const all of expand(inside)) {
      const group = (message: string, hint: string) => {
        const spans = all.flatMap((t) => this.spans.get(t) ?? []);
        this.fail("negated_group", Math.min(...spans), Math.max(...spans), message, hint);
      };
      if (all.length === 1 && !all[0]!.negated) {
        none.push({ ...all[0]!, negated: true, apart: all[0]!.filter === freeText || all[0]!.filter.subject !== "device" });
        continue;
      }
      if (all.length === 1) {
        group("A minus before the parentheses and another one inside cancel each other out", "leave out both of them");
        return nothing;
      }
      const terms = all.map((t) => (t.filter === freeText ? { ...t, filter: says } : t));
      const { device, present, absent } = assign(terms);
      if (device.length > 0 || present.length !== 1 || absent.length > 0 || terms.some((t) => t.apart) || terms.every((t) => t.filter === says)) {
        group("A minus before parentheses excludes one thing, such as a service, and these filters aren't about the same one", "give each of them a minus and parentheses of its own");
        return nothing;
      }
      const first = terms.find((t) => !t.negated && t.filter !== says) ?? terms.find((t) => !t.negated)!;
      none.push({ ...first, negated: true, apart: true, with: terms.filter((t) => t !== first) });
    }
    for (const term of none) this.spans.set(term, [start, this.at]);
    return join("and", none);
  }

  private term(start: number, negated: boolean): SampleTerm | undefined {
    if (this.next(/"/y)) {
      const value = this.quoted();
      return value === undefined || !this.ends() ? undefined : this.words(start, `"${value}`, negated);
    }
    const at = this.at;
    const word = this.take(/[^\s()"]+/y);
    const address = this.next(/"/y) ? undefined : addressFilter(word);
    if (address) return this.build(address, start, negated, word.split(",").map((value) => ({ value, at, end: this.at })));
    const colon = word.indexOf(":");
    if (colon < 0) {
      if (!this.ends()) return undefined;
      const hint = operators[word.toUpperCase()];
      if (hint && !negated) this.warnings.push({ code: "looks_like_operator", start: at, end: this.at, message: `"${word}" is searched for as a word`, hint });
      if (word.includes("*")) this.wildcard(at);
      return this.words(start, word, negated);
    }
    const name = word.slice(0, colon);
    this.at = at + colon + 1;
    const values: Written[] = [];
    do {
      const from = this.at;
      const op = this.take(/<=|>=|<|>/y) as Op | "";
      const quoted = this.next(/"/y);
      const value = quoted ? this.quoted() : this.take(/[^\s()",]+/y);
      if (value === undefined) return undefined;
      if (value === "" && !quoted) {
        this.take(term);
        this.fail("bad_value", start, this.at, `${name}: is missing a value`, this.at < this.text.length ? "leave out the space, or put the value in quotes" : undefined);
        return undefined;
      }
      values.push({ op: op || undefined, value, at: from, end: this.at, quoted });
    } while (this.take(/,/y));
    if (!this.ends()) return undefined;
    const found = lookup(name);
    // An address can be a range as well.
    const filter = found?.name === "ip" && values.some((v) => !parseAddress(v.value)) && values.every((v) => !v.op && parseNetwork(v.value)) ? lookup("net") : found;
    if (filter) return this.build(filter, start, negated, values);
    this.unknown(name, at, at + colon);
    return undefined;
  }

  /** Checks that a term ends here, and goes to where it does if not. */
  private ends(): boolean {
    if (this.at >= this.text.length || this.next(/[\s()]/y)) return true;
    const start = this.at;
    this.take(term);
    this.fail("syntax", start, this.at, "Quoted text has to stand on its own", "put quotes around all of the text, and a space between terms");
    return false;
  }

  private wildcard(start: number, end = this.at) {
    this.warnings.push({ code: "wildcard", start, end, message: "* isn't a wildcard, so it's taken as it is", hint: "words and domains already match without one" });
  }

  private quoted(): string | undefined {
    const start = this.at;
    const found = this.take(/"(?:\\["\\]|[^"])*"/y);
    // A page shows a character that can't be seen as \u and its number, and it can be pasted like that.
    if (found) return found.slice(1, -1).replace(/\\(?:(["\\])|u([0-9a-f]{4}))/gi, (_, one: string | undefined, code: string) => one ?? String.fromCharCode(parseInt(code, 16)));
    this.at = this.text.length;
    this.fail("syntax", start, this.at, "This quote is never closed", 'to search for a quote itself, write \\"');
    return undefined;
  }

  private words(start: number, value: string, negated: boolean): SampleTerm | undefined {
    // One in quotes begins with one, as in a filter for names.
    if (/[\p{L}\p{Nd}]/u.test(value)) return { filter: freeText, negated, values: [value], bounds: [], implied: false };
    this.fail("nothing_to_find", start, this.at, `"${value.replace(/^"/, "")}" has no letters or digits to search for`);
    return undefined;
  }

  private unknown(name: string, start: number, end: number) {
    const lower = name.toLowerCase();
    if (later[lower]) {
      this.fail("not_available", start, end, `${lower}: isn't available yet; it comes with ${later[lower]}`);
    } else if (dropped.includes(lower)) {
      this.fail("dropped_filter", start, end, `There's no ${lower}: filter here, unlike in Shodan`, "LAN equivalents are site:, vlan: and vendor:");
    } else {
      this.fail("unknown_filter", start, end, `There's no filter called "${name}"`, "to search for text with a colon in it, put it in quotes");
    }
  }

  private build(filter: SampleFilter, start: number, negated: boolean, given: Written[]): SampleTerm | undefined {
    // port:1-1024 is two comparisons.
    const [, from, to] = (given.length === 1 && !given[0]!.op && /^(port|vlan|http\.status)$/.test(filter.name) && /^(\d+)-(\d+)$/.exec(given[0]!.value)) || [];
    const written: Written[] = from && to && Number(from) <= Number(to) ? [{ ...given[0]!, op: ">=", value: from }, { ...given[0]!, op: "<=", value: to }] : given;
    const compared = written.filter((v) => v.op).length;
    if (compared > 0 && !filter.comparable) {
      this.fail("no_comparison", start, this.at, `${filter.name}: can't be compared with < or >`, "if the value really starts with < or >, put it in quotes");
      return undefined;
    }
    if (compared > 0 && compared < written.length) {
      this.fail("mixed_list", start, this.at, `${filter.name}: can't mix values and comparisons in one list`, "commas between values mean any of them, and between comparisons all of them");
      return undefined;
    }
    // The commas of a fingerprint are part of it, unless its parts are quoted.
    const whole = filter.name === "dhcp.fingerprint" && !written.some((v) => v.quoted);
    const values = whole
      ? [{ value: written.map((v) => v.value).join(","), at: written[0]!.at, end: written.at(-1)!.end }]
      : written.flatMap((v) => {
          const all = valuesCalled(filter.name, v.value) ?? [];
          return all.length > 1 ? all.map((value) => ({ ...v, value })) : [v];
        });
    const built: SampleTerm = { filter, negated, values: [], bounds: [], implied: false };
    const mistakes = this.errors.length;
    for (const { op, value: written, at, end, quoted } of values as Written[]) {
      const value = filter.type === "name" && !quoted ? written.replace(/^\*\./, "") : written; // a domain finds what's in it
      const read = readValue(filter, value, op !== undefined);
      if (typeof read !== "string") {
        this.fail("bad_value", at, end, `${filter.name}: ${read.wants}, not "${value}"`);
        continue;
      }
      if (!quoted && value.includes("*")) this.wildcard(at, end);
      if (op) {
        if (!built.bounds.some((b) => b.op === op && b.value === read)) built.bounds.push({ op, value: read });
      } else {
        // Quotes make it whole words, so they stay. Without them, there can't be any in it.
        const kept = (filter.type === "part" || forVersions.test(filter.name)) && quoted ? `"${read}` : read;
        if (!built.values.includes(kept)) built.values.push(kept);
      }
    }
    return this.errors.length > mistakes ? undefined : built;
  }
}

/** The rest of a term, whatever is wrong with it. */
const term = /(?:"(?:\\["\\]|[^"])*"?|[^\s()"])+/y;

/** A value as it's in the query, and where. */
interface Written {
  op?: Op;
  value: string;
  at: number;
  end: number;
  quoted?: boolean;
}

const operators: Record<string, string> = {
  OR: "write OR in capitals to look for either of two terms",
  AND: "a space already means both terms",
  NOT: "write a minus right before a term to exclude it",
};

function addressFilter(word: string): SampleFilter | undefined {
  const parts = word.split(",");
  if (parts.every((p) => parseAddress(p))) return lookup("ip");
  if (parts.every((p) => parseNetwork(p))) return lookup("net");
  if (parts.every((p) => (p.length > 12 && parseMac(p)) || (p.includes(":") && parseMacPart(p)))) return lookup("mac");
  return undefined;
}

function readValue(filter: SampleFilter, value: string, compared: boolean): string | { wants: string } {
  switch (filter.type) {
    case "int": {
      if (filter.name === "port.speed") {
        const [, size, unit] = /^([\d.]+)([mg]?)$/i.exec(value) ?? [];
        const n = Math.round(Number(size) * (unit?.toLowerCase() === "g" ? 1000 : 1) * 1000) / 1000;
        return Number.isInteger(n) && n >= 1 && n <= 1e7 ? String(n) : { wants: "takes a speed in Mbit/s such as 100, or one such as 2.5G" };
      }
      const [least, most] = filter.name === "port" ? [0, 65535] : filter.name === "port.errors" ? [1, 2 ** 31 - 1] : [-(2 ** 31), 2 ** 31 - 1]; // hashes use all of it
      const n = /^[-+]?\d+$/.test(value) ? Number(value) : NaN;
      return n >= least && n <= most ? String(n) : { wants: `takes a number from ${least} to ${most}` };
    }
    case "bool":
      return /^(true|yes|1)$/i.test(value) ? "true" : /^(false|no|0)$/i.test(value) ? "false" : { wants: "takes true or false" };
    case "ip":
      return parseAddress(value)?.text ?? { wants: "takes an IP address" };
    case "net":
      return parseNetwork(value)?.text ?? { wants: "takes a range such as 192.0.2.0/24" };
    case "mac":
      return parseMacPart(value) ?? { wants: "takes a MAC address such as 00:00:5e:00:53:01, or two or more of its pairs such as 53:01" };
    case "time":
      if (filter.name === "uptime") return (/^\d+[mhdw]?$/.test(value) && readTime(value.replace(/\d$/, "$&d"), compared)) || { wants: "takes a number of days such as >365" };
      return readTime(value, compared) ?? { wants: "takes a date such as >2026-12-01 or an age such as <7d" };
    case "name":
      return value.replace(/^[.\s]+|[.\s]+$/g, "") || { wants: "takes a name" };
    case "words":
    case "text":
    case "part":
    case "everything":
      return /[\p{L}\p{Nd}]/u.test(value) ? value : { wants: "takes something with letters or digits" };
    default: {
      const known = valuesCalled(filter.name, value)?.[0] ?? filter.values.find((v) => v.toLowerCase() === value.trim().toLowerCase());
      if (known) return known;
      if (filter.values.length > 0) return { wants: `is one of ${filter.values.join(", ")}` };
      return value.trim() || { wants: "takes a value" };
    }
  }
}

const perDay: Record<string, number> = { m: 1440, h: 24, d: 1, w: 1 / 7 };

/** A time as the server writes it: in UTC, and as exactly as it was asked for. */
function readTime(value: string, compared: boolean): string | undefined {
  const age = /^(\d+)([mhdw])$/.exec(value);
  if (age) return compared && Number(age[1]) <= 36_500 * perDay[age[2]!]! ? value : undefined;
  const written = /^(\d{4}-\d\d-\d\d)(?:T\d\d:\d\d(:\d\d(?:\.\d+)?)?(Z|[-+]\d\d:\d\d)?)?$/i.exec(value);
  if (!written) return undefined;
  const [all, day, seconds, zone] = written;
  const time = new Date(all === day || zone ? all.toUpperCase() : `${all.toUpperCase()}Z`);
  if (Number.isNaN(time.getTime()) || time.getUTCFullYear() < 1970) return undefined;
  if (all === day) return day;
  const text = time.toISOString();
  return seconds === undefined ? `${text.slice(0, 16)}Z` : text.replace(".000Z", "Z");
}

function join(op: "and" | "or", kids: Node[]): Node {
  const flat = kids.flatMap((k) => ("op" in k && (k.op === op || k.kids.length === 0) ? k.kids : [k]));
  return flat.length === 1 ? flat[0]! : { op, kids: flat };
}

function expand(node: Node): SampleTerm[][] {
  if (!("op" in node)) return [[node]];
  if (node.op === "or") return node.kids.flatMap(expand);
  return node.kids.reduce<SampleTerm[][]>(
    (ways, kid) => ways.flatMap((before) => expand(kid).map((after) => [...before, ...after])),
    [[]],
  );
}

/**
 * By itself, a bare word is what the device is called, or what one of its services says. Next to a filter on services, those
 * are two alternatives. One that's excluded there is only about the service.
 */
function readWords(terms: SampleTerm[]): SampleTerm[][] {
  if (!terms.some((t) => !t.implied && !t.apart && /^(service|vulnerability)$/.test(t.filter.subject))) return [terms];
  return terms.reduce<SampleTerm[][]>(
    (ways, term) => {
      const as = (filter: SampleFilter) => ways.map((before) => [...before, { ...term, filter }]);
      if (term.filter !== freeText || term.apart) return as(term.filter);
      return term.negated ? as(says) : [...as(called), ...as(says)];
    },
    [[]],
  );
}

function write(node: Node): string {
  if (!("op" in node)) return writeTerm(node);
  return node.kids
    .map((k) => ("op" in k ? `(${write(k)})` : writeTerm(k)))
    .join(node.op === "or" ? " OR " : " ");
}

export function writeTerm(term: SampleTerm): string {
  if (term.apart && term.negated) return `-(${[{ ...term, negated: false }, ...(term.with ?? [])].map(writeTerm).join(" ")})`;
  const quote = (v: string) => `"${v.replace(/[\\"]/g, "\\$&")}"`;
  const plain = (v: string) => {
    if (forVersions.test(term.filter.name)) return v.startsWith('"') ? quote(v.slice(1)) : v;
    if (/^(part|plain)$/.test(term.filter.type) || term.filter === says) return v.startsWith('"') ? quote(v.slice(1)) : v;
    return term.filter.type === "mac" || /^[\p{L}\p{Nd}_][\p{L}\p{Nd}_./+:@-]*$/u.test(v) ? v : quote(v);
  };
  const minus = term.negated ? "-" : "";
  if (term.filter.name === "") return minus + plain(term.values[0]!);
  // It has commas of its own, so without quotes two short ones would read as one.
  const values = [...term.values.map(term.filter.name === "dhcp.fingerprint" ? quote : plain), ...term.bounds.map((b) => b.op + b.value)];
  return `${minus}${term.filter.name}:${values.join(",")}`;
}

/** An object that terms are still being added to. */
interface Draft {
  subject?: SampleObject["subject"];
  terms: SampleTerm[];
  inside: Draft[];
  current: Partial<Record<string, Draft>>;
}

const draft = (subject?: SampleObject["subject"]): Draft => ({ subject, terms: [], inside: [], current: {} });

const open = (holder: Draft, subject: SampleObject["subject"]): Draft => {
  const one = draft(subject);
  holder.inside.push(one);
  holder.current[subject] = one;
  return one;
};

/** Whether a term asks for particular devices, by an address of theirs. */
const pinpoints = (t: SampleTerm) => /^(ip|mac)$/.test(t.filter.name) && !t.negated && t.values.length > 0 && !(t.filter.type === "mac" && t.values.some(isMacPart));

/** Searches leave visitors out, unless they say something about them or ask for particular devices. */
export const findsVisitors = ({ device, present }: SampleAlternative): boolean =>
  device.some((t) => t.filter.name === "visitor" || pinpoints(t)) || present.some((o) => o.terms.some(pinpoints));

/** Works out which address, service or vulnerability each term is about, reading from left to right. */
function assign(terms: SampleTerm[]): SampleAlternative {
  const device = draft();
  const apart: SampleObject[] = [];
  for (const term of terms) {
    if (term.apart && term.filter.subject !== "device") {
      apart.push(...assign([{ ...term, negated: false, apart: false, with: undefined }, ...(term.with ?? [])]).present);
      continue;
    }
    const { subject, single } = term.filter;
    if (subject === "device") {
      add(device, term);
      continue;
    }
    const holder = subject === "vulnerability" ? (device.current.service ?? open(device, "service")) : device;
    let one = holder.current[subject] ?? open(holder, subject);
    // One object can't have two values for this, so it's about another one.
    if (single && !term.negated && term.values.length > 0 && one.terms.some((t) => t.filter === term.filter && !t.negated && t.values.length > 0)) one = open(holder, subject);
    add(one, term);
  }
  const { present, absent } = settle(device);
  return { device: device.terms, present, absent: [...absent, ...apart] };
}

const above = ({ op }: SampleTerm["bounds"][number]) => op.startsWith(">");

/** Several comparisons of a number are one range. */
function tighten(filter: SampleFilter, bounds: SampleTerm["bounds"]): SampleTerm["bounds"] {
  if (filter.type !== "int") return bounds;
  const end = (side: SampleTerm["bounds"], sign: number) =>
    side.toSorted((a, b) => sign * (Number(b.value) - Number(a.value)) || a.op.length - b.op.length).slice(0, 1);
  return [...end(bounds.filter(above), 1), ...end(bounds.filter((b) => !above(b)), -1)];
}

function add(to: Draft, term: SampleTerm) {
  const next = { ...term, bounds: tighten(term.filter, term.bounds) };
  const same = to.terms.findIndex((t) => t.filter === term.filter && !t.negated && t.bounds.length > 0);
  if (term.negated || term.bounds.length === 0 || same < 0) to.terms.push(next);
  else to.terms[same] = { ...to.terms[same]!, bounds: tighten(term.filter, [...to.terms[same]!.bounds, ...term.bounds]) };
}

const affirms = (one: Draft): boolean => one.terms.some((t) => !t.negated) || one.inside.some(affirms);

/**
 * Turns drafts into objects that have to be there, and that mustn't. A term with a minus is about its
 * object if that has to be there anyway and could have had the value. Otherwise there's no such object.
 */
function settle(holder: Draft): Pick<SampleObject, "present" | "absent"> {
  const out: Pick<SampleObject, "present" | "absent"> = { present: [], absent: [] };
  const no = (subject: SampleObject["subject"], term: SampleTerm) => out.absent.push({ subject, terms: [{ ...term, negated: false }], present: [], absent: [] });
  for (const one of holder.inside) {
    const subject = one.subject!;
    const inside = settle(one);
    if (!affirms(one)) {
      for (const term of one.terms) no(subject, term);
      for (const part of inside.absent) out.absent.push({ subject, terms: [], present: [part], absent: [] });
      continue;
    }
    const kept: SampleTerm[] = [];
    for (const term of one.terms) {
      const [stays, impossible] = divide(one, term);
      if (stays) kept.push(stays);
      if (impossible) no(subject, impossible);
    }
    out.present.push({ subject, terms: kept, ...inside });
  }
  return out;
}

/** What a term with a minus excludes, by whether its object could have it apart from that. */
function divide(one: Draft, term: SampleTerm): [stays?: SampleTerm, impossible?: SampleTerm] {
  if (!term.negated || !term.filter.single) return [term];
  const fixed = one.terms.filter((t) => !t.negated && t.filter.single && related(t.filter, term.filter));
  if (term.bounds.length > 0) {
    const fits = (t: SampleTerm) => (t.bounds.length > 0 ? !empty(term.filter, [...t.bounds, ...term.bounds]) : t.values.some((v) => within(term.filter, term.bounds, v)));
    return fixed.every(fits) ? [term] : [undefined, term];
  }
  const can = term.values.filter((v) => fixed.every((t) => allows(t, term.filter, v)));
  const cannot = term.values.filter((v) => !can.includes(v));
  const part = (values: string[]) => (values.length > 0 ? { ...term, values } : undefined);
  return [part(can), part(cannot)];
}

/** Whether no whole number is in a range. */
function empty(filter: SampleFilter, bounds: SampleTerm["bounds"]): boolean {
  if (filter.type !== "int") return false;
  const least = Math.max(...bounds.filter(above).map((b) => Number(b.value) + (b.op === ">" ? 1 : 0)), -Infinity);
  const most = Math.min(...bounds.filter((b) => !above(b)).map((b) => Number(b.value) - (b.op === "<" ? 1 : 0)), Infinity);
  return least > most;
}

/** Whether two filters are about the same value. */
const related = (a: SampleFilter, b: SampleFilter) => a === b || (/^(ip|net)$/.test(a.name) && /^(ip|net)$/.test(b.name));

const within = (filter: SampleFilter, bounds: SampleTerm["bounds"], value: string) =>
  filter.type === "time" ||
  bounds.every(({ op, value: end }) => {
    const [a, b] = [Number(value), Number(end)];
    return op === "<" ? a < b : op === "<=" ? a <= b : op === ">" ? a > b : a >= b;
  });

/** Whether something that a term is true of could also have another value. */
function allows(term: SampleTerm, filter: SampleFilter, value: string): boolean {
  if (term.bounds.length > 0) return within(term.filter, term.bounds, value);
  return term.values.some((mine) => {
    if (/^(ip|net)$/.test(filter.name)) {
      const [a, b] = [parseNetwork(mine)!, parseNetwork(value)!];
      return contains(a, b) || contains(b, a);
    }
    if (/^(words|text)$/.test(filter.type)) return ` ${split(mine)} `.includes(` ${split(value)} `) || ` ${split(value)} `.includes(` ${split(mine)} `);
    if (forVersions.test(filter.name)) return isVersion(mine.replace(/^"/, ""), value) || isVersion(value.replace(/^"/, ""), mine);
    // What's http and uses TLS is http too.
    const same = (v: string) => (filter.name === "protocol" ? v.replace(withTLS, "") : v).toLowerCase();
    return same(mine) === same(value);
  });
}

const split = (text: string) => (text.toLowerCase().match(/[\p{L}\p{Nd}]+/gu) ?? []).join(" ");

function describe({ device, present, absent }: SampleAlternative): Alternative {
  const term = (t: SampleTerm) => ({ text: writeTerm(t), filter: t.filter.name, implied: t.implied, ...(t.filter === called && { called: true }) });
  const object = (o: SampleObject): QueryObject => ({
    subject: o.subject,
    // The sample has nothing suppressed in its searches, so it has no filter for that, only what the server adds.
    terms: [...o.terms.map(term), ...(o.subject === "vulnerability" ? [{ text: "vuln.suppressed:false", filter: "vuln.suppressed", implied: true }] : [])],
    present: o.present.map(object),
    absent: o.absent.map(object),
  });
  return { device: device.map(term), present: present.map(object), absent: absent.map(object) };
}
