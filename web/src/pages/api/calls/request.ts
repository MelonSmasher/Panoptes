import type { ProgramCall } from "../data/types";

/** What's in the form, by the name of each parameter. */
export type Values = Record<string, string>;

interface Request {
  /** Those in the path and behind the question mark. */
  values: Values;
  /** The JSON that goes along, or nothing. */
  body: string;
}

/** What to send for what's filled in. What's empty, or what it would be anyway, is left out. */
export function requestOf({ params }: ProgramCall, filled: Values): Request {
  const given = params.map((p) => ({ ...p, value: (filled[p.name] ?? "").trim() })).filter(({ value, required, otherwise }) => required || (value !== "" && value !== otherwise));
  const body = given.filter((p) => p.place === "body");
  return {
    values: Object.fromEntries(given.filter((p) => p.place !== "body").map((p) => [p.name, p.value])),
    body: params.some((p) => p.place === "body") ? plain(Object.fromEntries(body.map((p) => [p.name, p.how === "lines" ? linesOf(p.value) : p.value]))) : "",
  };
}

const linesOf = (text: string) => text.split(/[\n,]/).map((line) => line.trim()).filter((line) => line !== "");

/** JSON that has nothing in it but what's on every keyboard, so that nothing hides in it. */
const plain = (value: unknown) => JSON.stringify(value).replace(/[^\x20-\x7e]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);

/** The command that does the same as "Send". It's for a shell, whatever is in the values. */
export function curlOf(call: ProgramCall, { values, body }: Request, origin: string, key = "YOUR_KEY"): string {
  const inPath = new Set(call.params.filter((p) => p.place === "path").map((p) => p.name));
  // The names in braces are ours, and nothing else has any.
  const path = call.path
    .split(/\{(\w+)\}/)
    .map((part, i) => (i % 2 === 1 ? encodeURIComponent(values[part] ?? "") : encodeURI(part)))
    .join("");
  const asked = Object.entries(values)
    .filter(([name]) => !inPath.has(name))
    .map(([name, value]) => `${encodeURIComponent(name)}=${encodeURIComponent(value).replace(/%(3A|2C|2F)/g, decodeURIComponent)}`)
    .join("&");
  const url = `${origin}${path}${asked && `?${asked}`}`;
  return ["curl", `-H ${quoted(`Authorization: Bearer ${key}`)}`, ...(body ? [`-H ${quoted("Content-Type: application/json")}`, `-d ${quoted(body)}`] : []), quoted(url)].join(" ");
}

/** A shell takes whatever is between two of these as it is, except for one of them. */
const quoted = (text: string) => `'${text.replaceAll("'", `'\\''`)}'`;
