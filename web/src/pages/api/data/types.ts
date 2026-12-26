/** The calls that people's own programs can make, and a way to try them. */
export interface ProgramsApi {
  calls(signal?: AbortSignal): Promise<ProgramCall[]>;
  /** Where the OpenAPI file is that they're from. */
  file: string;
  /** Makes a call as a key with these rights would. */
  tryCall(trial: Trial): Promise<Answer>;
}

/** What a key is for. A key for one is worth nothing for the other. */
export type KeyKind = "search" | "lookup";

export interface ProgramCall {
  id: string;
  method: string;
  path: string;
  about: string;
  key: KeyKind;
  params: Param[];
  /** What it answers if all goes well, as far down as it goes. */
  fields: Field[];
  /** The columns, if that's a file. They go by the value of a parameter. */
  columns?: { by: string; of: { value: string; names: string[] }[] };
  problems: ProblemKind[];
  /** What an answer looks like. */
  example: Content;
}

/** What's in an answer. */
export interface Content {
  /** Set if it's JSON, and not a file. */
  json: boolean;
  /** As it came. What's in it can be from any device on the network. */
  body: string;
}

export interface Param {
  name: string;
  about: string;
  /** Where it goes: into the path, behind the question mark, or into the body. */
  place: "path" | "query" | "body";
  /** How it's filled in: a search, a number, one of a few, one on each line, or as it is. */
  how: "search" | "number" | "one" | "lines" | "text";
  options: string[];
  min?: number;
  max?: number;
  required: boolean;
  /** What's filled in at first. */
  example: string;
  /** What it is without one. */
  otherwise: string;
}

export interface Field {
  /** Where it is, such as "devices[].site.name". */
  path: string;
  type: string;
  about: string;
  /** Set if it isn't always there. */
  optional: boolean;
}

export interface ProblemKind {
  status: number;
  /** Not set for a call that has none. */
  code?: string;
  about: string;
}

/** What a key can get to see besides. Each of the two kinds has some of them. */
export type Sight = "services" | "vulnerabilities" | "notes";

export interface Trial {
  id: string;
  /** Those in the path and behind the question mark. */
  values: Record<string, string>;
  body: string;
  sees: Sight[];
}

export interface Answer extends Content {
  status: number;
  /** Set if that's only the beginning of a file. */
  cut: boolean;
  headers: { name: string; value: string }[];
  tookMs: number;
}
