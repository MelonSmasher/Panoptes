import type { Field, KeyKind, Param, ProblemKind, ProgramCall } from "./types";

// As much of an OpenAPI file as ours has.
interface Schema {
  $ref?: string;
  type?: string | string[];
  format?: string;
  anyOf?: Schema[];
  items?: Schema;
  properties?: Record<string, Schema>;
  required?: string[];
  enum?: (string | number)[];
  default?: string | number;
  minimum?: number;
  maximum?: number;
  description?: string;
}

interface Response {
  description: string;
  content?: Record<string, { schema: Schema; example?: unknown }>;
  "x-codes"?: Record<string, string>;
  "x-columns"?: { by: string; of: Record<string, string[]> };
}

interface Operation {
  operationId: string;
  summary: string;
  security: Record<string, string[]>[];
  parameters?: { name: string; in: "path" | "query" | "header"; description: string; required?: boolean; schema: Schema; example?: string | number; "x-query"?: boolean }[];
  requestBody?: { content: Record<string, { schema: Schema; example: Record<string, unknown> }> };
  responses: Record<string, Response>;
}

export interface OpenApi {
  paths: Record<string, Record<string, Operation>>;
  components: { schemas: Record<string, Schema> };
}

const json = "application/json";

/** The calls in the file, in its order. */
export function callsOf(file: OpenApi): ProgramCall[] {
  const resolve = (schema: Schema): Schema => (schema.$ref ? file.components.schemas[schema.$ref.slice("#/components/schemas/".length)]! : schema);

  function fieldsOf(schema: Schema, above: string): Field[] {
    const { properties = {}, required = [] } = resolve(schema);
    return Object.entries(properties).flatMap(([name, is]) => {
      const { type, below } = kindOf(is);
      const path = above + name;
      const own = { path, type, about: is.description ?? "", optional: !required.includes(name) };
      return below ? [own, ...fieldsOf(below, `${path}${type.startsWith("list") ? "[]" : ""}.`)] : [own];
    });
  }

  /** A type in words, and what it has in it if that's more than one value. */
  function kindOf(schema: Schema): { type: string; below?: Schema } {
    if (schema.anyOf) {
      const [one, ...others] = schema.anyOf.map(kindOf);
      return { type: [one!, ...others].map((k) => k.type).join(" or "), below: one!.below };
    }
    const is = resolve(schema);
    if (is.properties) return { type: "object", below: is };
    if (is.type === "array" && is.items) {
      const { type, below } = kindOf(is.items);
      return { type: `list of ${plurals[type] ?? type}`, below };
    }
    return { type: [is.type ?? "anything"].flat().map((t) => (is.format === "date-time" && t === "string" ? "time" : (names[t] ?? t))).join(" or ") };
  }

  function param(name: string, place: Param["place"], schema: Schema, about: string, { example, search = false, required = false }: { example?: unknown; search?: boolean; required?: boolean }): Param {
    const is = resolve(schema);
    const otherwise = is.default === undefined ? "" : String(is.default);
    return {
      name,
      about,
      place,
      how: search ? "search" : is.enum ? "one" : is.type === "integer" ? "number" : is.type === "array" ? "lines" : "text",
      options: (is.enum ?? []).map(String),
      min: is.minimum,
      max: is.maximum,
      required,
      example: Array.isArray(example) ? example.join("\n") : example === undefined ? otherwise : String(example),
      otherwise,
    };
  }

  return Object.entries(file.paths).flatMap(([path, methods]) =>
    Object.entries(methods).map(([method, call]): ProgramCall => {
      const body = call.requestBody?.content[json];
      const inBody = body ? resolve(body.schema) : {};
      const { "200": good, ...others } = call.responses;
      const columns = good!["x-columns"];
      const asJson = good!.content![json];
      const [content] = Object.values(good!.content!);
      return {
        id: call.operationId,
        method: method.toUpperCase(),
        path,
        about: call.summary,
        key: keyOf(call),
        params: [
          // A header is for programs that remember answers. This page asks anew each time.
          ...(call.parameters ?? []).flatMap((p) => (p.in === "header" ? [] : param(p.name, p.in, p.schema, p.description, { example: p.example, search: p["x-query"], required: p.required }))),
          ...Object.entries(inBody.properties ?? {}).map(([name, is]) => param(name, "body", is, is.description ?? "", { example: body!.example[name], required: inBody.required?.includes(name) })),
        ],
        fields: asJson ? fieldsOf(asJson.schema, "") : [],
        columns: columns && { by: columns.by, of: Object.entries(columns.of).map(([value, names]) => ({ value, names })) },
        problems: Object.entries(others).flatMap(([status, response]) => problemsOf(Number(status), response)),
        example: { json: asJson !== undefined, body: asJson ? JSON.stringify(asJson.example) : String(content!.example) },
      };
    }),
  );
}

const names: Record<string, string> = { string: "text", integer: "number", boolean: "true or false" };
const plurals: Record<string, string> = { text: "texts", number: "numbers", object: "objects", time: "times" };

const keyOf = ({ security }: Operation): KeyKind => ("lookupKey" in (security[0] ?? {}) ? "lookup" : "search");

/** An answer like 304 is no problem. */
function problemsOf(status: number, { description, "x-codes": codes }: Response): ProblemKind[] {
  if (status < 400) return [];
  return codes ? Object.entries(codes).map(([code, about]) => ({ status, code, about })) : [{ status, about: description.replace(/\.$/, "") }];
}
