import { Fragment } from "react";
import { visible } from "../../../text/untrusted";
import type { Filter } from "../data/types";
import { tokenize, type Token } from "./tokens";
import "./highlight.css";

export type FilterIndex = Map<string, Filter>;

export function indexFilters(filters: Filter[]): FilterIndex {
  return new Map(filters.flatMap((f) => [f.name, ...f.aliases].map((name) => [name, f] as const)));
}

/** The class that colors a token. An unknown filter gets no color. */
export function tokenClass(token: Token, filters: FilterIndex): string {
  if (token.kind === "text") return "q-text";
  if (token.filter === undefined) return `q-${token.kind}`;
  const subject = filters.get(token.filter)?.subject ?? "unknown";
  return `q-${token.kind} q-on-${subject}`;
}

/** A query, colored as it is in the query bar. */
export function Highlighted({ query, filters }: { query: string; filters: FilterIndex }) {
  let at = 0;
  return (
    <code className="q">
      {tokenize(query).map((token) => {
        const gap = query.slice(at, token.start);
        at = token.end;
        return (
          <Fragment key={token.start}>
            {gap}
            <span className={tokenClass(token, filters)}>{visible(query.slice(token.start, token.end))}</span>
          </Fragment>
        );
      })}
    </code>
  );
}
