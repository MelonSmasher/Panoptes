import { Link } from "react-router";
import { ErrorNotice } from "../../../shell/Notice";
import { visible } from "../../../text/untrusted";
import { useFilterIndex } from "../data/queries";
import type { Alternative, Issue, ParsedQuery, QueryObject, Term } from "../data/types";
import { Highlighted } from "./Highlighted";
import "./explanation.css";

interface Props {
  query: string;
  parsed?: ParsedQuery;
  error?: unknown;
}

/** Says what a query means, the way the server read it. */
export function Explanation({ query, parsed, error }: Props) {
  if (!query.trim()) {
    return (
      <p>
        Type words to look for in what devices are called and in what their services say, or a filter such as <Example query="vendor:apple" /> or{" "}
        <Example query="port:631" />. An empty search lists every device seen lately. <Link to="/filters">See every filter</Link>
      </p>
    );
  }
  if (error) return <ErrorNotice error={error} />;
  if (!parsed) return <p>Reading the query…</p>;
  if (parsed.errors.length > 0) {
    return (
      <div className="explanation">
        <Issues issues={parsed.errors} query={query} />
        <p>
          <Link to="/filters">See every filter</Link>
        </p>
      </div>
    );
  }
  return (
    <div className="explanation">
      <Issues issues={parsed.warnings} query={query} />
      {parsed.alternatives.map((way, i) => (
        <Way key={i} way={way} intro={i === 0 ? "Finds devices where" : "or where"} />
      ))}
      <p className="explanation__normalized">
        In full: <Example query={parsed.normalized} />. <Link to="/filters">See every filter</Link>
      </p>
    </div>
  );
}

function Example({ query }: { query: string }) {
  return <Highlighted query={query} filters={useFilterIndex()} />;
}

const nouns: Record<QueryObject["subject"], [article: string, noun: string]> = {
  binding: ["an", "address"],
  service: ["a", "service"],
  location: ["a", "switch port"],
  vulnerability: ["a", "vulnerability"],
};

function Way({ way, intro }: { way: Alternative; intro: string }) {
  return (
    <div>
      <h3>{intro}</h3>
      <ul className="explanation__parts">
        {way.device.map((term, i) => (
          <li key={i}>
            <OfDevice term={term} />
            {term.implied && <span className="explanation__implied"> (added unless you say otherwise)</span>}
          </li>
        ))}
        {way.present.map((object, i) => (
          <li key={`+${i}`}>
            {object.terms.length > 1 ? "the same" : nouns[object.subject][0]} <Matches object={object} />
          </li>
        ))}
        {way.absent.map((object, i) => (
          <li key={`-${i}`}>
            no <Matches object={object} />
          </li>
        ))}
        {way.device.length + way.present.length + way.absent.length === 0 && <li>anything goes</li>}
      </ul>
    </div>
  );
}

/** What a term says about the device itself. A bare word can also be about one of its services. */
function OfDevice({ term }: { term: Term }) {
  if (term.filter !== "") return <>the device matches <Terms terms={[term]} /></>;
  const not = term.text.startsWith("-");
  const word = <Terms terms={[{ ...term, text: term.text.replace(/^-\((.*)\)$|^-/, "$1") }]} />;
  const where = "its names, its notes, its tags, its MAC addresses, who made it or its model";
  if (term.called) return <>{word} is {not && "not "}in {where}</>;
  return not ? <>{word} is not in {where}, and none of its services says it</> : <>{word} is in {where}, or one of its services says it</>;
}

/** What an object has to match, and what it has to have in turn. The article comes before this. */
function Matches({ object: { subject, terms, present = [], absent = [] } }: { object: QueryObject }) {
  const inside = [
    ...present.map((object) => ({ object, has: `has ${nouns[object.subject][0]}` })),
    ...absent.map((object) => ({ object, has: "has no" })),
  ];
  return (
    <>
      {nouns[subject][1]}
      {terms.length > 0 && (
        <>
          {terms.length > 1 ? " matches all of " : " matches "}
          <Terms terms={terms} />
        </>
      )}
      {inside.map(({ object, has }, i) => (
        <span key={i}>
          {i > 0 || terms.length > 0 ? " and " : " "}
          {has} {nouns[object.subject][1]} that matches <Terms terms={object.terms} />
        </span>
      ))}
    </>
  );
}

function Terms({ terms }: { terms: Term[] }) {
  return <Example query={terms.map((t) => t.text).join(" ")} />;
}

/** The mistakes or warnings in a query, each with the part it's about. */
export function Issues({ issues, query }: { issues: Issue[]; query: string }) {
  if (issues.length === 0) return null;
  return (
    <ul className="issues">
      {issues.map((issue, i) => (
        <li key={i}>
          <strong>{visible(issue.message)}.</strong> {issue.hint && <>{sentence(visible(issue.hint))} </>}
          <span className="issues__where">
            In <Example query={query.slice(issue.start, issue.end)} />
          </span>
        </li>
      ))}
    </ul>
  );
}

/** Hints are written to go in parentheses, so they start small and end without a stop. */
function sentence(hint: string): string {
  return `${hint.charAt(0).toUpperCase()}${hint.slice(1)}${/[.?!]$/.test(hint) ? "" : "."}`;
}
