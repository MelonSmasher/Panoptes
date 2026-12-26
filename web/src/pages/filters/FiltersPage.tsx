import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { Link } from "react-router";
import { TextField } from "../../parts/fields";
import { Section } from "../../parts/Section";
import { ErrorNotice, Notice } from "../../shell/Notice";
import { TopBar } from "../../shell/TopBar";
import { useSearchApi } from "../search/data/context";
import { filtersQuery, useFilterIndex } from "../search/data/queries";
import type { Filter, Subject } from "../search/data/types";
import { searchPath, termFor } from "../search/query/build";
import { Highlighted } from "../search/query/Highlighted";
import { QueryBar } from "../search/query/QueryBar";
import "./filters.css";

const subjects: { subject: Subject; title: string; about: string }[] = [
  { subject: "device", title: "The device", about: "Each of these is true of the device as a whole." },
  {
    subject: "binding",
    title: "Its addresses",
    about: "All of these in a query are about the same address. Repeating one, as in ip:192.0.2.1 ip:192.0.2.2, starts another.",
  },
  {
    subject: "service",
    title: "Its services",
    about: "All of these in a query are about the same service. Repeating one starts another service. A bare word next to them is what that service says, or what the device is called.",
  },
  {
    subject: "location",
    title: "Where it's plugged in",
    about: "All of these in a query are about the same switch port.",
  },
  {
    subject: "vulnerability",
    title: "Its vulnerabilities",
    about: "All of these in a query are about the same vulnerability of a service.",
  },
];

/** How queries are put together, by example. */
export const rules: { query: string; means: string }[] = [
  { query: "port:22 ssh", means: "One service that's on port 22 and says ssh. A space means and." },
  { query: "port:22,2222", means: "Either port" },
  { query: "port:22 port:3389", means: "Both ports, on two services of the same device" },
  { query: "port:>1024,<6000", means: "Anything between the two" },
  { query: "vendor:apple -port:62078", means: "Devices with that vendor and nothing on that port" },
  { query: "-(product:nginx) port:80", means: "Something on port 80, and no nginx anywhere on the device. Without the parentheses, it's only what's on port 80 that isn't nginx." },
  { query: "site:office tag:printer OR tag:scanner", means: "Either tag, at that site. OR goes before the spaces around it." },
  { query: "first_seen:<7d", means: "First seen in the last seven days. Dates work too, as in >2026-01-31." },
  { query: 'mdns.name:"front desk"', means: "Quotes keep words with spaces or commas in them together" },
  { query: "status:active,stale", means: "Older devices too. Unless a query says status: or last_seen:, it covers the last 30 days." },
];

/** Every filter there is, and how to put them together. */
export default function FiltersPage() {
  const { data: filters, error, refetch } = useQuery(filtersQuery(useSearchApi()));
  const [wanted, setWanted] = useState("");
  const found = useMemo(() => filters?.filter((f) => matches(f, wanted)) ?? [], [filters, wanted]);
  return (
    <>
      <TopBar>
        <QueryBar />
      </TopBar>
      <Section title="Filters" intro="Words on their own search what devices announce. Everything else is a filter: its name, a colon and a value. Capital letters make no difference.">
        <div className="filters">
        <section aria-labelledby="rules">
          <h2 id="rules">Putting a query together</h2>
          <dl className="filters__rules">
            {rules.map(({ query, means }) => (
              <div key={query}>
                <dt>
                  <Example query={query} />
                </dt>
                <dd>{means}</dd>
              </div>
            ))}
          </dl>
        </section>
        {error && <ErrorNotice error={error} onRetry={() => void refetch()} />}
        {!filters && !error && <p role="status">Loading the filters…</p>}
        {filters && (
          <>
            <div className="filters__find">
              <TextField label="Find a filter" name="wanted" type="search" placeholder="A name, or what it's about" value={wanted} onChange={(event) => setWanted(event.target.value)} />
            </div>
            {found.length === 0 && (
              <Notice title="No filter is about that">
                <p>To find it in the names and banners of devices instead, search for it as a word.</p>
              </Notice>
            )}
            {subjects.map((s) => (
              <Group key={s.subject} {...s} filters={found.filter((f) => f.subject === s.subject)} />
            ))}
          </>
        )}
        </div>
      </Section>
    </>
  );
}

function matches({ name, aliases, doc }: Filter, wanted: string): boolean {
  const text = [name, ...aliases, doc].join(" ").toLowerCase();
  return wanted.toLowerCase().replace(/:$/, "").split(/\s+/).every((word) => text.includes(word));
}

function Group({ subject, title, about, filters }: (typeof subjects)[number] & { filters: Filter[] }) {
  if (filters.length === 0) return null;
  return (
    <section aria-labelledby={`about-${subject}`} className="filters__group">
      <h2 id={`about-${subject}`}>{title}</h2>
      <p>{about}</p>
      <ul>
        {filters.map((filter) => (
          <li key={filter.name} id={filter.name}>
            <h3>
              <code>{filter.name}</code>
              {filter.aliases.length > 0 && <span className="filters__aliases">or {filter.aliases.join(", ")}</span>}
            </h3>
            <div>
              <p>{sentence(filter.doc)}</p>
              {takes(filter) && <p className="filters__takes">{takes(filter)}</p>}
            </div>
            <Example query={exampleOf(filter)} />
          </li>
        ))}
      </ul>
    </section>
  );
}

/** A query that can be tried out by clicking it. */
function Example({ query }: { query: string }) {
  return (
    <Link className="filters__example" to={searchPath(query)}>
      <Highlighted query={query} filters={useFilterIndex()} />
    </Link>
  );
}

function takes({ type, values, comparable }: Filter): string | undefined {
  if (type === "bool") return "Takes true or false.";
  if (values.length > 0) return `Takes ${new Intl.ListFormat("en", { type: "disjunction" }).format(values)}.`;
  if (comparable) return "Takes <, <=, > and >= too.";
  return undefined;
}

/** The example that comes with the filter, which may start with a comparison. */
export function exampleOf({ name, example, comparable }: Filter): string {
  return comparable && /^[<>]/.test(example) ? `${name}:${example}` : termFor(name, example);
}

function sentence(doc: string): string {
  return /[.?!]$/.test(doc) ? doc : `${doc}.`;
}
