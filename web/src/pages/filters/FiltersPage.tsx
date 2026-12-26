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
import { valueWord } from "../search/parts/spellings";
import { searchPath, termFor } from "../search/query/build";
import { Highlighted } from "../search/query/Highlighted";
import { QueryBar } from "../search/query/QueryBar";
import "./filters.css";

const subjects: { subject: Subject; title: string; about?: string }[] = [
  { subject: "device", title: "The device" },
  {
    subject: "binding",
    title: "Its addresses",
    about: "In one query, these are about the same address, until one is repeated.",
  },
  {
    subject: "service",
    title: "Its services",
    about: "In one query, these are about the same service, until one is repeated.",
  },
  {
    subject: "location",
    title: "Where it's plugged in",
    about: "In one query, these are about the same switch port.",
  },
  {
    subject: "vulnerability",
    title: "Its vulnerabilities",
    about: "In one query, these are about the same vulnerability.",
  },
];

/** How queries are put together, by example. */
export const rules: { query: string; means: string }[] = [
  { query: "port:22 ssh", means: "Port 22 and ssh, in the same service" },
  { query: "port:22,2222", means: "Either port" },
  { query: "port:22 port:3389", means: "Both ports, on two services of the same device" },
  { query: "port:>1024,<6000", means: "Anything between the two" },
  { query: "vendor:apple -port:62078", means: "Devices with that vendor and nothing on that port" },
  { query: "-(product:nginx) port:80", means: "Something on port 80, and no nginx anywhere on the device" },
  { query: "site:office tag:printer OR tag:scanner", means: "Either tag, at that site" },
  { query: "first_seen:<7d", means: "First seen in the last seven days, or with >2026-01-31 after that date" },
  { query: 'mdns.name:"front desk"', means: "Quotes keep words with spaces or commas in them together" },
  { query: "status:active,stale", means: "Older devices too, and not only the last 30 days" },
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
      <Section title="Filters" intro="Any word without a colon is looked for in names and in what devices say.">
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
              <Notice title="No filter is about that" />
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
      {about && <p>{about}</p>}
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

const alphabetical = new Set(["device.type", "protocol", "os", "os.probably"]);

/** The values a filter accepts, in the words the pages use, without repeats. */
export function listedValues({ name, values }: Pick<Filter, "name" | "values">): string[] {
  const words = [...new Set(values.map((v) => valueWord(name, v)))];
  return alphabetical.has(name) ? words.toSorted((a, b) => a.localeCompare(b, "en", { sensitivity: "base" })) : words;
}

function takes(filter: Filter): string | undefined {
  if (filter.type === "bool") return "Takes true or false.";
  const words = listedValues(filter);
  if (words.length > 0) return `Takes ${disjunction(words)}.`;
  if (filter.comparable) return "Takes <, <=, > and >= too.";
  return undefined;
}

function disjunction(items: string[]): string {
  if (items.length > 2 && items.some((item) => item.includes(","))) {
    return `${items.slice(0, -1).join("; ")}; or ${items.at(-1)}`;
  }
  return new Intl.ListFormat("en", { type: "disjunction" }).format(items);
}

/** The example that comes with the filter, which may start with a comparison. */
export function exampleOf({ name, example, comparable }: Filter): string {
  return comparable && /^[<>]/.test(example) ? `${name}:${example}` : termFor(name, valueWord(name, example));
}

function sentence(doc: string): string {
  return /[.?!]$/.test(doc) ? doc : `${doc}.`;
}
