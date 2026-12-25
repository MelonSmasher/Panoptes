import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate, useSearchParams } from "react-router";
import { QueryLink } from "../../../parts/QueryLink";
import { useSession } from "../../../auth/SessionGate";
import { SelectField } from "../../../parts/fields";
import { Headline } from "../../../parts/Headline";
import { list } from "../../../parts/words";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { TopBar } from "../../../shell/TopBar";
import { useTitle } from "../../../shell/useTitle";
import { useSearchApi } from "../data/context";
import { filtersQuery, reportQuery } from "../data/queries";
import type { Breakdown, Filter, Subject } from "../data/types";
import { SearchOff } from "../parts/SearchOff";
import { reportPath, searchPath } from "../query/build";
import { Issues } from "../query/Explanation";
import { QueryBar } from "../query/QueryBar";
import { Columns } from "./Columns";
import { Matrix, strongest } from "./Matrix";
import { Name } from "./Name";
import { Ranking } from "./Ranking";
import { nameOf } from "./values";
import { filterWords } from "./words";
import "./report.css";

/** How many values can be listed, by how many filters there are. */
const sizes = [
  [10, 25, 50, 100, 1000],
  [10, 25, 50],
  [5, 10],
];

const mostFilters = 3;

/** Breaks down what a query finds, by one filter or by several at once. */
export default function ReportPage() {
  return useSession().session.searchOff ? <SearchOff /> : <Report />;
}

function Report() {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const api = useSearchApi();
  const { data: filters } = useQuery(filtersQuery(api));
  const query = params.get("q") ?? "";
  const by = [...new Set(params.getAll("by"))].slice(0, mostFilters);
  if (by.length === 0) by.push("port");
  const allowed = sizes[by.length - 1]!;
  const asked = Number(params.get("size"));
  const size = allowed.includes(asked) ? asked : 10;
  const { data: report, error, refetch, isPlaceholderData } = useQuery(reportQuery(api, { query, filters: by, size }));
  const byWords = list(by.map(filterWords));
  useTitle(`Devices by ${byWords}${query && `: ${query}`}`);

  const go = (next: string[], size?: number) => void navigate(reportPath(query, next, size), { replace: true });
  /** Changes one of the filters. Choosing none leaves out those after it too. */
  const choose = (i: number, name: string) => go(name ? by.with(i, name) : by.slice(0, i), size);

  return (
    <>
      <TopBar>
        <QueryBar query={query} />
      </TopBar>
      <article className="report">
        <Headline count={report?.devices} what={`${report?.devices === 1 ? "device" : "devices"} by ${byWords}`}>
          <div className="found__do">
            <Link className="word" to={searchPath(query)}>
              Back to the devices
            </Link>
          </div>
        </Headline>
        <form className="report__by" role="search" aria-label="What to break it down by" onSubmit={(event) => event.preventDefault()}>
          {by.map((name, i) => (
            <FilterSelect
              key={i}
              label={i === 0 ? "By" : "Then by"}
              value={name}
              filters={filters?.filter((f) => f.name === name || !by.includes(f.name))}
              optional={i > 0}
              onChange={(next) => choose(i, next)}
            />
          ))}
          {by.length < mostFilters && (
            <FilterSelect
              label="Then by"
              value=""
              filters={filters?.filter((f) => !by.includes(f.name))}
              optional
              onChange={(next) => go([...by, next], size)}
            />
          )}
          <SelectField label="Values of each" name="size" value={size} onChange={(event) => go(by, Number(event.target.value))}>
            {allowed.map((n) => (
              <option key={n} value={n}>
                Up to {n.toLocaleString("en")}
              </option>
            ))}
          </SelectField>
        </form>
        {error ? (
          <ErrorNotice error={error} onRetry={() => void refetch()} />
        ) : !report ? (
          <p role="status">Counting…</p>
        ) : !report.breakdown ? (
          <div role="alert">
            <Notice title="This query needs fixing">
              <Issues issues={report.parsed.errors} query={query} />
            </Notice>
          </div>
        ) : (
          <div className={isPlaceholderData ? "report__body report__body--stale" : "report__body"} aria-busy={isPlaceholderData}>
            <Shown breakdown={report.breakdown} by={by} devices={report.devices} filters={filters} />
          </div>
        )}
      </article>
    </>
  );
}

const subjects: [Subject, string][] = [
  ["device", "The device"],
  ["binding", "Its addresses"],
  ["service", "Its services"],
  ["location", "Where it's plugged in"],
  ["vulnerability", "Its vulnerabilities"],
];

interface SelectProps {
  label: string;
  value: string;
  /** Not set until they're loaded. */
  filters?: Filter[];
  optional: boolean;
  onChange(name: string): void;
}

function FilterSelect({ label, value, filters = [], optional, onChange }: SelectProps) {
  return (
    <SelectField label={label} name="by" value={value} onChange={(event) => onChange(event.target.value)}>
      {optional && <option value="">Nothing else</option>}
      {value && !filters.some((f) => f.name === value) && <option value={value}>{value}</option>}
      {subjects.map(([subject, title]) => (
        <optgroup key={subject} label={title}>
          {filters
            .filter((f) => f.facet && f.subject === subject)
            .map((f) => (
              <option key={f.name} value={f.name}>
                {f.name}
              </option>
            ))}
        </optgroup>
      ))}
    </SelectField>
  );
}

/** One filter is a ranking or a course of time, two are a grid, and three are a grid for each value. */
function Shown({ breakdown, by, devices, filters }: { breakdown: Breakdown; by: string[]; devices: number; filters?: Filter[] }) {
  const typeOf = (name: string) => filters?.find((f) => f.name === name)?.type;
  const subjectOf = (name: string) => filters?.find((f) => f.name === name)?.subject ?? "device";
  const { filter, rows, more } = breakdown;
  if (rows.length === 0) {
    return (
      <Notice title={devices === 0 ? "No device matches" : `None of them has a value for ${filter || by[0]}`}>
        <p>{devices === 0 ? "There's nothing to break down." : "Try another filter above."}</p>
      </Notice>
    );
  }
  const depth = !rows.some((r) => r.parts) ? 1 : rows.some((r) => r.parts?.rows.some((p) => p.parts)) ? 3 : 2;
  const time = typeOf(filter) === "time";
  // Such as first_seen, which every device has exactly one of.
  const everyDeviceOnce = depth === 1 && time && subjectOf(filter) === "device";
  // The grids are shown together, so a bar has to mean the same number in all of them.
  const most = depth === 3 ? Math.max(...rows.map((r) => strongest(r.parts))) : undefined;
  return (
    <>
      {depth === 1 &&
        (time ? <Columns breakdown={breakdown} /> : <Ranking breakdown={breakdown} devices={devices} />)}
      {depth === 2 && <Matrix breakdown={breakdown} typeOf={typeOf} />}
      {depth === 3 &&
        rows.map((row, i) => {
          const name = nameOf(rows, i, time);
          return (
            <section key={row.value} className="report__part" aria-label={`${filter} ${name}`}>
              <h2>
                <QueryLink query={row.query}>
                  <Name rows={rows} i={i} time={time} filter={filter} />
                </QueryLink> <span className="report__of">{row.devices.toLocaleString("en")}</span>
              </h2>
              {row.parts && row.parts.rows.length > 0 ? (
                <Matrix breakdown={row.parts} typeOf={typeOf} most={most} />
              ) : (
                // The server says nothing about the filter if there's nothing to say about its values.
                <p className="report__note">None of them has a value for {row.parts?.filter || by[1]}.</p>
              )}
            </section>
          );
        })}
      {!everyDeviceOnce && (
        <p className="report__note">
          {more && "There are more values than these. "}
          A device can have several values, or none, so the numbers needn't add up.
        </p>
      )}
    </>
  );
}
