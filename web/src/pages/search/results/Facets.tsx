import { useQuery } from "@tanstack/react-query";
import { useContext, useId, useState, type CSSProperties } from "react";
import { Link } from "react-router";
import { describeError } from "../../../api/errors";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import { countQuery, shownValues, sidebar } from "../data/queries";
import type { Facet } from "../data/types";
import { Logo } from "../parts/Logo";
import { nameFor } from "../parts/names";
import { LeadsTo, NarrowsQuery } from "../parts/Pivot";
import { hasTerm, narrow, termFor } from "../query/build";
import "./facets.css";

const moreValues = 100;

interface Props {
  facets: Facet[];
  devices: number;
  /** The query that found them, if there's more to it than what a click narrows. */
  counted?: string;
}

/** The most common values among the devices found. Clicking one adds it to the query. */
export function Facets({ facets, devices, counted }: Props) {
  return (
    <div className="facets">
      {sidebar.map(({ filter, title }) => {
        const facet = facets.find((f) => f.filter === filter);
        return (
          facet && facet.buckets.length > 0 && <FacetList key={filter} title={title} facet={facet} devices={devices} counted={counted} />
        );
      })}
    </div>
  );
}

function FacetList({ title, facet, devices, counted }: { title: string; facet: Facet; devices: number; counted?: string }) {
  const api = useSearchApi();
  const query = useContext(NarrowsQuery);
  const pathOf = useContext(LeadsTo);
  const titleId = useId();
  const [open, setOpen] = useState(false);
  const all = useQuery({
    ...countQuery(api, { query: counted ?? query, facets: [{ filter: facet.filter, size: moreValues }] }),
    enabled: open,
  });
  const buckets = (open && all.data?.facets[0]?.buckets) || facet.buckets.slice(0, shownValues);
  return (
    <section className="facet" aria-labelledby={titleId}>
      <h2 id={titleId}>{title}</h2>
      <ul className={open ? "facet__values facet__values--open" : "facet__values"}>
        {buckets.map(({ value, devices: n, logo }) => {
          const row = (
            <>
              <span className="facet__value">
                <Logo of={{ logo }} boxed />
                <Untrusted text={nameFor(facet.filter, value)} />
              </span>
              <span className="facet__count">{n.toLocaleString("en")}</span>
            </>
          );
          const share = { "--share": `${(100 * n) / Math.max(devices, 1)}%` } as CSSProperties;
          return (
            <li key={value} style={share}>
              {hasTerm(query, termFor(facet.filter, value)) ? (
                <span className="facet__row" aria-current="true">
                  {row}
                </span>
              ) : (
                <Link className="facet__row" to={pathOf(narrow(query, facet.filter, value))}>
                  {row}
                </Link>
              )}
            </li>
          );
        })}
      </ul>
      {open && all.error && <p role="alert">{describeError(all.error).title}.</p>}
      {facet.buckets.length > shownValues && (
        <button className="word facet__more" type="button" aria-expanded={open} onClick={() => setOpen(!open)}>
          {open ? "Fewer" : "More…"} <span className="visually-hidden">{title.toLowerCase()}</span>
        </button>
      )}
    </section>
  );
}
