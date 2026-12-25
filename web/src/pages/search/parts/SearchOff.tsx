import { Link } from "react-router";
import { Notice } from "../../../shell/Notice";
import { useTitle } from "../../../shell/useTitle";
import "./searchoff.css";

export const offTitle = "Search is off here";

/** Nothing is broken, so there's nothing to try again. */
export function WhyOff() {
  return (
    <p>
      This installation runs without a search index, which saves memory. Whoever runs it can turn that on with <code>setup.sh --search</code>, and the operations guide says what else to do.
    </p>
  );
}

const works = [
  { name: "Map", to: "/map" },
  { name: "Trends", to: "/trends" },
  { name: "Events", to: "/monitor/events" },
  { name: "Settings", to: "/settings" },
];

/** Where a link into the search ends in an installation without one. */
export function SearchOff() {
  useTitle(offTitle);
  return (
    <Notice heading="h1" title={offTitle}>
      <WhyOff />
      <ul className="works" aria-label="What works without it">
        {works.map(({ name, to }) => (
          <li key={to}>
            <Link to={to}>{name}</Link>
          </li>
        ))}
      </ul>
    </Notice>
  );
}
