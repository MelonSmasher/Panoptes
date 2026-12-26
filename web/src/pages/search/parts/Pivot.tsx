import { createContext, useContext } from "react";
import { Link } from "react-router";
import { Untrusted } from "../../../text/Untrusted";
import { hasTerm, narrow, searchPath, termFor } from "../query/build";
import { nameFor } from "./names";
import "./parts.css";

/** The query that clicking a value narrows down. Elsewhere, a value starts a new search. */
export const NarrowsQuery = createContext("");

/** Where a query leads from here: to the devices that it finds, or to their screenshots. */
export const LeadsTo = createContext<(query: string, page?: number) => string>(searchPath);

interface Props {
  filter: string;
  value: string;
  /** What to show, if it's not the value or what people call it. */
  label?: string;
}

/** What only machines read. It's in their type, and names and words are in ours. */
const machine = /(^|\.)(ip|net|mac|hash|fingerprint|serial|jarm|ja3s|hassh|epid)$|_hash$/;

/** A value that finds the devices sharing it. */
export function Pivot({ filter, value, label }: Props) {
  const query = useContext(NarrowsQuery);
  const pathOf = useContext(LeadsTo);
  const className = machine.test(filter) && label === undefined ? "pivot mono" : "pivot";
  const text = label ?? nameFor(filter, value);
  if (hasTerm(query, termFor(filter, value))) {
    return (
      <span className={className}>
        <Untrusted text={text} />
      </span>
    );
  }
  return (
    <Link className={className} to={pathOf(narrow(query, filter, value))}>
      <Untrusted text={text} />
    </Link>
  );
}
