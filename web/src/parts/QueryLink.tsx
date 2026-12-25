import type { ReactNode } from "react";
import { Link } from "react-router";
import { searchPath } from "../pages/search/query/build";

interface Props {
  query: string;
  /** What to call the link where its text alone doesn't say enough. It has to start with that text. */
  label?: string;
  className?: string;
  children: ReactNode;
}

/**
 * Leads to what a query from the server finds. The server leaves a query empty if none can say it,
 * and then this is only the text, because an empty query finds every device.
 */
export function QueryLink({ query, label, className, children }: Props) {
  if (query.trim() === "") return className ? <span className={className}>{children}</span> : children;
  return (
    <Link className={className} aria-label={label} to={searchPath(query)}>
      {children}
    </Link>
  );
}
