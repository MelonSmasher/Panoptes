import type { ReactNode } from "react";
import "./headline.css";

interface Props {
  /** How many there are. Not set while that isn't known. */
  count?: number;
  /** What that's the number of, such as "devices with port 22 open". */
  what: ReactNode;
  /** What limits it, or what to know about it. */
  below?: ReactNode;
  children?: ReactNode;
}

/** The heading of a page that's about how many there are. The thick line below it is the page's only one. */
export function Headline({ count, what, below, children }: Props) {
  return (
    <header className="found bleed">
      <h1 aria-live="polite">
        {count !== undefined && (
          <>
            <span className="found__count num">{count.toLocaleString("en")}</span>{" "}
          </>
        )}
        <span className="found__what">{what}</span>
      </h1>
      {below && <p className="found__limits quiet">{below}</p>}
      {children}
    </header>
  );
}
