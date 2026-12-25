import type { ReactNode } from "react";
import "./log.css";

const dayFormat = new Intl.DateTimeFormat("en", { weekday: "long", month: "long", day: "numeric" });
const dayWithYear = new Intl.DateTimeFormat("en", { dateStyle: "long" });
const timeFormat = new Intl.DateTimeFormat("en", { timeStyle: "short" });

function dayOf(at: Date): string {
  const now = new Date();
  const yesterday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
  if (at.toDateString() === now.toDateString()) return "Today";
  if (at.toDateString() === yesterday.toDateString()) return "Yesterday";
  return (at.getFullYear() === now.getFullYear() ? dayFormat : dayWithYear).format(at);
}

interface LogProps<T> {
  /** In their order, which the days follow. */
  items: T[];
  at(item: T): Date;
  /** Set while these are the last ones, and others are being loaded. */
  stale?: boolean;
  /** One LogRow each. */
  children(item: T): ReactNode;
  /** What goes below, such as a way to older ones. */
  more?: ReactNode;
}

/** Things that happened, by day. */
export function Log<T>({ items, at, stale = false, children, more }: LogProps<T>) {
  return (
    <div className={stale ? "log log--stale" : "log"} aria-busy={stale}>
      {[...Map.groupBy(items, (item) => dayOf(at(item)))].map(([day, those]) => (
        <section key={day} aria-label={day}>
          <h2>{day}</h2>
          <ol>{those.map(children)}</ol>
        </section>
      ))}
      {more}
    </div>
  );
}

interface RowProps {
  at: Date;
  /** Who or what it's about. It has a column of its own, so a log has it in every row or in none. */
  who?: ReactNode;
  /** It can't wait, so the whole row is red. */
  urgent?: boolean;
  /** It belongs to the row above, so there's no line between them. */
  inner?: boolean;
  children: ReactNode;
  /** What stands at the end of the line. */
  aside?: ReactNode;
}

export function LogRow({ at, who, urgent = false, inner = false, children, aside }: RowProps) {
  const className = [urgent ? "log__urgent bleed" : inner && "log__inner", who === undefined && "log__plain"].filter(Boolean).join(" ");
  return (
    <li className={className || undefined}>
      <time className="log__when" dateTime={at.toISOString()}>
        {timeFormat.format(at)}
      </time>
      {who !== undefined && <div className="log__who">{who}</div>}
      <div className="log__what">{children}</div>
      {aside && <div className="log__aside">{aside}</div>}
    </li>
  );
}
