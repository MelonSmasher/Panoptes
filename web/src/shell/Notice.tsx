import type { ReactNode } from "react";
import { describeError } from "../api/errors";
import { Untrusted } from "../text/Untrusted";

interface Props {
  title: string;
  children?: ReactNode;
  /** Buttons or links that lead somewhere from here. */
  actions?: ReactNode;
  /** Its title is the page's, if there's nothing else on it. */
  heading?: "h1" | "h2";
}

/** Fills a place that has nothing to show, and says why and what to do next. */
export function Notice({ title, children, actions, heading: Heading = "h2" }: Props) {
  return (
    <section className="notice">
      <Heading>{title}</Heading>
      {children}
      {actions && <p className="notice__actions">{actions}</p>}
    </section>
  );
}

/** A notice about a request that failed. */
export function ErrorNotice({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const problem = describeError(error);
  return (
    <div role="alert">
      <Notice
        title={problem.title}
        actions={
          onRetry &&
          problem.retry && (
            <button className="button" type="button" onClick={onRetry}>
              Try again
            </button>
          )
        }
      >
        {problem.detail && (
          <p>
            <Untrusted text={problem.detail} />
          </p>
        )}
      </Notice>
    </div>
  );
}
