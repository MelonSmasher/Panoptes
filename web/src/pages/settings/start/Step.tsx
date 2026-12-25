import type { ReactNode, Ref } from "react";
import "./start.css";

export type StepState = "done" | "now" | "later";

const stateWords: Record<StepState, string> = { done: "Done", now: "Next", later: "Later" };

/** What has to happen one after the other. */
export const Steps = ({ children, ref }: { children: ReactNode; ref?: Ref<HTMLOListElement> }) => <ol ref={ref} className="start__steps">{children}</ol>;

export function Step({ title, number, state, children }: { title: string; number: number; state: StepState; children?: ReactNode }) {
  return (
    <li className={`start__step start__step--${state}`} aria-current={state === "now" ? "step" : undefined}>
      <span className="start__mark loud num" aria-hidden="true">
        {number}
      </span>
      <h2 tabIndex={-1}>
        {title} <span className="visually-hidden">({stateWords[state]})</span>
      </h2>
      {children && <div className="start__content">{children}</div>}
    </li>
  );
}
