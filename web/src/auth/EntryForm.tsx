import type { ReactNode } from "react";
import { useSubmit, WrongField, type Fields, type Refusal } from "../parts/useSubmit";
import { Ocellus } from "../shell/Ocellus";
import { Untrusted } from "../text/Untrusted";
import type { Session } from "./auth";
import "../parts/form.css";
import "./signin.css";

interface Props {
  title: string;
  /** What to know before filling it in. */
  intro?: ReactNode;
  /** Another way in, before the form. */
  other?: ReactNode;
  children: ReactNode;
  /** What the button says. Without it there's none: something has to be chosen first. */
  action?: string;
  /** What the button says while the server is thinking. */
  busyAction: string;
  submit(field: Fields): Promise<Session>;
  /** Says what the server didn't like, or nothing if it's a failure like any other. */
  explain(err: unknown): Refusal | undefined;
  onSignIn(session: Session): void;
}

/** The page that everyone sees before they are signed in. */
export function EntryForm({ title, intro, other, children, action, busyAction, submit, explain, onSignIn }: Props) {
  const { onSubmit, busy, error, wrong } = useSubmit(async (fields) => onSignIn(await submit(fields)), explain);

  return (
    <>
      <header className="header">
        <span className="header__home">
          <Ocellus size={26} />
          <span className="loud">Panoptes</span>
        </span>
      </header>
      <main className="main signin">
        <header className="signin__head bleed">
          <h1 id="signin-title" className="loud">
            {title}
          </h1>
          {intro}
        </header>
        {other}
        <form className="form form--narrow" onSubmit={onSubmit} aria-labelledby="signin-title">
          <WrongField value={wrong}>{children}</WrongField>
          {error && (
            <p className="form__error" role="alert">
              <Untrusted text={error} />
            </p>
          )}
          {action && (
            <div className="form__buttons">
              <button className="button" type="submit" disabled={busy}>
                {busy ? busyAction : action}
              </button>
            </div>
          )}
        </form>
      </main>
    </>
  );
}
