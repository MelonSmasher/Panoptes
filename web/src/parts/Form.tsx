import { useEffect, useRef, type ReactNode } from "react";
import { Untrusted } from "../text/Untrusted";
import { readForm, useSubmit, WrongField, type Fields, type Refusal } from "./useSubmit";
import "./form.css";

interface Props {
  /** What the button says: what happens when it's pressed. */
  action: string;
  busyAction: string;
  submit(fields: Fields): Promise<unknown>;
  explain?(err: unknown): Refusal | undefined;
  /** Adds a button that leaves things as they are. */
  onCancel?: () => void;
  /** What that button says, if "Cancel" doesn't. */
  cancel?: string;
  /** Set if it can't be undone, or stops something that works. */
  danger?: boolean;
  disabled?: boolean;
  /** Called with what's in the form whenever that changes. */
  onInput?: (fields: Fields) => void;
  children?: ReactNode;
}

export function Form({ action, busyAction, submit, explain, onCancel, cancel = "Cancel", danger, disabled, onInput, children }: Props) {
  const { onSubmit, busy, error, wrong } = useSubmit(submit, explain);
  const why = useRef<HTMLParagraphElement>(null);
  // Below a long form, whoever has pressed a button that stays in view would only see that nothing happens.
  useEffect(() => {
    if (error) why.current?.scrollIntoView?.({ block: "nearest" });
  }, [error]);
  return (
    <form className="form" onSubmit={onSubmit} onInput={onInput && ((event) => onInput(readForm(event.currentTarget)))}>
      <WrongField value={wrong}>{children}</WrongField>
      {error && (
        <p ref={why} className="form__error" role="alert">
          <Untrusted text={error} />
        </p>
      )}
      <div className="form__buttons">
        <button className={danger ? "button button--danger" : "button"} type="submit" disabled={busy || disabled}>
          {busy ? busyAction : action}
        </button>
        {onCancel && (
          // Something that can't be undone takes more than pressing Enter twice.
          <button className="button button--quiet" type="button" onClick={onCancel} autoFocus={danger}>
            {cancel}
          </button>
        )}
      </div>
    </form>
  );
}
