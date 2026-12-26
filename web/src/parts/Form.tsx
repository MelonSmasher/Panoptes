import { useEffect, useRef, useState, type ReactNode } from "react";
import { isChanged } from "../api/errors";
import { Untrusted } from "../text/Untrusted";
import { Gone, useKept } from "./Kept";
import type { Diff, Opened } from "./useOpened";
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
  /** A replacement secret cannot be compared with the current one. */
  keepsSecret?: boolean;
  disabled?: boolean;
  /** Called with what's in the form whenever that changes. */
  onInput?: (fields: Fields, name: string) => void;
  /** For settings that somebody else can have changed since. If so, it says what's there now, and saves with one more press. */
  opened?: Opened;
  children?: ReactNode;
}

export function Form({ action, busyAction, submit, explain, onCancel, cancel = "Cancel", danger, keepsSecret, disabled, onInput, opened, children }: Props) {
  // What's to be deleted may go. Nobody has typed anything there.
  const gone = useKept(!danger);
  // Keyed by opened.of so switching between choices in one form keeps each one's conflict notice.
  const [changed, setChanged] = useState(() => new Map<string | undefined, Diff>());
  const button = useRef<HTMLButtonElement>(null);
  const why = useRef<HTMLParagraphElement>(null);
  const { onSubmit, busy, error, wrong } = useSubmit(async (fields) => {
    try {
      await submit(fields);
      setChanged((prev) => {
        if (!prev.has(opened?.of)) return prev;
        const next = new Map(prev);
        next.delete(opened?.of);
        return next;
      });
    } catch (err) {
      const diff = opened && isChanged(err) ? await opened.again() : undefined;
      if (!diff) throw err;
      setChanged((prev) => new Map(prev).set(opened?.of, diff));
    }
  }, explain);
  const conflict = opened ? changed.get(opened.of) : undefined;
  // It couldn't be pressed meanwhile, and lost the focus.
  useEffect(() => {
    if (conflict && !busy) button.current?.focus();
  }, [conflict, busy]);
  // Below a long form, whoever has pressed a button that stays in view would only see that nothing happens.
  useEffect(() => {
    if (error) why.current?.scrollIntoView?.({ block: "nearest" });
  }, [error]);
  return (
    <form className="form" onSubmit={onSubmit} onInput={onInput && ((event) => onInput(readForm(event.currentTarget), event.target instanceof HTMLInputElement || event.target instanceof HTMLSelectElement ? event.target.name : ""))}>
      <WrongField value={wrong}>{children}</WrongField>
      {error && (
        <p ref={why} className="form__error" role="alert">
          <Untrusted text={error} />
        </p>
      )}
      {gone && !busy && !conflict && <Gone />}
      {conflict && <Changed {...conflict} keepsSecret={keepsSecret} />}
      <div className="form__buttons">
        <button ref={button} className={danger ? "button button--danger" : "button"} type="submit" disabled={busy || disabled}>
          {busy ? busyAction : conflict ? "Save mine anyway" : action}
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

/** Says that it has changed first, and what's there now. */
function Changed({ now, hidden, keepsSecret }: Diff & { keepsSecret?: boolean }) {
  return (
    <div className="form__changed" role="alert">
      <p>This has changed since you opened it.</p>
      {now.length > 0 ? (
        <>
          <dl>
            {now.map(({ label, value }) => (
              <div key={label}>
                <dt>{label}</dt>
                <dd>
                  <Untrusted text={value} multiline />
                </dd>
              </div>
            ))}
          </dl>
          {hidden && <p>Something else changed that can't be shown here.</p>}
        </>
      ) : (
        <p>Something changed that can't be shown here.</p>
      )}
      {keepsSecret && <p>A new secret replaces the current one, which may have changed too.</p>}
    </div>
  );
}
