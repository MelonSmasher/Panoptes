import { useEffect, useId, useRef, type ReactNode } from "react";
import "./dialog.css";

interface Props {
  /** What it's about. It's the heading, and what a screen reader says first. */
  title: ReactNode;
  /** Called when somebody closes it, in whichever way. Whoever shows it then stops doing so. */
  onClose(): void;
  /** What the button says that does so, if it's more than looking at something else. A click beside the dialog doesn't close it then: it's often only meant for the window. */
  cancel?: string;
  children: ReactNode;
}

/**
 * Something that takes the whole window for a moment, such as a large picture. Forms and questions
 * are in panels on the page instead. The browser keeps the focus in it, closes it with Escape, and
 * puts the focus back where it was.
 */
export function Dialog({ title, onClose, cancel, children }: Props) {
  const dialog = useRef<HTMLDialogElement>(null);
  const id = useId();
  useEffect(() => {
    if (!dialog.current!.open) dialog.current!.showModal();
  }, []);
  return (
    <dialog
      ref={dialog}
      className="dialog"
      aria-labelledby={id}
      onClose={onClose}
      // The dialog itself is only hit outside of what's in it.
      onClick={(event) => cancel === undefined && event.target === event.currentTarget && event.currentTarget.close()}
    >
      <div className="dialog__inside">
        <header className="dialog__head">
          <h2 id={id}>{title}</h2>
          <button className="button button--quiet" type="button" onClick={() => dialog.current?.close()}>
            {cancel ?? "Close"}
          </button>
        </header>
        {children}
      </div>
    </dialog>
  );
}
