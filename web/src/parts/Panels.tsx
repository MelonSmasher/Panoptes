import { useEffect, useId, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { visible } from "../text/untrusted";
import { Untrusted } from "../text/Untrusted";
import { explainFailure } from "./useSubmit";

/** A button that opens a panel to do one thing, or that does it right away. */
export type Action = { name: string } & (
  | {
      /** What's in the panel. It calls close once it's done, or when it's called off. */
      panel(close: () => void): ReactNode;
    }
  | { run(): Promise<unknown> }
);

/**
 * A row of buttons, and the one panel they share. What they're about is part of their accessible
 * names, because a list has the same buttons in every row. Escape closes the panel.
 */
export function usePanels(actions: Action[], about = "", startWith: string | null = null, className = "button button--quiet"): { buttons: ReactNode; panel: ReactNode } {
  const id = useId();
  const [open, setOpen] = useState(startWith);
  const [running, setRunning] = useState<string | null>(null);
  const [error, setError] = useState("");
  const buttons = useRef(new Map<string, HTMLButtonElement>());
  const shown = useRef<HTMLDivElement>(null);
  // On a phone, the button is often at the lower edge, and nobody would see that something has opened below it.
  useEffect(() => {
    if (open) shown.current?.scrollIntoView?.({ block: "nearest" });
  }, [open]);
  const action = actions.find((a) => a.name === open);
  const close = () => {
    setOpen(null);
    if (open) buttons.current.get(open)?.focus();
  };
  const onKeyDown = (event: KeyboardEvent) => {
    if (event.key !== "Escape") return;
    event.stopPropagation();
    close();
  };
  async function press(pressed: Action) {
    setError("");
    if ("panel" in pressed) return setOpen(open === pressed.name ? null : pressed.name);
    setOpen(null);
    setRunning(pressed.name);
    try {
      await pressed.run();
    } catch (err) {
      setError(explainFailure(err).message);
    }
    setRunning(null);
  }
  return {
    buttons: actions.map((one) => (
      <button
        key={one.name}
        ref={(button) => {
          if (button) buttons.current.set(one.name, button);
          else buttons.current.delete(one.name);
        }}
        className={className}
        type="button"
        disabled={running === one.name}
        aria-expanded={"panel" in one ? open === one.name : undefined}
        aria-controls={open === one.name ? id : undefined}
        onClick={() => void press(one)}
      >
        {one.name} {about && <span className="visually-hidden">{visible(about)}</span>}
      </button>
    )),
    panel: (
      <>
        {error && (
          <p className="form__error" role="alert">
            <Untrusted text={error} />
          </p>
        )}
        {action && "panel" in action && (
          <div className="panel" ref={shown} id={id} role="group" aria-label={`${action.name} ${visible(about)}`.trim()} key={open} onKeyDown={onKeyDown}>
            {action.panel(close)}
          </div>
        )}
      </>
    ),
  };
}
