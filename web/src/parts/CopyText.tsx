import { useRef, useState, type ReactNode } from "react";
import "./copytext.css";

interface Props {
  text: string;
  label: string;
  /** How it looks, if that's not only the text. */
  children?: ReactNode;
}

/** Text to paste somewhere else, such as a command, with a button that copies it. */
export function CopyText({ text, label, children }: Props) {
  const code = useRef<HTMLElement>(null);
  const [state, setState] = useState<"idle" | "copied" | "selected">("idle");

  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setState("copied");
    } catch {
      // Browsers can keep pages from writing to the clipboard, but not from selecting.
      if (code.current) window.getSelection()?.selectAllChildren(code.current);
      setState("selected");
    }
  }

  return (
    <div className="copytext" role="group" aria-label={label}>
      {/* A long one can have a height of its own, and then the keyboard has to reach it. */}
      <pre tabIndex={children ? 0 : undefined}>
        <code ref={code}>{children ?? text}</code>
      </pre>
      <button className="button button--quiet" type="button" onClick={() => void copy()}>
        {state === "copied" ? "Copied" : "Copy"}
      </button>
      <span className={state === "selected" ? "copytext__help" : "visually-hidden"} role="status">
        {state === "copied" && "Copied"}
        {state === "selected" && "The browser didn't allow that. It's selected now, so copy it with the keyboard."}
      </span>
    </div>
  );
}
