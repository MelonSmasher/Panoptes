import { useContext, useEffect, useEffectEvent, useId, useRef, useState } from "react";
import { useNavigate } from "react-router";
import { useSession } from "../../../auth/SessionGate";
import { LeadsTo } from "../parts/Pivot";
import { Explanation } from "./Explanation";
import { useQueryEditor } from "./useQueryEditor";
import "./querybar.css";

const hints = { bar: "Name, address or port:22", narrow: "Name or port:22", home: "Find a device" };

interface Props {
  /** The query that the page is showing. */
  query?: string;
  /** The home page has a bigger one. */
  large?: boolean;
}

/** Where to type a query. Without a search index, there's nothing to ask. */
export function QueryBar(props: Props) {
  return useSession().session.searchOff ? null : <Bar {...props} />;
}

function Bar({ query: shown, large = false }: Props) {
  const navigate = useNavigate();
  const pathOf = useContext(LeadsTo);
  const bar = useRef<HTMLFormElement>(null);
  const [explaining, setExplaining] = useState(false);
  const explanationId = useId();

  const submit = (next: string) => {
    setExplaining(false);
    void navigate(pathOf(next));
  };
  const { field, text, settled, parsed, error, mistakes, focusEnd } = useQueryEditor({
    query: shown ?? "",
    hint: large ? hints.home : window.innerWidth < 700 ? hints.narrow : hints.bar,
    label: "Search query",
    onSubmit: submit,
    classes: { plain: "querybar__plain", editor: "querybar__editor" },
  });

  const focus = useEffectEvent(focusEnd);
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "/" || event.ctrlKey || event.metaKey || event.altKey || isTyping(event)) return;
      event.preventDefault();
      focus();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    if (!explaining) return;
    const onKey = (event: KeyboardEvent) => event.key === "Escape" && setExplaining(false);
    const onPointer = (event: PointerEvent) => {
      if (!bar.current?.contains(event.target as Node)) setExplaining(false);
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("pointerdown", onPointer);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("pointerdown", onPointer);
    };
  }, [explaining]);

  return (
    <form
      ref={bar}
      className={large ? `querybar querybar--large${text.length > 28 ? " querybar--longest" : text.length > 17 ? " querybar--longer" : ""}` : "querybar"}
      role="search"
      onSubmit={(event) => {
        event.preventDefault();
        submit(text);
      }}
    >
      <div className="querybar__box">
        {field}
        {(shown !== undefined || text.trim() !== "") && (
          <button
            className={mistakes > 0 ? "querybar__explain querybar__explain--wrong" : "querybar__explain"}
            type="button"
            aria-expanded={explaining}
            aria-controls={explanationId}
            onClick={() => setExplaining(!explaining)}
          >
            {mistakes > 0 ? `${mistakes} ${mistakes === 1 ? "mistake" : "mistakes"}` : "Explain"}
          </button>
        )}
        <button className="querybar__go" type="submit" aria-label="Search" title="Press / to get to the search">
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <path d="M10 3.5a6.5 6.5 0 1 1 0 13 6.5 6.5 0 0 1 0-13ZM15 15l7 7" fill="none" stroke="currentColor" strokeWidth="3" />
          </svg>
        </button>
      </div>
      {explaining && (
        <section id={explanationId} className="querybar__explanation" aria-label="What this query means">
          <Explanation query={settled} parsed={parsed} error={error} />
        </section>
      )}
    </form>
  );
}

/** Whether a key press is for something the user is typing in, even inside a shadow root. */
function isTyping(event: KeyboardEvent): boolean {
  const target = event.composedPath()[0];
  return target instanceof HTMLElement && target.closest("input, textarea, select, [contenteditable='true']") !== null;
}
