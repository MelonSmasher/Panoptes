import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useContext, useEffect, useEffectEvent, useId, useLayoutEffect, useRef, useState } from "react";
import { useNavigate } from "react-router";
import { peopleQuery, useWhose } from "../../../api/whose";
import { useSession } from "../../../auth/SessionGate";
import { useSettled } from "../../../parts/useSettled";
import { useSearchApi } from "../data/context";
import { countQuery, filtersQuery, parseQuery } from "../data/queries";
import type { Issue } from "../data/types";
import { LeadsTo } from "../parts/Pivot";
import type { QueryEditor } from "./editor";
import { Explanation } from "./Explanation";
import "./querybar.css";

type EditorCode = typeof import("./editor");

// The editor is the biggest part of the app, so it comes after the page. Until it's there, or
// if it can't be loaded, the query is typed into a plain field.
let editorCode: EditorCode | undefined;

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
  const query = shown ?? "";
  const api = useSearchApi();
  const whose = useWhose();
  const queries = useQueryClient();
  const navigate = useNavigate();
  const pathOf = useContext(LeadsTo);
  const host = useRef<HTMLDivElement>(null);
  const bar = useRef<HTMLFormElement>(null);
  const plain = useRef<HTMLInputElement>(null);
  const composing = useRef(false);
  const [code, setCode] = useState(editorCode);
  const [editor, setEditor] = useState<QueryEditor | null>(null);
  const [text, setText] = useState(query);
  const [cursor, setCursor] = useState<number | null>(null);
  const [explaining, setExplaining] = useState(false);
  const explanationId = useId();
  const hint = large ? hints.home : window.innerWidth < 700 ? hints.narrow : hints.bar;

  const submit = useEffectEvent((next: string) => {
    setExplaining(false);
    void navigate(pathOf(next));
  });

  const valuesOf = useEffectEvent(async (filter: string, typed: string) => {
    try {
      // There can be thousands of them, and some have no device.
      if (filter === "person") return await queries.fetchQuery(peopleQuery(whose, typed));
      const { facets } = await queries.fetchQuery(countQuery(api, { query: "", facets: [{ filter, size: 100 }] }));
      return facets[0]?.buckets.map((b) => b.value) ?? [];
    } catch {
      return []; // suggestions are a convenience, so there's nothing to report
    }
  });

  useEffect(() => {
    if (editorCode) return;
    let left = false;
    const take = () => !left && setCode(editorCode);
    import("./editor").then(
      (loaded) => {
        editorCode = loaded;
        // Replacing the field would break off what an input method is in the middle of.
        if (composing.current) plain.current?.addEventListener("compositionend", () => setTimeout(take), { once: true });
        else take();
      },
      () => {}, // the plain field does the job
    );
    return () => {
      left = true;
    };
  }, []);

  // Takes over from the plain field with what's been typed there, before the browser paints.
  useLayoutEffect(() => {
    if (!code) return;
    const field = plain.current!;
    const opened = code.openEditor(host.current!, {
      query: field.value,
      selection: [field.selectionStart ?? 0, field.selectionEnd ?? 0],
      hint,
      onChange(next, at) {
        setText(next);
        setCursor(at);
      },
      onSubmit: (next) => submit(next),
      valuesOf: (filter, typed) => valuesOf(filter, typed),
    });
    if (document.activeElement === field) opened.focus();
    setEditor(opened);
    return () => {
      opened.close();
      setEditor(null);
    };
  }, [code]);

  // Only a new query replaces the text, so that the editor and its history survive a search.
  const show = useEffectEvent((next: string) => (editor ? editor.setQuery(next) : setText(next)));
  useEffect(() => show(query), [query]);

  const { data: filters } = useQuery(filtersQuery(api));
  useEffect(() => {
    if (filters) editor?.setFilters(filters);
  }, [filters, editor]);

  const settled = useSettled(text, 300);
  const { data: parsed, error } = useQuery({ ...parseQuery(api, settled), enabled: settled.trim() !== "" });
  // What was found stays up while the user types on, and is brought up to date when they pause.
  const [mistakes, setMistakes] = useState(0);
  useEffect(() => {
    if (settled !== text || (settled.trim() !== "" && !parsed)) return;
    // Whatever the cursor is at the end of may just not be finished.
    const finished = (issue: Issue) => cursor === null || cursor < issue.start || cursor > issue.end;
    const errors = parsed?.errors.filter(finished) ?? [];
    const warnings = parsed?.warnings.filter(finished) ?? [];
    setMistakes(errors.length);
    editor?.setIssues({ errors, warnings });
  }, [parsed, settled, text, cursor, editor]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "/" || event.ctrlKey || event.metaKey || event.altKey || isTyping(event)) return;
      event.preventDefault();
      if (editor) return editor.focusEnd();
      const field = plain.current!;
      field.focus();
      field.setSelectionRange(field.value.length, field.value.length);
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [editor]);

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
        {!editor && (
          <input
            ref={plain}
            className="querybar__plain"
            aria-label="Search query"
            placeholder={hint}
            autoCapitalize="off"
            autoComplete="off"
            autoCorrect="off"
            spellCheck={false}
            enterKeyHint="search"
            value={text}
            onChange={(event) => setText(event.target.value)}
            onSelect={(event) => setCursor(event.currentTarget.selectionStart)}
            onBlur={() => setCursor(null)}
            onCompositionStart={() => (composing.current = true)}
            onCompositionEnd={() => (composing.current = false)}
          />
        )}
        <div ref={host} className="querybar__editor" hidden={!code} onClick={() => editor?.focus()} />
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
