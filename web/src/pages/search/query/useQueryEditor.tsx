import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useEffectEvent, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { peopleQuery, useWhose } from "../../../api/whose";
import { useSettled } from "../../../parts/useSettled";
import { useSearchApi } from "../data/context";
import { countQuery, filtersQuery, parseQuery } from "../data/queries";
import type { Issue, ParsedQuery } from "../data/types";
import type { QueryEditor } from "./editor";

type EditorCode = typeof import("./editor");

// The editor is the biggest part of the app, so it comes after the page. Until it's there, or
// if it can't be loaded, the query is typed into a plain field.
let editorCode: EditorCode | undefined;

interface Options {
  /** What it says at first. Only a new one replaces the text, so that the editor and its history survive a search. */
  query: string;
  hint: string;
  label: string;
  /** What Enter does. */
  onSubmit(query: string): void;
  classes: { plain: string; editor: string };
}

interface Typed {
  /** The editor, or what's there in place of it. */
  field: ReactNode;
  text: string;
  /** The text once somebody has paused, and what the server makes of it. */
  settled: string;
  parsed?: ParsedQuery;
  error: Error | null;
  /** How many mistakes are underlined. */
  mistakes: number;
  /** Brings the cursor to the end. */
  focusEnd(): void;
}

/** A place to type a query, with suggestions, and with its mistakes underlined. */
export function useQueryEditor({ query, hint, label, onSubmit, classes }: Options): Typed {
  const api = useSearchApi();
  const whose = useWhose();
  const queries = useQueryClient();
  const host = useRef<HTMLDivElement>(null);
  const plain = useRef<HTMLInputElement>(null);
  const composing = useRef(false);
  const [code, setCode] = useState(editorCode);
  const [editor, setEditor] = useState<QueryEditor | null>(null);
  const [text, setText] = useState(query);
  const [cursor, setCursor] = useState<number | null>(null);
  const submit = useEffectEvent(onSubmit);

  const valuesOf = useEffectEvent(async (filter: string, typed: string) => {
    try {
      // There can be thousands of them, and some have no device.
      if (filter === "person") {
        const people = await queries.fetchQuery(peopleQuery(whose, typed));
        return people.map(({ name, fullName }) => (fullName && !name.toLowerCase().includes(typed.toLowerCase()) ? fullName : name));
      }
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
      label,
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

  return {
    text,
    settled,
    parsed,
    error,
    mistakes,
    focusEnd() {
      if (editor) return editor.focusEnd();
      const field = plain.current!;
      field.focus();
      field.setSelectionRange(field.value.length, field.value.length);
    },
    field: (
      <>
        {!editor && (
          <input
            ref={plain}
            className={classes.plain}
            aria-label={label}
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
        <div ref={host} className={classes.editor} hidden={!code} onClick={() => editor?.focus()} />
      </>
    ),
  };
}
