// The query bar's editor: CodeMirror, set up as a single line that knows the query language.

import {
  acceptCompletion,
  autocompletion,
  completionKeymap,
  completionStatus,
  moveCompletionSelection,
  selectedCompletion,
  startCompletion,
  type Completion,
  type CompletionContext,
  type CompletionResult,
} from "@codemirror/autocomplete";
import { defaultKeymap, history, historyKeymap } from "@codemirror/commands";
import { EditorState, Prec, StateEffect, StateField, type Extension, type Range } from "@codemirror/state";
import { Decoration, EditorView, keymap, placeholder, type DecorationSet } from "@codemirror/view";
import { visible } from "../../../text/untrusted";
import type { Filter, Issue } from "../data/types";
import { spellings } from "../parts/spellings";
import { writeValue } from "./build";
import { indexFilters, tokenClass, type FilterIndex } from "./Highlighted";
import { tokenize, typingAt } from "./tokens";

/** Tells the editor which filters there are. */
export const setFilters = StateEffect.define<Filter[]>();

const setIssues = StateEffect.define<{ errors: Issue[]; warnings: Issue[] }>();

const filtersField = StateField.define<{ list: Filter[]; index: FilterIndex }>({
  create: () => ({ list: [], index: new Map() }),
  update(value, tr) {
    for (const effect of tr.effects) {
      if (effect.is(setFilters)) return { list: effect.value, index: indexFilters(effect.value) };
    }
    return value;
  },
});

const colors = EditorView.decorations.compute(["doc", filtersField], (state) => {
  const { index } = state.field(filtersField);
  return Decoration.set(
    tokenize(state.doc.toString()).map((t) => Decoration.mark({ class: tokenClass(t, index) }).range(t.start, t.end)),
  );
});

const issuesField = StateField.define<DecorationSet>({
  create: () => Decoration.none,
  update(marks, tr) {
    let next = marks.map(tr.changes);
    for (const effect of tr.effects) {
      if (!effect.is(setIssues)) continue;
      const { errors, warnings } = effect.value;
      const length = tr.newDoc.length;
      const underline = (issues: Issue[], kind: string): Range<Decoration>[] =>
        issues
          .map(({ start, end }) => ({ from: Math.min(start, length), to: Math.min(end, length) }))
          .filter(({ from, to }) => from < to)
          .map(({ from, to }) => Decoration.mark({ class: `q-${kind}` }).range(from, to));
      next = Decoration.set([...underline(errors, "error"), ...underline(warnings, "warning")], true);
    }
    return next;
  },
  provide: (field) => EditorView.decorations.from(field),
});

/** Looks up the values a filter has among the devices, most common first. Of people it may only look for those with what's been typed so far. */
export type ValueSource = (filter: string, typed: string) => Promise<string[]>;

const kindsWithValues = new Set(["keyword", "words", "name", "ref", "int", "exact"]);
const mostOptions = 12;

export function completions(valuesOf: ValueSource) {
  return async (context: CompletionContext): Promise<CompletionResult | null> => {
    const { list, index } = context.state.field(filtersField);
    const { filter: name, from, prefix } = typingAt(context.state.doc.toString(), context.pos);
    const typed = prefix.toLowerCase();

    if (name === undefined) {
      if (!typed && !context.explicit) return null;
      const starts = list.filter((f) => f.name.startsWith(typed));
      const within = list.filter((f) => !f.name.startsWith(typed) && (f.name.includes(`.${typed}`) || f.aliases.some((a) => a.startsWith(typed))));
      return result(from, [...starts, ...within].map(filterOption));
    }

    const filter = index.get(name);
    if (!filter) return null;
    const values =
      filter.values.length > 0
        ? filter.values
        : filter.facet && kindsWithValues.has(filter.type)
          ? await valuesOf(filter.name, prefix)
          : [];
    if (context.aborted) return null;
    // A page says "camera", so that's what people type for a webcam.
    const spelled = (v: string) => spellings(filter.name, v).map((s) => s.toLowerCase());
    const starts = values.filter((v) => spelled(v).some((s) => s.startsWith(typed)));
    // Our own name for it can be a sentence, and any single letter is somewhere in that.
    const within = values.filter((v) => !starts.includes(v) && (typed.length > 1 ? spelled(v) : [v.toLowerCase()]).some((s) => s.includes(typed)));
    const options = [...starts, ...within].filter((v) => v !== prefix);
    const named = (v: string) => spellings(filter.name, v).slice(1, 2).find((name) => name !== v);
    return result(from, options.map((v) => ({ label: v, displayLabel: visible(v), detail: named(v), apply: writeValue(v) })));
  };
}

function result(from: number, options: Completion[]): CompletionResult | null {
  return options.length > 0 ? { from, options: options.slice(0, mostOptions), filter: false } : null;
}

function filterOption(filter: Filter): Completion {
  return {
    label: `${filter.name}:`,
    type: filter.subject,
    detail: filter.doc,
    apply(view, _, from, to) {
      const insert = `${filter.name}:`;
      view.dispatch({ changes: { from, to, insert }, selection: { anchor: from + insert.length }, userEvent: "input.complete" });
      startCompletion(view);
    },
  };
}

/** Takes the first suggestion if none is selected yet. Tab leaves the bar if there are none. */
function takeSuggestion(view: EditorView): boolean {
  if (completionStatus(view.state) !== "active") return false;
  if (!selectedCompletion(view.state)) moveCompletionSelection(true)(view);
  return acceptCompletion(view);
}

interface EditorOptions {
  hint: string;
  /** What it's called for whoever can't see it. */
  label: string;
  /** Called when the text, the cursor or the focus changes. The cursor is null without focus. */
  onChange(query: string, cursor: number | null): void;
  onSubmit(query: string): void;
  valuesOf: ValueSource;
}

export function queryEditor({ hint, label, onChange, onSubmit, valuesOf }: EditorOptions): Extension {
  return [
    filtersField,
    issuesField,
    colors,
    history(),
    autocompletion({
      override: [completions(valuesOf)],
      // Enter runs the search, unless the user moved to a suggestion first.
      selectOnOpen: false,
      icons: false,
      optionClass: (option) => (option.type ? `q-option-${option.type}` : ""),
      activateOnTypingDelay: 60,
    }),
    // The completion keymap comes first, and lets Enter through when nothing is selected.
    Prec.highest(keymap.of([{ key: "Tab", run: takeSuggestion }, ...completionKeymap])),
    keymap.of([
      {
        key: "Enter",
        run: (view) => {
          onSubmit(view.state.doc.toString());
          return true;
        },
      },
      ...historyKeymap,
      ...defaultKeymap,
    ]),
    // A query is one line. Line breaks in pasted text become spaces.
    EditorView.clipboardInputFilter.of((text) => text.trim().replace(/\s*[\r\n]+\s*/g, " ")),
    EditorState.transactionFilter.of((tr) => (tr.newDoc.lines > 1 ? [] : tr)),
    EditorView.updateListener.of((update) => {
      if (update.docChanged || update.selectionSet || update.focusChanged) {
        onChange(update.state.doc.toString(), update.view.hasFocus ? update.state.selection.main.head : null);
      }
    }),
    placeholder(hint),
    EditorView.contentAttributes.of({
      "aria-label": label,
      "aria-multiline": "false",
      // It's in the tab order without this too, but not every tool that checks pages knows.
      tabindex: "0",
      autocapitalize: "off",
      autocorrect: "off",
      spellcheck: "false",
      enterkeyhint: "search",
    }),
    theme,
  ];
}

/** The query bar's grip on its editor. */
export interface QueryEditor {
  setQuery(query: string): void;
  setFilters(filters: Filter[]): void;
  /** Underlines the mistakes in the query as it is now. */
  setIssues(issues: { errors: Issue[]; warnings: Issue[] }): void;
  focus(): void;
  focusEnd(): void;
  close(): void;
}

/**
 * Puts an editor into an element. It lives in a shadow root, because only there does it style
 * itself without <style> elements, which the Content Security Policy forbids.
 */
export function openEditor(
  host: HTMLElement,
  { query, selection: [anchor, head], ...options }: EditorOptions & { query: string; selection: [number, number] },
): QueryEditor {
  const shadow = host.shadowRoot ?? host.attachShadow({ mode: "open" });
  const view = new EditorView({
    parent: shadow,
    root: shadow,
    state: EditorState.create({ doc: query, selection: { anchor, head }, extensions: queryEditor(options) }),
  });
  return {
    setQuery(next) {
      const { doc } = view.state;
      if (doc.toString() === next) return;
      view.dispatch({ changes: { from: 0, to: doc.length, insert: next }, selection: { anchor: next.length } });
    },
    setFilters: (filters) => view.dispatch({ effects: setFilters.of(filters) }),
    setIssues: (issues) => view.dispatch({ effects: setIssues.of(issues) }),
    focus: () => view.focus(),
    focusEnd() {
      view.focus();
      view.dispatch({ selection: { anchor: view.state.doc.length }, scrollIntoView: true });
    },
    close: () => view.destroy(),
  };
}

// Custom properties reach into the shadow root, so both of the app's themes work here.
const theme = EditorView.theme({
  "&": { fontSize: "inherit", color: "var(--ink)" },
  "&.cm-focused": { outline: "none" },
  ".cm-scroller": { font: "inherit", overflowX: "auto", scrollbarWidth: "none" },
  ".cm-content": { padding: "0.04em 0 0.1em", caretColor: "var(--ink)" },
  ".cm-line": { padding: "0" },
  ".cm-placeholder": { color: "var(--quiet)" },
  "&.cm-focused .cm-selectionBackground, ::selection": { backgroundColor: "var(--wash)" },
  ".q-name, .q-operator, .q-minus, .q-comma, .q-paren": { fontWeight: "700" },
  ".q-error, .q-warning": { textDecoration: "underline wavy currentColor 2px", textUnderlineOffset: "0.25em" },
  ".q-error": { textDecorationColor: "var(--look)" },
  ".cm-tooltip.cm-tooltip-autocomplete": {
    zIndex: "20",
    marginTop: "0.375rem",
    border: "var(--frame)",
    backgroundColor: "var(--sheet)",
    color: "var(--on-sheet)",
    overflow: "hidden",
  },
  ".cm-tooltip.cm-tooltip-autocomplete > ul": {
    font: "var(--machine)",
    maxHeight: "22em",
    maxWidth: "min(46rem, calc(100vw - 1.5rem))",
  },
  ".cm-tooltip.cm-tooltip-autocomplete > ul > li": {
    display: "flex",
    gap: "1rem",
    alignItems: "baseline",
    padding: "0.3rem 0.75rem",
    lineHeight: "1.4",
  },
  ".cm-tooltip.cm-tooltip-autocomplete > ul > li[aria-selected]": { background: "var(--on-sheet)", color: "var(--sheet)" },
  ".cm-completionLabel": { flex: "none" },
  ".cm-completionDetail": {
    marginLeft: "0",
    overflow: "hidden",
    textOverflow: "ellipsis",
    whiteSpace: "nowrap",
    font: "var(--text)",
    color: "var(--on-sheet-quiet)",
  },
  "li[aria-selected] .cm-completionDetail": { color: "inherit" },
});
