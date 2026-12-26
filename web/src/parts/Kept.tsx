import { Children, createContext, isValidElement, useCallback, useContext, useEffect, useMemo, useReducer, useRef, type ReactElement, type ReactNode } from "react";

// Lists and pages are brought up to date by themselves. Somebody else can delete a thing while its form is open, and then what was
// typed must not go away with it.

interface Keeper {
  /** Is told how many more forms there are, or how many fewer. */
  onForms(by: number): void;
  gone: boolean;
}

const Kept = createContext<Keeper>({ onForms: () => {}, gone: false });

/** Keeps what this is in for as long as somebody has a form open there. Returns whether it's only there for this form. */
export function useKept(open: boolean): boolean {
  const { onForms, gone } = useContext(Kept);
  useEffect(() => {
    if (!open) return;
    onForms(1);
    return () => onForms(-1);
  }, [open, onForms]);
  return open && gone;
}

/** Counts the forms that are open in it. gone is set if there's nothing else left of it. What's in something that's gone is gone too. */
export function Keep({ gone: itself, onForms, children }: Keeper & { children: ReactNode }) {
  const outer = useContext(Kept);
  const gone = itself || outer.gone;
  const both = useCallback((by: number) => {
    onForms(by);
    outer.onForms(by);
  }, [onForms, outer]);
  return <Kept value={useMemo(() => ({ onForms: both, gone }), [both, gone])}>{children}</Kept>;
}

/** The number of open forms, for a page that would show something else instead of them. */
export const useForms = () => useReducer((forms: number, by: number) => forms + by, 0);

/**
 * A refresh can remove an option after somebody has chosen it. The browser would pick another one, or a tick would
 * disappear while still being sent. Keep even those choices that arrived after the form opened, until it closes.
 *
 * What's set now goes in as present. The list comes from another request, so it can lack that one, and then the browser would
 * show the first choice in its place.
 */
export function useKeptOptions<T extends { id: string }>(options: T[], present: T[] = []): T[] {
  const previous = useRef<T[]>([]);
  const all = new Map(previous.current.map((option) => [option.id, option]));
  for (const option of options) all.set(option.id, option);
  for (const option of present) if (!all.has(option.id)) all.set(option.id, option);
  const kept = [...all.values()];
  useEffect(() => {
    previous.current = kept;
  });
  return kept;
}

/** For lists returned by a query, before deciding whether there are still enough choices to show the form. */
export function KeptOptions<T extends { id: string }>({ options, present, children }: { options: T[]; present?: T[]; children(options: T[]): ReactNode }) {
  return children(useKeptOptions(options, present));
}

/**
 * For a list that puts its things into groups, by how they are. One that gets into another group would be a new one there, and what was
 * typed in it would be gone. So what this is given stays as it was for as long as there are forms open in the list.
 */
export function useSteady<T>(now: T, forms: number): T {
  const last = useRef(now);
  useEffect(() => {
    if (forms === 0) last.current = now;
  });
  return forms > 0 ? last.current : now;
}

/** Says that a thing is gone, in the form that it's still there for. */
export function Gone() {
  return (
    <div className="form__changed" role="alert">
      <p>This is gone now.</p>
    </div>
  );
}

/** Returns the things of a list, with those that aren't in it any more but still have a form open, where they were. */
export function useKeptItems(children: ReactNode): ReactElement[] {
  const [forms, count] = useReducer((all: Record<string, number>, [key, by]: [string, number]) => ({ ...all, [key]: (all[key] ?? 0) + by }), {});
  const last = useRef<ReactElement[]>([]);
  const now = Children.toArray(children).filter(isValidElement);
  const all = [...now];
  for (const [i, one] of last.current.entries()) {
    if (forms[String(one.key)] && !now.some(({ key }) => key === one.key)) all.splice(i, 0, one);
  }
  useEffect(() => {
    last.current = all;
  });
  return all.map((one) => (
    <Item key={one.key} id={String(one.key)} gone={!now.includes(one)} count={count}>
      {one}
    </Item>
  ));
}

function Item({ id, gone, count, children }: { id: string; gone: boolean; count(change: [string, number]): void; children: ReactNode }) {
  return (
    <Keep gone={gone} onForms={useCallback((by: number) => count([id, by]), [id, count])}>
      {children}
    </Keep>
  );
}
