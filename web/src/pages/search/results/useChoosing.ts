import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, useEffect, useMemo, useRef, useState } from "react";
import { explainFailure } from "../../../parts/useSubmit";
import { useSearchApi } from "../data/context";
import { mostAtOnce, type LeftAlone, type ManyChange } from "../data/many";
import type { Hit } from "../data/types";

/** For how long a change can be taken back right where it was made. After that it's in the log of changes. */
const undoFor = 60_000;
/** The index hears of a change a moment later. */
const indexed = 3_000;
/** How many devices that nothing was done to are named. */
const named = 3;

/** What came of a change, or of taking it back. */
export interface Done {
  text: string[];
  /** For taking it back. */
  batch?: string;
  /** Until when it's shown. */
  until: number;
}

/** It outlives the page, so that whoever looks at a device in between can still take it back when they return. */
const doneKey = ["done to many"];

/** Which change was sent last, on whichever page that was. Only that one can be undone here, whichever is answered last. */
let sent = 0;

/** Which of the results are chosen. The boxes on them go by this, and there are none without it. */
export const Chosen = createContext<{ has(id: string): boolean; toggle(id: string): void; full: boolean } | null>(null);

const devices = (n: number) => (n === 1 ? "1 device" : `${n.toLocaleString("en")} devices`);
const verb = (n: number, one: string, more: string) => (n === 1 ? one : more);
const stays = (n: number) => verb(n, "so it stays as it is", "so they stay as they are");

const reasons: Record<LeftAlone["devices"][number]["why"], (n: number) => string> = {
  hidden: (n) => `${verb(n, "is", "are")} hidden, ${stays(n)}`,
  gone: (n) => verb(n, "isn't there any more", "aren't there any more"),
  merged: (n) => `${verb(n, "was", "were")} merged or split since, ${stays(n)}`,
  changed: (n) => `${verb(n, "was", "were")} changed again since, ${stays(n)}`,
  again: (n) => verb(n, "stays as it is, because somebody has said the same of it again since", "stay as they are, because somebody has said the same of them again since"),
  full: (n) => verb(n, "has as many tags as a device can have", "have as many tags as a device can have"),
  other: (n) => verb(n, "was left out", "were left out"),
};

/** Says how many devices were left out, why, and which. The server names the first few, so there can be some without a reason. */
export function leftWords({ total, devices: first }: LeftAlone): string[] {
  const out = [...Map.groupBy(first, (d) => d.why)].map(([why, some]) => {
    const names = some.flatMap(({ device }) => (device.name ? [device.name] : []));
    const which = names.length > named ? `${names.slice(0, named).join(", ")} and ${some.length - named} more` : names.join(", ");
    return `${some.length} ${reasons[why](some.length)}${which && `: ${which}`}.`;
  });
  const more = total - first.length;
  return more > 0 ? [...out, `${more.toLocaleString("en")} more ${reasons.other(more)}.`] : out;
}

/** Says what has changed. left is how many were left out: those weren't like that already. */
export function doneWords(change: ManyChange, changed: number, unchanged: number, left = 0): string[] {
  const now = (n: number, one: string, more: string) => `${devices(n)} ${verb(n, one, more)}`;
  const [did, was] =
    "addTag" in change
      ? [`${now(changed, "has", "have")} the tag ${change.addTag} now.`, "had it already"]
      : "removeTag" in change
        ? [`${now(changed, "doesn't have", "don't have")} the tag ${change.removeTag} any more.`, "didn't have it"]
        : "whose" in change
          ? change.whose === "unknown"
            ? [`Whose ${devices(changed)} ${verb(changed, "is", "are")} is up to the sign-ins again.`, "were already"]
            : [`${now(changed, "is", "are")} ${change.whose === "company" ? "the company's" : "personal"} now.`, "were said to be already"]
        : change.known
          ? [`${now(changed, "belongs", "belong")} here now.`, "did already"]
          : [`${now(changed, "doesn't", "don't")} belong here now.`, "didn't before either"];
  if (changed === 0 && left === 0) return ["Nothing is different: all of them were like that already."];
  const already = unchanged > 0 ? [`${unchanged.toLocaleString("en")} ${changed > 0 ? was : verb(unchanged, "was like that already", "were like that already")}.`] : [];
  return [changed > 0 ? did : "Nothing was changed.", ...already];
}

/** What's chosen. */
interface Selection {
  /** Tells it from every other one, and is another one with each box that somebody ticks. What was asked for one says nothing about another. */
  key: number;
  ids: ReadonlySet<string>;
  /** They're exactly what the search found when somebody asked for all of it. */
  whole: boolean;
}

/** Choosing some of the results, and doing something to all of them. */
export function useChoosing(query: string) {
  const api = useSearchApi();
  const queries = useQueryClient();
  const keys = useRef(0);
  const [selection, setSelection] = useState<Selection>();
  /** The selection that something is being done for. */
  const [working, setWorking] = useState<number>();
  const [error, setError] = useState<{ key?: number; text: string }>();
  const [undoing, setUndoing] = useState(false);
  const { data: done } = useQuery<Done | null>({ queryKey: doneKey, queryFn: () => null, enabled: false, initialData: null, staleTime: Infinity, gcTime: undoFor });
  const setDone = (next: Omit<Done, "until"> | null) => queries.setQueryData<Done | null>(doneKey, next && { ...next, until: Date.now() + undoFor });
  const timers = useRef<ReturnType<typeof setTimeout>[]>([]);

  // Another search is about other devices. Another page of the same one isn't.
  const [about, setAbout] = useState(query);
  if (about !== query) {
    setAbout(query);
    setSelection(undefined);
    setError(undefined);
  }
  useEffect(() => () => timers.current.forEach(clearTimeout), []);
  useEffect(() => {
    if (!done) return;
    const timer = setTimeout(() => queries.setQueryData(doneKey, null), Math.max(0, done.until - Date.now()));
    return () => clearTimeout(timer);
  }, [done, queries]);

  function refresh() {
    const again = () => ["search", "count", "device", "timeline", "document", "network-signins"].forEach((key) => void queries.invalidateQueries({ queryKey: [key] }));
    again();
    timers.current.push(setTimeout(again, indexed));
  }

  /** Does something for what's chosen now. Meanwhile, somebody can have stopped, or have begun to choose something else. */
  async function run(what: (of: Selection) => Promise<(before: Selection) => Selection | undefined>) {
    if (!selection) return;
    const { key } = selection;
    setWorking(key);
    setError(undefined);
    try {
      const next = await what(selection);
      setSelection((now) => (now?.key === key ? next(now) : now));
    } catch (err) {
      setError({ key, text: explainFailure(err).message });
    } finally {
      setWorking((now) => (now === key ? undefined : now));
    }
  }

  /** Chooses others. Whatever is still being asked for what was chosen before doesn't count any more. */
  function choose(ids: (before: ReadonlySet<string>) => Iterable<string>) {
    const key = ++keys.current;
    setSelection((before) => before && { key, ids: new Set(ids(before.ids)), whole: false });
    setError(undefined);
  }

  const full = (selection?.ids.size ?? 0) >= mostAtOnce;
  const ids = selection?.ids;
  const chosen = useMemo(
    () =>
      ids && {
        full,
        has: (id: string) => ids.has(id),
        toggle: (id: string) => choose((before) => (before.has(id) ? [...before].filter((one) => one !== id) : [...before, id])),
      },
    [ids, full],
  );

  return {
    on: selection !== undefined,
    busy: selection ? working === selection.key : undoing,
    done: done ?? undefined,
    error: error && (selection ? error.key === selection.key : error.key === undefined) ? error.text : undefined,
    chosen: chosen ?? null,
    ids,
    count: ids?.size ?? 0,
    whole: selection?.whole ?? false,
    start() {
      setSelection({ key: ++keys.current, ids: new Set(), whole: false });
      setError(undefined);
    },
    /** Stops choosing. What was done before that can still be undone. */
    stop() {
      setSelection(undefined);
      setError(undefined);
    },
    /** Doesn't show what was done any more. */
    close() {
      setDone(null);
      setError(undefined);
    },
    clear: () => choose(() => []),
    /** Adds all that are on this page. */
    page: (hits: Hit[]) => choose((before) => [...before, ...hits.map((h) => h.id)]),
    /** Chooses exactly what the search finds now. */
    all: () =>
      run(async () => {
        const all = await api.found(query);
        return (before) => ({ ...before, ids: new Set(all), whole: true });
      }),
    change: (change: ManyChange) =>
      run(async (of) => {
        const mine = ++sent;
        const { batch, changed, unchanged, left } = await api.changeMany([...of.ids], change);
        if (batch || changed > 0) refresh();
        if (mine === sent) setDone({ text: [...doneWords(change, changed, unchanged, left.total), ...leftWords(left)], batch: batch || undefined });
        return () => undefined;
      }),
    async undo(batch: string) {
      const mine = ++sent;
      setUndoing(true);
      setError(undefined);
      try {
        const { changed, left } = await api.undoMany(batch);
        refresh();
        if (mine === sent) setDone({ text: [`${devices(changed)} ${verb(changed, "is", "are")} as before.`, ...leftWords(left)] });
      } catch (err) {
        setError({ text: explainFailure(err).message });
      } finally {
        setUndoing(false);
      }
    },
  };
}

export type Choosing = ReturnType<typeof useChoosing>;
