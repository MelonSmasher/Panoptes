import { useRef, useState } from "react";

/** What a field says, in words. */
export interface Says {
  label: string;
  value: string;
}

/** What changed since a form was opened. */
export interface Diff {
  now: Says[];
  /** True once any conflict had nothing visible differ (such as a secret), so later conflicts keep saying so. */
  hidden: boolean;
}

/** Whatever says which state it is of. */
interface Revised {
  revision?: string | number;
}

/** Settings as somebody has opened them, for a form that replaces all of them. */
export interface Opened<T extends Revised = Revised> {
  /**
   * What they were then, for the fields to start with. The page goes on being brought up to date, and with what it has by now, two kinds
   * of field would change under somebody's hands: a text field that was empty when it was opened, and a list with a choice that's only
   * in it because it was set, which falls back to its first one. Then "Save mine anyway" would save something else.
   */
  first: T;
  /** Which ones they are, if that can be chosen in the form. */
  of?: string;
  /** What to send along: the revision that was opened, or that somebody has been shown since. */
  revision(): T["revision"];
  /** The settings that go with that revision, even if the page has not caught up yet. */
  shown(): T;
  /** Fetches what's there now, and says where that differs from what was opened. Not set if it's gone. */
  again(): Promise<Diff | undefined>;
}

/**
 * Remembers the revision that a form was opened with. The page around it goes on being brought up to date, so what it has isn't
 * what somebody has seen. For the same reason, latest asks the server itself: with what the page has, the form could go away
 * together with what was typed. says puts the settings into words, always with the same labels.
 */
export function useOpened<T extends Revised>(opened: T, latest: () => Promise<T | undefined>, says: (now: T) => Says[], of?: string): Opened<T> {
  const [first] = useState(opened);
  /** What somebody has been shown of each. */
  const [seen, setSeen] = useState(() => new Map<string | undefined, T>());
  /** Which ones have had a change that can't be shown here. */
  const hidden = useRef(new Set<string | undefined>());
  return {
    first,
    of,
    revision: () => (seen.get(of) ?? first).revision,
    shown: () => seen.get(of) ?? first,
    async again() {
      const now = await latest();
      if (!now) return undefined;
      // With what was opened, so that nothing gets lost of what several people have changed one after the other. And with what was
      // shown last, for what somebody has changed back.
      const before = says(first);
      const last = says(seen.get(of) ?? first);
      const next = says(now);
      setSeen((all) => new Map(all).set(of, now));
      if (!next.some(({ value }, i) => value !== last[i]?.value)) hidden.current.add(of);
      return {
        now: next.filter(({ value }, i) => value !== before[i]?.value || value !== last[i]?.value),
        hidden: hidden.current.has(of),
      };
    },
  };
}
