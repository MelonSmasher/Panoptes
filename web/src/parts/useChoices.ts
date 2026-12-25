import { useCallback } from "react";
import { useSearchParams } from "react-router";

/** Chooses one thing, or several at once. Two calls right after each other would undo the first. */
interface Choose<Name extends string> {
  (name: Name, value: string): void;
  (values: Partial<Record<Name, string>>): void;
}

/**
 * What was chosen on a page, kept in its address, so that it can be bookmarked and sent to
 * somebody. What isn't chosen is empty.
 */
export function useChoices<Name extends string>(...names: Name[]): [Record<Name, string>, Choose<Name>] {
  const [params, setParams] = useSearchParams();
  const chosen = Object.fromEntries(names.map((name) => [name, params.get(name) ?? ""])) as Record<Name, string>;
  const choose = useCallback(
    (what: Name | Partial<Record<Name, string>>, value = "") =>
      setParams(
        (before) => {
          const next = new URLSearchParams(before);
          for (const [name, to] of Object.entries<string | undefined>(typeof what === "string" ? { [what]: value } : what)) {
            if (to) next.set(name, to);
            else next.delete(name);
          }
          return next;
        },
        { replace: true, preventScrollReset: true },
      ),
    [setParams],
  );
  return [chosen, choose];
}
