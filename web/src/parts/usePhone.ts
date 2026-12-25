import { useSyncExternalStore } from "react";

// The same width as in the stylesheets. A laptop's window at 200% is as narrow.
const query = () => (typeof window.matchMedia === "function" ? window.matchMedia("(max-width: 43.75rem)") : undefined);

const subscribe = (onChange: () => void) => {
  const width = query();
  width?.addEventListener("change", onChange);
  return () => width?.removeEventListener("change", onChange);
};

/** Whether the page is as narrow as on a phone, for what a stylesheet can't change by itself. */
export const usePhone = (): boolean => useSyncExternalStore(subscribe, () => query()?.matches ?? false);
