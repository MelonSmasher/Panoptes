import { useState } from "react";

export type View = "full" | "lines";

const key = "panoptes.results-view";
/** From this many results on, there's more to see with one line for each. */
const many = 25;

function chosen(): View | undefined {
  try {
    const view = sessionStorage.getItem(key);
    return view === "full" || view === "lines" ? view : undefined;
  } catch {
    return undefined; // storage is blocked, so there's no choice to go by
  }
}

/** How to show the results: as somebody chose since they opened the browser, or else by how many there are. */
export function useView(devices: number): [View, (view: View) => void] {
  const [view, setView] = useState(chosen);
  return [
    view ?? (devices >= many ? "lines" : "full"),
    (next) => {
      setView(next);
      try {
        sessionStorage.setItem(key, next);
      } catch {
        // It lasts until the page is left.
      }
    },
  ];
}
