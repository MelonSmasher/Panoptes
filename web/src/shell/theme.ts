import { useCallback, useState } from "react";

export type Theme = "dark" | "light";

const key = "panoptes.theme"; // public/theme.js reads it too

/** The theme in use, and a function to change it. The choice is kept in this browser. */
export function useTheme(): [Theme, (theme: Theme) => void] {
  const [theme, setTheme] = useState<Theme>(() =>
    document.documentElement.dataset.theme === "dark" ? "dark" : "light",
  );
  const choose = useCallback((next: Theme) => {
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem(key, next);
    } catch {
      // Storage is blocked, so the choice lasts until the page is closed.
    }
    setTheme(next);
  }, []);
  return [theme, choose];
}
