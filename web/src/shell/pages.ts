import type { ComponentType } from "react";

/**
 * A page of the app. To add one, put a file called page.ts anywhere under src/pages and export
 * definePage({...}) from it as the default. Nothing else has to change.
 */
export interface Page {
  /** The route, as React Router writes them: "/device/:id". */
  path: string;
  /** Loads the component, which is the module's default export. */
  load: () => Promise<{ default: ComponentType }>;
  /** Puts a link in the header. Lower orders come first. It leads to the path, or else to "to". */
  nav?: { label: string; order: number; to?: string; /** Set if nobody else gets the page. */ only?: "admin" };
}

export function definePage(page: Page): Page {
  return page;
}

/** Every page that registered itself. */
export function registeredPages(): Page[] {
  const modules = import.meta.glob<Page>("../pages/**/page.ts", { eager: true, import: "default" });
  return Object.values(modules);
}
