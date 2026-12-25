import { lazy, Suspense } from "react";
import { TopBar } from "../shell/TopBar";

// Somebody who came to change a setting shouldn't wait for it.
const QueryBar = lazy(async () => ({ default: (await import("../pages/search/query/QueryBar")).QueryBar }));

/** The search in the header, for pages that aren't about a search of their own. */
export function SearchBar() {
  return (
    <TopBar>
      <Suspense>
        <QueryBar />
      </Suspense>
    </TopBar>
  );
}
