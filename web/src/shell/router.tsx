import { createBrowserRouter, Link, Navigate, useRouteError, type RouteObject } from "react-router";
import { wasGoingTo } from "../auth/returning";
import { Frame } from "./Frame";
import { Notice } from "./Notice";
import type { Page } from "./pages";
import { useTitle } from "./useTitle";

/** One route for each page, inside the frame. */
export function routes(pages: Page[]): RouteObject[] {
  return [
    {
      element: <Frame pages={pages} />,
      hydrateFallbackElement: <></>,
      children: [
        ...pages.map(
          (page): RouteObject => ({
            path: page.path,
            errorElement: <PageCrashed />,
            lazy: async () => ({ Component: (await page.load()).default }),
          }),
        ),
        // Whoever comes back from the provider, or signs in there with a password, goes where they were going.
        { path: "/sign-in", element: <Onward /> },
        { path: "*", element: <PageMissing /> },
      ],
    },
  ];
}

export function createAppRouter(pages: Page[]) {
  return createBrowserRouter(routes(pages), { basename: import.meta.env.BASE_URL });
}

const Onward = () => <Navigate to={wasGoingTo()} replace />;

function PageMissing() {
  useTitle("Page not found");
  return (
    <Notice heading="h1" title="There's no page at this address" actions={<Link to="/">Search your devices</Link>}>
      <p>The link may be old, or mistyped.</p>
    </Notice>
  );
}

function PageCrashed() {
  const error = useRouteError();
  // A page's code can't be loaded any more once a new version has replaced it.
  const outdated = error instanceof TypeError && /import|module/i.test(error.message);
  useTitle("Something went wrong");
  return (
    <div role="alert">
      <Notice
        heading="h1"
        title={outdated ? "This page couldn't be loaded" : "This page stopped working"}
        actions={
          <button className="button" type="button" onClick={() => window.location.reload()}>
            Reload
          </button>
        }
      >
        <p>
          {outdated
            ? "Panoptes may have been updated, or the server can't be reached."
            : "It's a bug in Panoptes. Reloading usually helps; the browser's console has the details."}
        </p>
      </Notice>
    </div>
  );
}
