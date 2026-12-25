// Goes through every page while each text from the server is hostile, and looks for one that's shown as it came.
// Text from devices has to go through Untrusted or visible(). Here that's noticed for a new page or a new field, too,
// without anybody having to think of it.
//
// It only sees what the sample has, and what's there without filling in a form. So a page still needs its own test
// with a hostile name for the rest, such as errors and rare events.

import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { createMemoryRouter } from "react-router";
import { beforeAll, expect, test, vi } from "vitest";
import { App, createQueryClient } from "../App";
import type * as Source from "../api/source";
import "../pages/search/testing"; // for what jsdom lacks
import { createServices } from "../services";
import { registeredPages } from "../shell/pages";
import { routes } from "../shell/router";
import { shownAsTheyCame } from "./hostile";
import { pages } from "./pages";

// The app decides whether to show made-up devices when it's loaded.
vi.hoisted(() => vi.stubEnv("VITE_SAMPLE", "true"));

// Every area gets its data through this.
vi.mock("../api/source", async (load) => {
  const real = await load<typeof Source>();
  const { hostile } = await import("./hostile");
  const defineSource: typeof real.defineSource = (create) => real.defineSource((transport) => hostile(create(transport) as object) as ReturnType<typeof create>);
  return { ...real, defineSource };
});

beforeAll(() => {
  HTMLCanvasElement.prototype.getContext = () => null; // jsdom has none, and says so each time
});

/** Opens the app at an address. What it returns waits until nothing has been going on for a moment. */
async function open(at: string): Promise<() => Promise<void>> {
  sessionStorage.setItem("panoptes.sample-session", "sam");
  const queries = createQueryClient();
  const router = createMemoryRouter(routes(registeredPages()), { initialEntries: [at] });
  render(<App services={createServices()} router={router} queries={queries} />);
  await screen.findAllByRole("heading", {}, { timeout: 10_000 });
  // One answer can lead to the next question.
  return async () => {
    for (let quiet = 0; quiet < 3; ) {
      await act(() => new Promise((done) => setTimeout(done, 20)));
      quiet = queries.isFetching() > 0 || document.querySelector("[aria-busy='true']") ? 0 : quiet + 1;
    }
  };
}

test.each(pages)("%s shows nothing as it came", { timeout: 60_000 }, async (at) => {
  const settled = await open(at);
  await settled();
  const found = new Set(shownAsTheyCame());
  // And then with everything open that can be opened.
  for (;;) {
    const closed = document.querySelector<HTMLElement>("main :is([aria-expanded='false'], details:not([open])):not([data-opened])");
    if (!closed) break;
    closed.dataset["opened"] = "";
    if (closed instanceof HTMLDetailsElement) closed.open = true;
    else fireEvent.click(closed);
    await settled();
    for (const one of shownAsTheyCame()) found.add(one);
  }
  expect([...found].sort()).toEqual([]);
  expect(document.body.textContent).not.toContain("This page stopped working");
});

test("the hostile text gets as far as the page", async () => {
  await open("/device/dev_02");
  await waitFor(() => expect(document.body.textContent).toContain("tank\\u202edevice.name\\u202c"));
});
