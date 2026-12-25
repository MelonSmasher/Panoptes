import { cleanup, render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, expect, test, vi } from "vitest";
import { Tabs } from "./Tabs";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const groups = [[{ to: "/a", name: "Eyes", end: true }, { to: "/a/b", name: "Sites" }], [{ to: "/c", name: "People" }]];
const at = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <Tabs label="Settings" groups={groups} />
    </MemoryRouter>,
  );

test("the tab of the page says so, and only that one", () => {
  at("/a/b");
  const tabs = within(screen.getByRole("navigation", { name: "Settings" })).getAllByRole("link");
  expect(tabs.map((a) => [a.textContent, a.getAttribute("aria-current")])).toEqual([["Eyes", null], ["Sites", "page"], ["People", null]]);
});

test("if they don't all fit, the chosen one is brought into the middle", () => {
  // As on a phone: 100 pixels for tabs of 80, of which the last is the chosen one.
  vi.spyOn(Element.prototype, "getBoundingClientRect").mockImplementation(function (this: Element) {
    const left = ["Eyes", "Sites", "People"].indexOf(this.textContent ?? "");
    return left >= 0 ? new DOMRect(20 + left * 80, 0, 80, 20) : new DOMRect(20, 0, 100, 20);
  });
  at("/c");
  expect(screen.getByRole("navigation").scrollLeft).toBe(150);
});
