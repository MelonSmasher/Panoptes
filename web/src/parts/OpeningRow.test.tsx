import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, test, vi } from "vitest";
import { OpeningRow } from "./OpeningRow";
import { Table } from "./Table";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const show = (startOpen?: boolean) =>
  render(
    <Table label="Things" columns={["Name", "Color"]}>
      <OpeningRow name="A box" columns={2} startOpen={startOpen} cells={<td>Black, as <a href="#that">that one</a></td>}>
        <button type="button">Take it</button>
      </OpeningRow>
    </Table>,
  );
const name = () => screen.getByRole("button", { name: "A box" });
const isOpen = () => name().getAttribute("aria-expanded") === "true";

test("its button opens it and closes it again, and says which row it opens", async () => {
  const user = userEvent.setup();
  show();
  expect([isOpen(), screen.queryByText("Take it")]).toEqual([false, null]);
  name().focus();
  await user.keyboard("{Enter}");
  const below = document.getElementById(name().getAttribute("aria-controls")!)!;
  expect([isOpen(), below.tagName, within(below).getByRole("button").textContent]).toEqual([true, "TR", "Take it"]);
  expect(name().closest("tr")!.nextElementSibling).toBe(below);
  expect(below.querySelector("td")!.colSpan).toBe(2);
  await user.keyboard("{Enter}");
  expect([isOpen(), screen.queryByText("Take it")]).toEqual([false, null]);
});

test("the rest of the row does the same, but not a link in it, nor what it opened to", async () => {
  const user = userEvent.setup();
  show();
  await user.click(screen.getByRole("link", { name: "that one" }));
  expect(isOpen()).toBe(false);
  await user.click(screen.getByText(/^Black, as/));
  expect(isOpen()).toBe(true);
  await user.click(screen.getByRole("button", { name: "Take it" }));
  expect(isOpen()).toBe(true);
});

test("marking text in it doesn't open it", async () => {
  const user = userEvent.setup();
  show();
  vi.spyOn(window, "getSelection").mockReturnValue({ isCollapsed: false } as Selection);
  await user.click(screen.getByText(/^Black, as/));
  expect(isOpen()).toBe(false);
});

test("it can be open from the start", () => {
  show(true);
  expect(isOpen()).toBe(true);
  expect(screen.getByRole("button", { name: "Take it" })).toBeDefined();
});

test("the one that a link leads to is open and has the focus, also if the link comes later", () => {
  const table = (here: string) => (
    <Table label="Things" columns={["Name"]}>
      {["A box", "A bag"].map((name) => (
        <OpeningRow key={name} name={name} columns={1} cells={null} here={name === here}>
          Inside
        </OpeningRow>
      ))}
    </Table>
  );
  const { rerender } = render(table("A box"));
  expect([isOpen(), document.activeElement]).toEqual([true, name()]);
  rerender(table("A bag"));
  const bag = screen.getByRole("button", { name: "A bag" });
  expect([bag.getAttribute("aria-expanded"), document.activeElement]).toEqual(["true", bag]);
});
