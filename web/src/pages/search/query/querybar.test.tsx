import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { findEditor, renderSearch } from "../testing";

// Holds the editor back until a test lets it arrive.
const editor = vi.hoisted(() => {
  let arrive = () => {};
  const arrived = new Promise<void>((resolve) => (arrive = resolve));
  return { arrived, arrive };
});
vi.mock("./editor", async (original) => {
  await editor.arrived;
  return original();
});

const field = () => screen.findByRole<HTMLInputElement>("textbox", { name: "Search query" });

// These run in order: once the editor has arrived, it's there to stay.

test("searches from a plain field until the editor is there", async () => {
  const user = userEvent.setup();
  const app = renderSearch("/");
  await user.type(await field(), "vendor:tamarind{Enter}");
  await screen.findByRole("heading", { level: 1, name: /^1 device / });
  expect(app.location()).toBe("/?q=vendor%3Atamarind");
  expect((await field()).value).toBe("vendor:tamarind");
});

test("slash moves to the end of the plain field too", async () => {
  const user = userEvent.setup();
  renderSearch("/?q=port:22");
  const plain = await field();
  await user.keyboard("/");
  expect(document.activeElement).toBe(plain);
  expect(plain.value).toBe("port:22");
  expect(plain.selectionStart).toBe(7);
});

test("the editor takes over what was typed, the cursor and the focus", async () => {
  const user = userEvent.setup();
  renderSearch("/");
  const plain = await field();
  await user.type(plain, "port:2");
  plain.setSelectionRange(2, 4);
  editor.arrive();

  const view = await findEditor();
  await waitFor(() => expect(plain.isConnected).toBe(false));
  expect(view.state.doc.toString()).toBe("port:2");
  expect(view.state.selection.main).toMatchObject({ from: 2, to: 4 });
  expect((view.root as ShadowRoot).activeElement).toBe(view.contentDOM);
});

test("the next page has the editor from the start", async () => {
  renderSearch("/?q=port:22");
  const view = await findEditor();
  expect(view.state.doc.toString()).toBe("port:22");
  expect(screen.queryByRole("textbox", { name: "Search query" })).toBeNull();
});
