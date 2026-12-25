import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { renderSettings } from "../testing";

vi.hoisted(() => vi.stubEnv("VITE_SAMPLE", "true"));

test("sign-in servers report gaps, show a key once and remove all its records", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/sign-in-servers");
  const east = (await screen.findByRole("heading", { name: "East" })).closest("li")!;
  expect(east.textContent).toContain("256 stored");
  await user.click(within(east).getByText("Gaps in the log (1)"));
  expect(within(east).getAllByText(/From/)[0]!.querySelectorAll("time")).toHaveLength(2);
  await user.click(screen.getByRole("button", { name: "Add a server" }));
  await user.type(screen.getByLabelText("Server name"), "West");
  await user.click(screen.getByRole("button", { name: "Create the key" }));
  await user.click(await screen.findByRole("button", { name: "I've copied the key" }));
  expect(screen.queryByText("Copy it now.")).toBeNull();
  const west = (await screen.findByRole("heading", { name: "West" })).closest("li")!;
  await user.click(within(east).getByRole("button", { name: /Delete/ }));
  expect(await screen.findByText("9 devices have sign-ins from it.")).toBeTruthy();
  expect(screen.getByText(/^If the server has only retired, revoke its key instead/)).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  await user.click(within(west).getByRole("button", { name: /Delete/ }));
  await user.click(screen.getByRole("button", { name: "Delete the server" }));
  await screen.findByText("Deleted West and its sign-ins.");
  expect(screen.queryByRole("heading", { name: "West" })).toBeNull();
});
