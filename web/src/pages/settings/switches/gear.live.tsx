// What somebody does in the page, on a real server: internal/api/pagetest has it, plays the eye's part, and counts.

import { createConnectTransport } from "@connectrpc/connect-web";
import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test } from "vitest";
import { serverAuth } from "../../../auth/auth";
import { page, renderApp } from "../../../test/render";
import SettingsPage from "../SettingsPage";

const { VITE_ONE_WINDOW, VITE_TWO_WINDOWS } = import.meta.env as Record<string, string>;
// They only cost time when something is wrong. A machine that tests several trains can be very slow.
const slow = { timeout: 60_000 };
const whole = { timeout: 240_000 };

function open(server: string, at: string) {
  const transport = createConnectTransport({ baseUrl: server });
  renderApp([page("/settings/*", SettingsPage, { label: "Settings", to: "/settings", order: 9 })], { at, transport, auth: serverAuth(transport) });
}

/** What happens on the server's side meanwhile. */
const then = async (server: string, what: "later" | "round" | "asked" | "tried") => expect((await fetch(`${server}/test/${what}`)).status).toBe(200);

test("gear that was set up by hand brings more, until somebody leaves its network alone", whole, async () => {
  const user = userEvent.setup();
  const server = VITE_ONE_WINDOW!;
  const again = async () => {
    cleanup();
    open(server, "/settings/switches");
    return (await screen.findByRole("heading", { name: "10.0.0.0/24" }, slow)).closest("article")!;
  };
  // Nobody has done anything about it but set them up.
  await then(server, "round");
  const one = await again();
  await waitFor(() => expect(one.textContent).toMatch(/Panoptes has looked for more gear here since .*, because you added sw-1, sw-2 and 4 others\./), slow);
  await waitFor(() => expect(one.textContent).toContain("is short enough to be guessed"), slow);
  expect(screen.queryByRole("checkbox")).toBeNull();

  // The seventh is found, and one of the six doesn't take the login of the network. It's read with its own all the same.
  await then(server, "round");
  await then(server, "asked");
  await then(server, "tried");
  const network = await again();
  // They've only just been added, so nobody has read them yet, and nobody has to do anything about that.
  await within(network).findByRole("heading", { name: "7 are being looked at", level: 4 }, slow);
  expect(document.querySelector(".nets__total")!.textContent).toBe("7 are being looked at");
  expect(network.textContent).toContain("ap-9");

  // Leaving it alone takes no password. Looking there again does, and goes on right after it.
  await then(server, "later");
  await user.click(within(network).getByRole("button", { name: "Leave this network alone 10.0.0.0/24" }));
  await within(network).findByText(/^Left alone since/, {}, slow);
  expect(screen.queryByRole("dialog")).toBeNull();
  await user.click(screen.getByRole("button", { name: "Look for gear here again 10.0.0.0/24" }));
  const question = await screen.findByRole("dialog", {}, slow);
  await user.type(within(question).getByLabelText(/password/i), "a long enough password{Enter}");
  // Somebody has said so now, so it no longer goes by what was set up by hand.
  await screen.findByText(/^Panoptes has looked for gear here since .*, with the login/, {}, slow);
});

test("two windows save the same form at the same moment", whole, async () => {
  const user = userEvent.setup();
  const server = VITE_TWO_WINDOWS!;
  open(server, "/settings/switches/find");
  open(server, "/settings/switches/find");
  await waitFor(() => expect(screen.getAllByRole("button", { name: "Save" })).toHaveLength(2), slow);
  const windows = [...document.body.children].map((w) => within(w as HTMLElement));
  for (const [index, w] of windows.entries()) {
    await user.type(w.getByLabelText("What to call it here"), `Office ${4 + index}`);
    await user.type(w.getByLabelText("Passphrase for authentication"), "a long passphrase 1");
    await user.type(w.getByLabelText("Passphrase for encryption"), "a long passphrase 2");
    await user.type(w.getByLabelText("Others"), `10.0.${4 + index}.0/24, 10.0.6.0/24`);
  }
  const buttons = screen.getAllByRole("button", { name: "Save" });
  // Each of them twice.
  for (const button of [...buttons, ...buttons]) button.click();
  // One has saved it. The other one is told, and nothing of it is there: no second login or first network from the losing window.
  await waitFor(() => {
    const saved = windows.filter((w) => w.queryByRole("heading", { name: "10.0.6.0/24" }));
    const told = windows.filter((w) => w.queryAllByRole("alert").some((a) => /already/.test(a.textContent ?? "")));
    expect([saved.length, told.length]).toEqual([1, 1]);
  }, slow);
});
