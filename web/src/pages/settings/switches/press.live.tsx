// What somebody does in the page, on a real server: internal/api/pagetest has it, plays the eye's part, and counts.

import { createConnectTransport } from "@connectrpc/connect-web";
import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test } from "vitest";
import { serverAuth } from "../../../auth/auth";
import { page, renderApp } from "../../../test/render";
import SettingsPage from "../SettingsPage";

const { VITE_ONE_WINDOW, VITE_TWO_WINDOWS } = import.meta.env as Record<string, string>;
const all = "Let Panoptes look after these 6";
// They only cost time when something is wrong. A machine that tests several trains can be very slow.
const slow = { timeout: 60_000 };
const whole = { timeout: 240_000 };

function open(server: string, at: string) {
  const transport = createConnectTransport({ baseUrl: server });
  renderApp([page("/settings/*", SettingsPage, { label: "Settings", to: "/settings", order: 9 })], { at, transport, auth: serverAuth(transport) });
}

/** What happens on the server's side meanwhile. */
const then = async (server: string, what: "later" | "asked" | "tried") => expect((await fetch(`${server}/test/${what}`)).status).toBe(200);

test("one press, from the offer to the one that turned the login down", whole, async () => {
  const user = userEvent.setup();
  const server = VITE_ONE_WINDOW!;
  open(server, "/settings/switches");
  await user.click(await screen.findByRole("link", { name: all }, slow));
  const button = await screen.findByRole("button", { name: all }, slow);
  expect(screen.getByRole("region", { name: "What this starts" }).textContent).toContain("In 10.0.0.0/24, each of these 6 is tried with the login Office, encrypted, from eye-office.");

  // It's a while since they've signed in, so the server asks who they are, and the press goes on after that.
  await then(server, "later");
  await user.click(button);
  const question = await screen.findByRole("dialog", {}, slow);
  await user.type(within(question).getByLabelText(/password/i), "a long enough password{Enter}");
  await user.click(await screen.findByRole("checkbox", { name: "I know that a passphrase under 16 characters can be guessed" }, slow));
  await user.click(screen.getByRole("button", { name: "Let Panoptes look after them" }));
  await screen.findByRole("heading", { name: "Panoptes looks after them now" }, slow);

  // From here on, it goes on by itself, and nothing is offered again.
  const offers = () => screen.queryAllByRole("button", { name: /^Let Panoptes look after/ }).map((b) => b.textContent);
  await user.click(screen.getByRole("link", { name: /^See how they're doing/ }));
  await screen.findByRole("region", { name: "6 are read" }, slow);
  expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("Gear in 10.0.0.0/24");
  expect(offers()).toEqual([]);

  // One of them is taken out of service, and brought back. That's somebody's word, so nothing goes on for it from before.
  cleanup();
  open(server, "/settings/switches");
  await user.click(await screen.findByRole("button", { name: "Take out of service sw-6" }, slow));
  await user.click(await screen.findByRole("button", { name: "Take it out of service" }, slow));
  await user.click(await screen.findByRole("link", { name: "1 more is out of service" }, slow));
  await user.click(await screen.findByRole("button", { name: "Bring it back sw-6" }, slow));
  await user.click(await screen.findByRole("button", { name: "Bring it back" }, slow));
  await screen.findByText(/^sw-6 is back in service/, {}, slow);

  const again = async () => {
    cleanup();
    open(server, "/settings/switches");
    return (await screen.findByRole("heading", { name: "10.0.0.0/24" }, slow)).closest("li")!;
  };
  await then(server, "asked");
  await within(await again()).findAllByText(/^The network's login is being tried on it/, {}, slow);
  expect(await screen.findByRole("region", { name: "One is set up by hand" }, slow)).toBeTruthy(); // the one that was brought back

  // The one that turned it down is offered again as well, and says so. The one that nobody has added is read by now, as was said.
  await then(server, "tried");
  const network = await again();
  await within(network).findByText(/^It has turned down every login of the network/, {}, slow);
  await screen.findByRole("region", { name: "2 are set up by hand" }, slow);
  expect(network.textContent).toContain("7 are read");
  expect(network.textContent).toContain("ap-9");
});

test("two windows at the same moment", whole, async () => {
  const user = userEvent.setup();
  const server = VITE_TWO_WINDOWS!;
  open(server, "/settings/switches/look-after");
  open(server, "/settings/switches/look-after");
  const buttons = await waitFor(() => {
    const both = screen.getAllByRole("button", { name: all });
    expect(both).toHaveLength(2);
    return both;
  }, slow);
  const windows = [...document.body.children].map((w) => within(w as HTMLElement));
  // Each of them twice.
  for (const button of [...buttons, ...buttons]) button.click();
  // Whoever was slower is told, and presses again. Whatever way it takes, both end where it's done.
  const isDone = (w: (typeof windows)[number]) => w.queryByText(/^(Panoptes looks after (them now|all of them)|6 are being tried)$/) !== null;
  await waitFor(async () => {
    for (const w of windows) {
      const [accept, press] = [w.queryByRole("checkbox", { name: "I know that a passphrase under 16 characters can be guessed" }), w.queryByRole("button", { name: new RegExp(`^(${all}|Let Panoptes look after them)$`) })];
      if (accept && !(accept as HTMLInputElement).checked) await user.click(accept);
      if (press && !(press as HTMLButtonElement).disabled) await user.click(press);
    }
    // If one doesn't get there, this says what's on it.
    expect(windows.map((w) => isDone(w) || w.getByRole("main").textContent!.replace(/^.*Back to the network gear/s, ""))).toEqual([true, true]);
  }, { ...slow, interval: 200 });
  expect(screen.queryByText(/^Not looked after/)).toBeNull();
  await then(server, "asked");
  await then(server, "tried");
});
