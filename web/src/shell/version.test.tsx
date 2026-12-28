import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, test, vi } from "vitest";
import type { Version } from "../auth/auth";
import { renderSettings } from "../pages/settings/testing";
import { fakeAuth } from "../test/render";

const revision = "4f1c2d9be07a5c3318e6d2f49b0a7c51e8d3f620";
const version: Version = { name: "v1.4.0", revision, since: new Date() };

afterEach(() => {
  vi.unstubAllEnvs();
});

test("the version is below the settings' menu and in the account's, with the commit if somebody gets that", async () => {
  vi.stubEnv("VITE_SOURCE_URL", "");
  const user = userEvent.setup();
  renderSettings("/settings", { auth: fakeAuth({ signedIn: { version } }) });
  const menu = await screen.findByRole("navigation", { name: "Settings" });
  expect(menu.textContent).toMatch(/Version v1\.4\.0Started at \d+:\d\d [AP]MCommit 4f1c2d9be07aSource code \(AGPLv3\)$/);
  const source = within(menu).getByRole("link", { name: "Source code (AGPLv3)" });
  expect(source.getAttribute("href")).toBe("https://github.com/MelonSmasher/Panoptes");
  expect(source.getAttribute("rel")).toContain("noreferrer");
  await user.click(screen.getByRole("button", { name: "sam" }));
  expect(within(screen.getAllByRole("banner")[0]!).getByText("v1.4.0")).toBeTruthy();
});

test("who isn't an administrator gets it without the commit", async () => {
  const url = `https://github.com/MelonSmasher/Panoptes/tree/${revision}`;
  vi.stubEnv("VITE_SOURCE_URL", url);
  const user = userEvent.setup();
  renderSettings("/settings/account", { auth: fakeAuth({ signedIn: { role: "viewer", version: { ...version, revision: undefined } } }) });
  await user.click(await screen.findByRole("button", { name: "sam" }));
  const header = screen.getAllByRole("banner")[0]!;
  expect(header.textContent).toContain("Version v1.4.0");
  expect(header.textContent).not.toContain("Commit");
  expect(within(header).getByRole("link", { name: "Source code (AGPLv3)" }).getAttribute("href")).toBe(url);
});

test("pages from before an upgrade say so, and can be loaded again", async () => {
  const user = userEvent.setup();
  let running = version;
  const auth = fakeAuth({ signedIn: {} });
  const state = auth.state.bind(auth);
  auth.state = async () => {
    const answer = await state();
    return { ...answer, session: answer.session && { ...answer.session, version: running } };
  };
  renderSettings("/settings/account", { auth });
  await screen.findByRole("navigation", { name: "Settings" });
  expect(screen.queryByRole("link", { name: "Load the new pages" })).toBeNull();
  running = { ...version, name: "v1.5.0" };
  await user.click(screen.getByRole("button", { name: "sam" }));
  const [link] = await screen.findAllByRole("link", { name: "Load the new pages" });
  expect(link!.getAttribute("href")).toBe("/settings/account");
  await waitFor(() => expect(screen.getAllByText("v1.5.0").length).toBeGreaterThan(0));
});
