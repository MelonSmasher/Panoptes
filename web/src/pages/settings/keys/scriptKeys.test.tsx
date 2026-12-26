import { Code, ConnectError } from "@connectrpc/connect";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import guide from "../../../../../docs/scripts.md?raw";
import { createSampleSettings } from "../data/sample";
import type { ScriptKey } from "../data/types";
import { renderSettings } from "../testing";
import { endOf } from "./ScriptKeys";

const row = async (name: string) => (await screen.findByRole("heading", { level: 2, name })).closest("li")!;
const days = (n: number) => new Date(Date.now() + n * 86_400_000);
const key = (more: Partial<ScriptKey>): ScriptKey => ({ id: "k", name: "Mine", vulnerabilities: false, notes: false, created: days(-10), sleeps: days(170), ...more });
const only = (...keys: ScriptKey[]) => ({ api: { scriptKeys: async () => keys } });

test("lists the keys, what each one sees, and when and from where it was used", async () => {
  renderSettings("/settings/script-keys");
  const report = await row("Nightly report");
  expect(report.textContent).toContain("Sees vulnerabilities, but no notes.");
  expect(report.textContent).toContain("last used 9 hours ago from 192.0.2.10");
  expect(report.textContent).not.toContain("asleep");
  expect(within(report).queryByRole("button", { name: /awake|Wake/ })).toBeNull();
  // What's over is folded away.
  expect(screen.getByText("Keys that no longer work (1)")).toBeTruthy();
});

test("a key says when it's about to fall asleep, and can be kept awake", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/script-keys");
  const list = await row("Compare with the asset list");
  expect(list.textContent).toMatch(/It falls asleep in 1[12] days if nothing uses it until then\./);
  await user.click(within(list).getByRole("button", { name: /^Keep it awake/ }));
  await user.click(screen.getByRole("button", { name: "Keep the key awake" }));
  await waitFor(async () => expect((await row("Compare with the asset list")).textContent).not.toContain("falls asleep"));
  expect(screen.getByText("The key for Compare with the asset list stays awake for another half a year.")).toBeTruthy();
});

test("one that's asleep says so, and can be woken", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/script-keys");
  const audit = await row("Audit in spring");
  expect(audit.textContent).toContain("It's asleep, because nobody has used it for half a year.");
  await user.click(within(audit).getByRole("button", { name: /^Wake it up/ }));
  await user.click(screen.getByRole("button", { name: "Wake the key" }));
  await waitFor(async () => expect((await row("Audit in spring")).textContent).not.toContain("asleep"));
});

test("a key that's over anyway before it would fall asleep doesn't ask for anything", async () => {
  renderSettings("/settings/script-keys", only(key({ expires: days(5), sleeps: days(12) }), key({ id: "2", name: "Longer", expires: days(40), sleeps: days(12) })));
  expect((await row("Mine")).textContent).not.toContain("falls asleep");
  expect((await row("Mine")).textContent).toContain("works until");
  expect((await row("Longer")).textContent).toContain("falls asleep in 1");
});

test("one that's revoked or past its end can't be used or changed any more", async () => {
  renderSettings("/settings/script-keys", only(key({ revoked: days(-1), sleeps: days(-2) }), key({ id: "2", name: "Ended", expires: days(-1) })));
  expect(await screen.findByText("Keys that no longer work (2)")).toBeTruthy();
  expect(screen.getByText("No script can ask anything")).toBeTruthy();
  for (const name of ["Mine", "Ended"]) {
    const one = screen.getByText(name).closest("li")!;
    expect(within(one).queryByRole("button")).toBeNull();
    expect(one.textContent).not.toContain("asleep");
  }
  expect(screen.getByText("Ended").closest("li")!.textContent).toContain("worked until");
});

test("a new key sees nothing more unless somebody says so, and is shown once", async () => {
  const user = userEvent.setup();
  const createScriptKey = vi.fn(createSampleSettings().createScriptKey);
  renderSettings("/settings/script-keys", { api: { createScriptKey } });
  await user.click(await screen.findByRole("button", { name: "Create a key" }));
  await user.type(await screen.findByLabelText("What it's for"), "Inventory");
  expect(screen.getAllByRole<HTMLInputElement>("checkbox").map((c) => c.checked)).toEqual([false, false]);
  expect(screen.getByText("This page doesn't use HTTPS,")).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Create the key" }));

  const secret = await within(await screen.findByRole("group", { name: "The key" })).findByText(/^panoptes_script_/);
  expect(createScriptKey).toHaveBeenCalledWith({ name: "Inventory", vulnerabilities: false, notes: false, expires: undefined });
  expect(screen.getByRole("group", { name: "A request with the key" }).textContent).toContain('/api/v1/count?q=port:22"');
  const { textContent } = secret;
  await user.click(screen.getByRole("button", { name: "I've copied the key" }));
  expect(document.body.textContent).not.toContain(textContent);
});

test("a key can see more, and end with a day", async () => {
  const user = userEvent.setup();
  const createScriptKey = vi.fn(createSampleSettings().createScriptKey);
  renderSettings("/settings/script-keys", { api: { createScriptKey } });
  await user.click(await screen.findByRole("button", { name: "Create a key" }));
  await user.type(await screen.findByLabelText("What it's for"), "Audit");
  await user.click(screen.getByLabelText("Known vulnerabilities"));
  await user.click(screen.getByLabelText("Notes about devices"));
  await user.type(screen.getByLabelText("Works until the end of"), "2999-12-31");
  await user.click(screen.getByRole("button", { name: "Create the key" }));
  await screen.findByRole("group", { name: "The key" });
  expect(createScriptKey).toHaveBeenCalledWith({ name: "Audit", vulnerabilities: true, notes: true, expires: new Date(2999, 11, 31, 23, 59, 59) });
});

test("the end of a day is its last second, where somebody is", () => {
  expect(endOf("2027-02-28")).toEqual(new Date(2027, 1, 28, 23, 59, 59));
  expect(endOf("")).toBeUndefined();
});

test("revoking takes a second step, and says what breaks", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/script-keys");
  await user.click(within(await row("Nightly report")).getByRole("button", { name: /^Revoke/ }));
  expect(screen.getByText(/Scripts that use it get no more answers/)).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Revoke the key" }));
  await screen.findByText("Keys that no longer work (2)");
  expect(screen.getByText("Revoked the key for Nightly report.")).toBeTruthy();
});

test("a failure keeps the panel open, and says what happened", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/script-keys", { api: { wakeScriptKey: () => Promise.reject(new ConnectError("this key's time is over; make another one", Code.FailedPrecondition)) } });
  await user.click(within(await row("Audit in spring")).getByRole("button", { name: /^Wake it up/ }));
  await user.click(screen.getByRole("button", { name: "Wake the key" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/time is over/i);
});

test("where a key was used from is only text", async () => {
  renderSettings("/settings/script-keys", only(key({ name: "<b>x</b>", lastUsed: days(-1), lastFrom: "<i>y</i>" })));
  const one = await row("<b>x</b>");
  expect(one.querySelector("b, i")).toBeNull();
  expect(one.textContent).toContain("from <i>y</i>");
});

test("the guide is there, and has every address that the page names", async () => {
  renderSettings("/settings/script-keys");
  await row("Nightly report");
  const paths = [...document.querySelectorAll(".calls dt")].map((dt) => dt.textContent!.split("?")[0]!);
  expect(paths).toHaveLength(4);
  for (const path of paths) expect(guide).toContain(path);
});
