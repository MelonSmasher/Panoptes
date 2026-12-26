import { Code, ConnectError } from "@connectrpc/connect";
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test } from "vitest";
import { createSampleApi } from "../data/sample";
import type { Deletion } from "../data/types";
import { fakeAuth } from "../../../test/render";
import { renderSearch } from "../testing";

const button = (name: string) => screen.findByRole("button", { name });
const question = () => screen.findByRole("group", { name: "Delete it for good" });

const deletion: Deletion = { name: "iPhone ·91:3f:a2", firstSeen: new Date(2026, 2, 3), lastSeen: new Date(2026, 5, 1), ownedAddresses: [], partNames: [], inUse: false, ownershipRevision: "preview", parts: [], inSettings: false, hereLately: false, returns: false, addresses: 0, services: 0, screenshots: 0, events: 0, alerts: 0, mentions: 0 };

test("says before what goes and what stays, and then it's gone", async () => {
  const user = userEvent.setup();
  const sample = createSampleApi();
  renderSearch("/device/dev_02", sample);
  await user.click(await button("Delete it for good"));
  const form = await question();
  await within(form).findByRole("heading", { name: "Delete tank for good?" });
  expect(form.textContent).toMatch(/It was seen at .*/);
  expect(form.textContent).toContain("pictures that you refused may be allowed again");
  const goes = within(form).getByRole("region", { name: "What goes" }).textContent!;
  expect(goes).toMatch(/Its history since .*, with \d+ address(es)?, \d+ services, .* and \d+ events/);
  expect(goes).toContain("Who signed in with it on the network");
  const stays = within(form).getByRole("region", { name: "What stays" }).textContent!;
  for (const word of ["Your backups", "Messages that were sent", "log of changes, for 2 years", "script queries, for 90 days", "own services, for up to 30 days", "serial numbers and SNMPv3 engine ID, so that it's left alone"]) expect(stays).toContain(word);
  expect(stays).not.toContain("timelines of others");
  // Pressing Enter twice deletes nothing.
  expect(document.activeElement?.textContent).toBe("Keep it");
  await user.click(within(form).getByRole("button", { name: "Delete it for good" }));
  await screen.findByRole("heading", { level: 1, name: "It's deleted" });
  expect(screen.getByRole("status").textContent).toBe("tank is gone, with everything that was known about it.");
  await expect(sample.device("dev_02")).rejects.toThrow("There's no device");
});

test("leaves it alone if somebody thinks better of it", async () => {
  const user = userEvent.setup();
  let deleted = 0;
  renderSearch("/device/dev_02", { previewDeletion: async () => deletion, deleteDevice: async () => (deleted++, { staysDeleted: true, journalFailed: false }) });
  await user.click(await button("Delete it for good"));
  await user.click(within(await question()).getByRole("button", { name: "Keep it" }));
  expect(screen.queryByRole("group", { name: "Delete it for good" })).toBeNull();
  expect(deleted).toBe(0);
});

test("says what else goes and stays, if there's any", async () => {
  const user = userEvent.setup();
  renderSearch("/device/dev_02", { previewDeletion: async () => ({ ...deletion, parts: ["a", "b"], partNames: ["Desk", "Phone"], addresses: 1, alerts: 2, mentions: 1 }) });
  await user.click(await button("Delete it for good"));
  await screen.findByText("Desk");
  const text = (await question()).textContent!;
  expect((await question()).textContent).toContain("Also Desk");
  expect((await question()).textContent).toContain("Also Phone");
  expect((await question()).textContent).toContain("with 1 address and 2 alerts");
  expect((await question()).textContent).toContain("1 conflict in the timelines of others");
  expect(text).not.toContain("It was seen");
});

test("says before if a restore can bring it back", async () => {
  const user = userEvent.setup();
  let returns = false;
  renderSearch("/device/dev_02", { previewDeletion: async () => ({ ...deletion, returns }) });
  await user.click(await button("Delete it for good"));
  await screen.findByText("Your backups, and a record of the deletion");
  await user.click(within(await question()).getByRole("button", { name: "Keep it" }));
  returns = true;
  await user.click(await button("Delete it for good"));
  await screen.findByText("Your backups, which can bring it back");
  expect(screen.queryByText(/a record of the deletion/)).toBeNull();
});

test("sends whoever wants to delete a switch to the settings", async () => {
  const user = userEvent.setup();
  renderSearch("/device/dev_sw_office");
  await user.click(await button("Delete it for good"));
  expect((await screen.findByRole("link", { name: "Remove it in the settings" })).getAttribute("href")).toBe("/settings/switches");
  expect(within(await question()).queryByRole("button")).toBeNull();
});

test("says so if the server didn't let it go", async () => {
  const user = userEvent.setup();
  renderSearch("/device/dev_02", {
    previewDeletion: async () => deletion,
    deleteDevice: () => Promise.reject(new ConnectError("this is a network device in the settings. Remove it there first", Code.FailedPrecondition)),
  });
  await user.click(await button("Delete it for good"));
  await user.click(await within(await question()).findByRole("button", { name: "Delete it for good" }));
  expect((await screen.findByRole("alert")).textContent).toContain("network device in the settings");
  expect(screen.getByRole("heading", { level: 1, name: "tank" })).toBeTruthy();
});

test("only administrators can", async () => {
  renderSearch("/device/dev_02", {}, fakeAuth({ signedIn: { username: "kim", role: "member" } }));
  await button("It's the same as another one"); // an editor's page is there
  expect(screen.queryByRole("button", { name: "Delete it for good" })).toBeNull();
});

test("nobody can where it isn't turned on", async () => {
  const sample = createSampleApi();
  renderSearch("/device/dev_02", { device: async (id) => ({ ...(await sample.device(id)), deletable: false }) });
  await button("It's the same as another one");
  expect(screen.queryByRole("button", { name: "Delete it for good" })).toBeNull();
});

test("says so if a restore would bring it back", async () => {
  const user = userEvent.setup();
  let parts: string[] = [];
  renderSearch("/device/dev_02", { previewDeletion: async () => ({ ...deletion, parts: ["a", "b"] }), deleteDevice: async (_, sent, revision) => { expect(revision).toBe("preview"); parts = sent; return { staysDeleted: false, journalFailed: false }; } });
  await user.click(await button("Delete it for good"));
  await user.click(await within(await question()).findByRole("button", { name: "Delete it for good" }));
  expect((await screen.findByRole("status")).textContent).toContain("An older backup can bring it back.");
  // The server refuses if it's others by now.
  expect(parts).toEqual(["a", "b"]);
});

test("a failed journal write is distinct from a restore that protects somebody else", async () => {
  const user = userEvent.setup();
  renderSearch("/device/dev_02", { previewDeletion: async () => deletion, deleteDevice: async () => ({ staysDeleted: false, journalFailed: true }) });
  await user.click(await button("Delete it for good"));
  await user.click(await within(await question()).findByRole("button", { name: "Delete it for good" }));
  expect((await screen.findByRole("alert")).textContent).toContain("The deletion record couldn’t be saved, so an older backup can bring this device back.");
  expect(screen.getByRole("status").textContent).toContain("is gone");
});

test("a refused confirmation shows changes and the next attempt uses the new revision", async () => {
  const user = userEvent.setup();
  const attempts: string[] = [];
  renderSearch("/device/dev_02", {
    previewDeletion: async () => attempts.length
      ? { ...deletion, ownershipRevision: "again", parts: ["new"], partNames: ["Desk"], ownedAddresses: ["192.0.2.2"] }
      : { ...deletion, ownedAddresses: ["192.0.2.1"] },
    deleteDevice: async (_, __, revision) => {
      attempts.push(revision);
      if (revision === "preview") throw new ConnectError("Look again", Code.FailedPrecondition);
      return { staysDeleted: true, journalFailed: false };
    },
  });
  await user.click(await button("Delete it for good"));
  const confirm = await within(await question()).findByRole("button", { name: "Delete it for good" });
  await user.click(confirm);
  await screen.findByText("Check the updated list before deleting.");
  expect((await question()).textContent).toContain("Desk and 192.0.2.2");
  expect((await question()).textContent).toContain("No longer included: 192.0.2.1");
  await user.click(confirm);
  await screen.findByRole("heading", { name: "It's deleted" });
  expect(attempts).toEqual(["preview", "again"]);
});
