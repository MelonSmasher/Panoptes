import { Code, ConnectError } from "@connectrpc/connect";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, test, vi } from "vitest";
import type { ChangeEntry } from "../data/types";
import { renderSettings } from "../testing";

/** What the log says, a line for each entry. */
async function rows() {
  await waitFor(() => expect(document.querySelector(".log__who")).toBeTruthy());
  return screen.getAllByRole("listitem").flatMap((li) => {
    const who = li.querySelector(".log__who");
    return who ? [`${who.textContent}: ${[...li.querySelectorAll(".log__what > p, .log__what summary")].map((p) => p.textContent!.trim()).join(" | ")}`] : [];
  });
}

const entry = (more: Partial<ChangeEntry>): ChangeEntry => ({ id: "c", at: new Date(), by: "user", user: { id: "u", name: "sam" }, from: "", action: "site.created", objectId: "s", objectName: "Annex", details: [], ...more });
const showing = (...entries: Partial<ChangeEntry>[]) => ({ changes: vi.fn(async () => ({ entries: entries.map((e, i) => entry({ id: `c${i}`, ...e })), actions: ["site.created", "user.created"] })) });

describe("a change to several devices", () => {
  test("can be undone, and says what was left alone", async () => {
    const user = userEvent.setup();
    renderSettings("/settings/changes");
    await user.click(await screen.findByRole("button", { name: /^Undo/ }));
    expect(await screen.findByText("14 devices are as before. 1 was changed again since, so it stays as it is: tank.")).toBeTruthy();
    await waitFor(async () => expect((await rows())[0]).toBe("sam: Took back what was done with the tag voip on several devices | 14 devices"));
    expect(screen.queryByRole("button", { name: /^Undo/ })).toBeNull();
  });

  test("says why it can't be undone any more", async () => {
    const long = new Date(Date.now() - 31 * 24 * 60 * 60_000);
    renderSettings("/settings/changes", { api: showing(
      { action: "devices.tagged", objectName: "voip", details: [{ name: "devices", kind: "is", value: "1" }] },
      { action: "devices.not_known", objectName: "", at: long },
      { action: "devices.change_undone", objectName: "", details: [{ name: "was", kind: "is", value: "known" }] },
      { action: "devices.change_undone", objectName: "", details: [{ name: "was", kind: "is", value: "whose" }] },
      { action: "devices.names_dismissed", objectName: "" },
      { action: "site.created" },
    ) });
    expect((await rows()).toSorted()).toEqual([
      "sam: Added the site Annex",
      "sam: Gave several devices the tag voip | 1 device | Can't be undone any more",
      "sam: Said that several devices don't belong here | Too long ago to undo",
      "sam: Said that several devices' computer names mean nothing",
      "sam: Took back whether several devices belong here",
      "sam: Took back whose several devices are",
    ]);
    expect(screen.queryByRole("button", { name: /^Undo/ })).toBeNull();
  });

  test("can be looked at alone, and that isn't about everything with its tag", async () => {
    const user = userEvent.setup();
    renderSettings("/settings/changes");
    await user.click(await screen.findByRole("button", { name: "voip" }));
    expect(await screen.findByText("Only this one change, and what took it back.")).toBeTruthy();
    expect(await rows()).toEqual(["robin: Gave several devices the tag voip | 15 devices"]);
  });

  test("keeps the button if it fails", async () => {
    const user = userEvent.setup();
    const undoMany = vi.fn(async () => { throw new ConnectError("nothing was taken back: all of these devices were changed since", Code.FailedPrecondition); });
    renderSettings("/settings/changes", { api: { ...showing({ action: "devices.known", objectId: "b1", objectName: "", canUndo: true }), undoMany } });
    await user.click(await screen.findByRole("button", { name: /^Undo/ }));
    expect((await screen.findByRole("alert")).textContent).toMatch(/nothing was taken back/i);
    expect(undoMany).toHaveBeenCalledWith("b1");
    expect(screen.getByRole("button", { name: /^Undo/ })).toBeTruthy();
  });
});
