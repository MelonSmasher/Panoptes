import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, test, vi } from "vitest";
import { fakeAuth } from "../../test/render";
import { createSampleApi } from "./data/sample";
import type { Device } from "./data/types";
import { renderSearch, resultsFor } from "./testing";

const viewer = () => fakeAuth({ signedIn: { username: "kit", role: "viewer" } });
const sample = createSampleApi();
const tank = await sample.device("dev_02");
const with_ = (edits: Partial<Device["edits"]>) => ({ device: async (): Promise<Device> => ({ ...tank, edits: { ...tank.edits, name: "", tags: [], notes: "", known: false, ...edits } }) });

describe("a viewer", () => {
  test("reads what others noted on a device, and isn't asked to change it", async () => {
    renderSearch("/device/dev_02", with_({ name: "vault", tags: ["critical"], notes: "Backups run at 02:00.", known: true }), viewer());
    const notes = await screen.findByRole("region", { name: "Notes on it" });
    expect(notes.textContent).toBe("Notes on itIt belongs here.NamevaultTagscriticalNotesBackups run at 02:00.");
    expect(within(notes).getByRole("link", { name: "critical" }).getAttribute("href")).toBe("/?q=tag%3Acritical");
    for (const role of ["button", "textbox", "checkbox", "combobox"]) expect(within(notes).queryByRole(role)).toBeNull();
  });

  test("sees nothing about notes if there are none", async () => {
    renderSearch("/device/dev_02", with_({}), viewer());
    await screen.findByRole("heading", { name: "What answers" });
    expect(screen.queryByRole("region", { name: /otes on it/ })).toBeNull();
  });

  test("sees which vulnerabilities are suppressed, and can't change that", async () => {
    renderSearch("/device/dev_02/vulnerabilities", {}, viewer());
    await screen.findByRole("heading", { level: 2, name: /^Likely/ });
    expect(screen.queryByRole("button", { name: /uppress/ })).toBeNull();
  });

  test("saves a search only for themselves", async () => {
    const user = userEvent.setup();
    const save = vi.fn(createSampleApi().save);
    renderSearch(resultsFor("port:2222"), { save }, viewer());
    await user.click(await screen.findByRole("button", { name: "Save the results" }));
    expect(screen.queryByLabelText("Share it with everybody")).toBeNull();
    await user.type(screen.getByLabelText("Name"), "Odd SSH");
    await user.click(screen.getByRole("button", { name: "Save the search" }));
    await waitFor(() => expect(save).toHaveBeenCalled());
    expect(save.mock.calls[0]![0]).toMatchObject({ name: "Odd SSH", shared: false });
    expect(screen.queryByRole("button", { name: /^Alert me/ })).toBeNull();
  });
});
