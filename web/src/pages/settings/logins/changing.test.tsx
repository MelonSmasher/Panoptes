import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { describe, expect, test } from "vitest";
import type { Login, LoginSwitch } from "../data/types";
import { renderSettings } from "../testing";

const one = (name: string, waiting?: LoginSwitch["waiting"]): LoginSwitch => ({ id: name, name, address: "192.0.2.8", eye: { id: "eye", name: "eye-office" }, network: "", waiting });

const login = (switches: LoginSwitch[]): Login => ({
  id: "login",
  name: "Office",
  access: { version: "v3", user: "reader", auth: "sha256", priv: "aes128" },
  warnings: [],
  switches,
});

const refused = { why: "the device doesn't accept the user's passphrase", help: "", readWithOld: true, oldStopped: false, tried: new Date() };
const off = { why: "its eye eye-barn is offline, and tries it once it's back", help: "start that eye again", readWithOld: false, oldStopped: false };

const show = (given: Login) => void renderSettings("/settings/switches", { api: { logins: async () => ({ all: [given], same: [] }) } });

describe("a login that's being changed", () => {
  test("says how many have the new one, and names the others with the reason", async () => {
    show(login([one("sw-attic", refused), one("sw-barn", off), one("sw-core")]));
    const part = within(await screen.findByRole("region", { name: "The new login of Office" }));
    expect(part.getByText("1 of 3 devices takes the new login.")).toBeTruthy();
    expect(part.getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      expect.stringMatching(/^sw-barn.*Not read nowIts eye eye-barn is offline, and tries it once it's back\. Start that eye again\.$/),
      expect.stringMatching(/^sw-attic.*Read with the old oneThe device doesn't accept the user's passphrase\. Tried .+\.$/),
    ]);
    // What goes for all of them is said once.
    expect(part.getAllByText(/tries the new login on each device once an hour/)).toHaveLength(1);
    // Nobody has to press anything for that.
    expect(part.queryByRole("button")).toBeNull();
    expect((await axe.run(document.body, { rules: { "color-contrast": { enabled: false } } })).violations).toEqual([]);
  });

  test("once all have it, there's nothing to see, and the form asks for nothing but the login", async () => {
    const user = userEvent.setup();
    show(login([one("sw-attic"), one("sw-core")]));
    await user.click(await screen.findByRole("button", { name: "Edit Office" }));
    await user.click(await screen.findByLabelText("Enter a new login"));
    expect(screen.getAllByRole("checkbox")).toHaveLength(1);
    expect(screen.queryByRole("region", { name: /new login/ })).toBeNull();
  });

  test("what never worked anywhere isn't kept, and the form for the next one says so", async () => {
    const user = userEvent.setup();
    show(login([one("sw-attic", { ...refused, readWithOld: false, oldStopped: true })]));
    await user.click(await screen.findByRole("button", { name: "Edit Office" }));
    await user.click(await screen.findByLabelText("Enter a new login"));
    expect(screen.getByText("The old login isn't used any more once you save this one.")).toBeTruthy();
    expect(screen.queryByText(/read with the old login until/)).toBeNull();
  });

  test("where a community string has taken the place of SNMPv3, it says that the old one isn't used", async () => {
    show(login([one("sw-attic", { ...refused, readWithOld: false, oldStopped: true })]));
    const part = within(await screen.findByRole("region", { name: "The new login of Office" }));
    expect(part.getByText(/^The old login isn't used any more/)).toBeTruthy();
  });

  test("with many, the first few are those that need somebody", async () => {
    const user = userEvent.setup();
    const wait = { why: "its eye eye-office hasn't tried it yet", help: "", readWithOld: true, oldStopped: false };
    show(login([...Array.from({ length: 198 }, (_, i) => one(`sw-${i + 1}`, wait)), one("sw-attic", refused), one("sw-barn", off)]));
    const part = within(await screen.findByRole("region", { name: "The new login of Office" }));
    expect(part.getByText("0 of 200 devices take the new login.")).toBeTruthy();
    const [shown] = part.getAllByRole("list");
    expect(within(shown!).getAllByRole("listitem").map((li) => li.firstElementChild!.textContent)).toEqual(["sw-barn", "sw-attic", "sw-1", "sw-2", "sw-3", "sw-4"]);
    await user.click(part.getByText("194 more"));
    expect(part.getByText("sw-198")).toBeTruthy();
  });

  test("one that's out of service isn't counted, and the page follows by itself", async () => {
    let now = login([one("sw-attic", refused), one("sw-core"), { ...one("sw-old", off), outOfService: true }]);
    renderSettings("/settings/switches", { api: { logins: async () => ({ all: [now], same: [] }) } });
    const part = within(await screen.findByRole("region", { name: "The new login of Office" }));
    expect(part.getByText("1 of 2 devices takes the new login.")).toBeTruthy();
    expect(part.queryByText("sw-old")).toBeNull();
    now = login([one("sw-attic"), one("sw-core"), { ...one("sw-old", off), outOfService: true }]);
    await waitFor(() => expect(screen.queryByRole("region", { name: /new login/ })).toBeNull(), { timeout: 14_000 });
  }, 20_000);
});
