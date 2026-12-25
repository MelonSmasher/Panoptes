import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { fakeAuth } from "../../../test/render";
import { createSampleApi } from "../data/sample";
import type { Scans, Vnc, VncLook } from "../data/types";
import { renderSearch } from "../testing";

const at = "/device/dev_02/services";
const when = new Date(Date.now() - 6 * 3600_000);
const off: Vnc = { unavailable: false, allowed: false, ports: [5900], looks: [] };
const on: Vnc = { ...off, allowed: true, by: { id: "u1", name: "alma" }, at: new Date(new Date().getFullYear(), 0, 2, 12) };
const look: VncLook = { space: { id: "lan", name: "LAN" }, port: 5900, outcome: "seen", reason: "", width: 1920, height: 1080, at: when, gone: false };
const none: Scans = { settings: { off: false, everyHours: 0, allPorts: false }, scans: [], inPlace: [], forNetworks: [], ownPorts: [], busy: [] };
const showing = (vnc?: Vnc) => ({ scans: async () => ({ ...none, vnc }) });
const says = async (start: RegExp) => (await screen.findByText(start)).closest("p")!.textContent;

test("somebody allows it, knowing what it can do, and takes it back", async () => {
  const user = userEvent.setup();
  let vnc = off;
  const allowVnc = vi.fn(async (_: string, allowed: boolean) => {
    vnc = allowed ? on : { ...off, by: on.by, at: on.at };
  });
  renderSearch(at, { scans: async () => ({ ...none, vnc }), allowVnc });
  expect(await says(/It shares its screen over VNC, on port 5900/)).toMatch(/It never tries a password\.$/);
  const button = screen.getByRole("button", { name: "Allow pictures of its screen" });
  // The warning belongs to the button, also for whoever can't see that it's next to it.
  expect(document.getElementById(button.getAttribute("aria-describedby")!)!.textContent).toMatch(/shows what's on the screen at that moment, and its text can be found in the search.*end when a viewer leaves, such as x11vnc without -forever.*RealVNC and macOS haven't been tested/);
  await user.click(button);
  expect(await says(/Nobody has looked at its VNC screen yet/)).toMatch(/The next scan does that/);
  expect(screen.getByText(/allowed this/).textContent).toBe("alma allowed this on January 2.");
  expect(document.activeElement).toBe(screen.getByText(/^Allowed\. The next scan/));
  await user.click(screen.getByRole("button", { name: "Stop, and delete the pictures" }));
  await screen.findByText("Stopped. The pictures are deleted. A scan that's underway may still look, and that picture is thrown away.");
  await waitFor(() => expect(screen.getByRole("button", { name: "Allow pictures of its screen" })).toBeTruthy());
  expect(allowVnc.mock.calls).toEqual([["dev_02", true], ["dev_02", false]]);
});

test.each<[string, Partial<VncLook>, RegExp]>([
  ["a picture", {}, /^Anyone on this network can see the screen on port 5900\. VNC asks for no password there\. .*under Services\.$/],
  ["two screens next to each other", { width: 5120, height: 1440 }, /has 5120 by 1440 pixels, and the picture only shows its upper left part\.$/],
  ["a password", { outcome: "password" }, /asks for a password, so there's no picture\. None was tried\./],
  ["somebody who doesn't share", { outcome: "turned_away" }, /Most likely, somebody was watching and doesn't share\. The next try is a day later\.$/],
  ["a reason", { outcome: "turned_away", reason: "<b>busy</b>" }, /It said: "<b>busy<\/b>"\./],
  ["it didn't work", { outcome: "failed" }, /The last try .* didn't work\. The next one is a day later\.$/],
])("what came of it: %s", async (_, change, want) => {
  renderSearch(at, showing({ ...on, looks: [{ ...look, ...change }] }));
  expect(await says(/port 5900/)).toMatch(want);
  expect(screen.queryByRole("button", { name: /^Allow/ })).toBeNull();
});

test("a server that ended takes another yes", async () => {
  renderSearch(at, showing({ ...on, ports: [], looks: [{ ...look, gone: true }] }));
  expect(await says(/stopped answering after the last picture/)).toMatch(/Nobody looks again until somebody allows it once more\.$/);
  expect(screen.getByRole("button", { name: "Allow pictures again" })).toBeTruthy();
  expect(screen.getByText(/haven't been tested/)).toBeTruthy();
});

test("others see how it stands, and can't change it", async () => {
  renderSearch(at, showing({ ...on, looks: [look] }), fakeAuth({ signedIn: { role: "member" } }));
  await screen.findByText(/Anyone on this network/);
  expect(screen.queryByRole("button", { name: /pictures/ })).toBeNull();
});

test("nothing, if the installation takes none, or the device has no VNC", async () => {
  renderSearch(at, showing({ ...off, unavailable: true }));
  await screen.findByText(/It can't be scanned/);
  expect(screen.queryByText(/VNC/)).toBeNull();
});

test("says no new picture when an older one is still shown", async () => {
  const sample = createSampleApi();
  renderSearch(at, {
    ...sample,
    ...showing({ ...on, looks: [{ ...look, outcome: "failed" }] }),
    device: async (id) => {
      const d = await sample.device(id);
      return {
        ...d,
        services: [
          ...d.services,
          { key: "vnc-5900", port: 5900, transport: "tcp", protocol: "vnc", source: "active", data: "", noLogin: false, fields: [], firstSeen: when, lastSeen: when, screenshot: { url: "/screen.jpg", taken: when, text: "" } },
        ],
      };
    },
  });
  expect(await says(/of the screen on port 5900/)).toMatch(/^No new picture of the screen on port 5900\. The last try .* didn't work\./);
});
