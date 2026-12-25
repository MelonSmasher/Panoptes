import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { fakeAuth } from "../../../test/render";
import { createSampleApi } from "../data/sample";
import type { CameraLook, Cameras, Scans } from "../data/types";
import { renderSearch } from "../testing";

const at = "/device/dev_02/services";
const off: Cameras = { unavailable: false, allowed: false, ports: [554], looks: [] };
const said = { by: { id: "u1", name: "alma" }, at: new Date(new Date().getFullYear(), 0, 2, 12) };
const look: CameraLook = { space: { id: "lan", name: "LAN" }, port: 554, outcome: "seen", codec: "JPEG", at: new Date(Date.now() - 6 * 3600_000) };
const none: Scans = { settings: { off: false, everyHours: 0, allPorts: false }, scans: [], inPlace: [], forNetworks: [], ownPorts: [], busy: [] };
const showing = (cameras?: Cameras) => ({ scans: async () => ({ ...none, cameras }) });
const says = async (start: RegExp) => (await screen.findByText(start)).closest("p")!.textContent;

test("somebody allows it for this one, and takes it back", async () => {
  const user = userEvent.setup();
  let cameras = off;
  const allowCamera = vi.fn(async (_: string, allowed: boolean) => {
    cameras = { ...off, ...said, allowed };
  });
  renderSearch(at, { scans: async () => ({ ...none, cameras }), allowCamera });
  expect(await says(/It may be a camera/)).toMatch(/It never logs in\. A picture can show a room with people in it\.$/);
  const button = screen.getByRole("button", { name: "Allow pictures of its camera" });
  expect(document.getElementById(button.getAttribute("aria-describedby")!)!.textContent).toBe("A picture can show a room with people in it.");
  await user.click(button);
  await screen.findByText(/Nobody has asked its camera for a picture yet/);
  expect(screen.getByText(/allowed this/).textContent).toBe("alma allowed this on January 2.");
  expect(document.activeElement).toBe(screen.getByText(/^Allowed\. The next scan/));
  await user.click(screen.getByRole("button", { name: "Stop for this device, and delete the pictures" }));
  await screen.findByText("Stopped. The pictures are deleted. A scan that's underway may still look, and that picture is thrown away.");
  await waitFor(() => expect(screen.getByRole("button", { name: "Allow pictures of its camera" })).toBeTruthy());
  expect(allowCamera.mock.calls).toEqual([["dev_02", true], ["dev_02", false]]);
});

test.each<[CameraLook["outcome"], string, RegExp]>([
  ["seen", "JPEG", /^Anyone on this network can watch the camera on port 554\. It asks for no login\./],
  ["no_stream", "", /no video at the address that it announces, or at "\/" if it announces none\. Panoptes doesn't guess others\./],
  ["no_decoder", "H.264", /^This camera sends H\.264\. Panoptes needs a decoder for that, which you build yourself: see step 9 of the installation guide\. Even so, anyone/],
  ["unknown_format", "", /a format that Panoptes doesn't know/],
  ["failed", "", /The next one is a day later\.$/],
])("what came of it: %s", async (outcome, codec, want) => {
  renderSearch(at, showing({ ...off, allowed: true, looks: [{ ...look, outcome, codec }] }));
  expect(await says(outcome === "no_decoder" ? /This camera sends/ : /port 554/)).toMatch(want);
  expect(screen.getByText(/allowed for all cameras/).textContent).toBe("This is allowed for all cameras, in the settings.");
  expect(screen.queryByRole("button", { name: /^(Allow|Ask)/ })).toBeNull();
});

test("one that wants a login is asked again when somebody says so", async () => {
  const user = userEvent.setup();
  const allowCamera = vi.fn(async () => {});
  renderSearch(at, { ...showing({ ...off, allowed: true, looks: [{ ...look, outcome: "login" }] }), allowCamera });
  expect(await says(/asks for a login/)).toMatch(/No login was tried\..*nobody asks again until somebody says so\.$/);
  await user.click(screen.getByRole("button", { name: "Ask the camera again" }));
  expect(allowCamera).toHaveBeenCalledWith("dev_02", true, true);
});

test("others see how it stands, and can't change it", async () => {
  renderSearch(at, showing({ ...off, allowed: true, looks: [look] }), fakeAuth({ signedIn: { role: "member" } }));
  await screen.findByText(/Anyone on this network can watch/);
  expect(screen.queryByRole("button", { name: /camera|pictures/ })).toBeNull();
  expect(screen.getByText(/allowed for all cameras/).textContent).toBe("This is allowed for all cameras.");
});

test("says no new picture when an older one is still shown", async () => {
  const sample = createSampleApi();
  renderSearch(at, {
    ...sample,
    ...showing({ ...off, allowed: true, looks: [{ ...look, outcome: "failed" }] }),
    device: async (id) => {
      const d = await sample.device(id);
      return {
        ...d,
        services: [
          ...d.services,
          { key: "rtsp-554", port: 554, transport: "tcp", protocol: "rtsp", source: "active", data: "", noLogin: false, fields: [], firstSeen: look.at, lastSeen: look.at, screenshot: { url: "/camera.jpg", taken: look.at, text: "" } },
        ],
      };
    },
  });
  expect(await says(/of the camera on port 554/)).toMatch(/^No new picture of the camera on port 554\. The last try .* didn't work\./);
});

test("doesn't show an empty list of ports when RTSP has closed", async () => {
  renderSearch(at, showing({ ...off, ports: [], looks: [look] }));
  await screen.findByText(/It can't be scanned/);
  expect(screen.queryByText(/speaks RTSP/)).toBeNull();
  expect(screen.queryByRole("button", { name: "Allow pictures of its camera" })).toBeNull();
});
