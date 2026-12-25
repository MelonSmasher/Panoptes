import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test } from "vitest";
import { createSampleSettings } from "../data/sample";
import { renderSettings } from "../testing";

const part = async () => (await screen.findByRole("heading", { name: "Pictures of cameras" })).closest("section")!;

test("it's off, and says what a yes means before anybody gives it", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/workers");
  const here = await part();
  expect(here.textContent).toContain("Off, as it is at first.");
  const button = within(here).getByRole("button", { name: "Allow pictures of cameras" });
  expect(document.getElementById(button.getAttribute("aria-describedby")!)!.textContent).toMatch(/asks for no login\. Panoptes never logs in\. A picture can show a room with people in it.*devices with one keep their setting/);
  await user.click(button);
  expect(document.activeElement).toBe(await within(here).findByText(/^Allowed\. The next scan/));
  expect(here.textContent).toMatch(/Allowed by alma on \w+ \d+\./);
  await user.click(within(here).getByRole("button", { name: "Stop, and delete the pictures" }));
  await within(here).findByText("Stopped. The pictures are deleted, except on devices with a setting of their own. A scan that's underway may still look, and that picture is thrown away.");
  expect(here.textContent).toMatch(/Stopped by alma on/);
});

test("nothing, if this installation takes none", async () => {
  renderSettings("/settings/workers", { api: { ...createSampleSettings(), cameraPictures: async () => ({ allowed: false, unavailable: true }) } });
  await screen.findByRole("heading", { name: "worker-office" });
  expect(screen.queryByText("Pictures of cameras")).toBeNull();
});
