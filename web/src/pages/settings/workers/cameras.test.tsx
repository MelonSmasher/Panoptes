import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test } from "vitest";
import { createSampleSettings } from "../data/sample";
import { renderSettings } from "../testing";

const part = async () => (await screen.findByRole("heading", { name: "Pictures of cameras" })).closest("section")!;

test("it's off until somebody allows it, and can be stopped again", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/workers");
  const here = await part();
  expect(here.textContent).toContain("Off.");
  const button = within(here).getByRole("button", { name: "Allow pictures of cameras" });
  expect(here.textContent).toContain("One picture a day of each camera that shows its video without a login.");
  await user.click(button);
  expect(document.activeElement).toBe(await within(here).findByText(/^Allowed\. The next scan/));
  expect(here.textContent).toMatch(/Allowed by alma on \w+ \d+\./);
  await user.click(within(here).getByRole("button", { name: "Stop, and delete the pictures" }));
  await within(here).findByText("Stopped. The pictures are deleted, except on devices with a setting of their own.");
  expect(here.textContent).toMatch(/Stopped by alma on/);
});

test("nothing, if this installation takes none", async () => {
  renderSettings("/settings/workers", { api: { ...createSampleSettings(), cameraPictures: async () => ({ allowed: false, unavailable: true }) } });
  await screen.findByRole("heading", { name: "worker-office" });
  expect(screen.queryByText("Pictures of cameras")).toBeNull();
});
