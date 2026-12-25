import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { createSampleSettings } from "../data/sample";
import { renderSettings } from "../testing";

test("says why something is excluded, and where", async () => {
  renderSettings("/settings/exclusions");
  const row = (await screen.findByRole("heading", { name: "192.0.2.250/32" })).closest("li")!;
  expect(row.textContent).toContain("Door controller that restarts when it's probed");
  expect(row.textContent).toContain("In main");
  expect(screen.getByText("In every address space")).toBeTruthy();
});

test("a single address can be excluded everywhere", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const createExclusion = vi.fn(sample.createExclusion);
  renderSettings("/settings/exclusions", { api: { ...sample, createExclusion } });
  await user.click(await screen.findByRole("button", { name: "Exclude something" }));
  await user.type(await screen.findByLabelText("Address or network"), "198.51.100.7");
  await user.type(screen.getByLabelText("Why"), "Old printer{Enter}");
  await screen.findByText(/^Nothing is sent to 198\.51\.100\.7\/32 any more/);
  expect(createExclusion).toHaveBeenCalledWith({ cidr: "198.51.100.7", spaceId: "", reason: "Old printer" });
});

test("changing the reason doesn't widen it, even without a choice of address spaces", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const network = await sample.network();
  const updateExclusion = vi.fn(sample.updateExclusion);
  const main = network.spaces.filter((s) => s.name === "main");
  renderSettings("/settings/exclusions", { api: { ...sample, network: async () => ({ ...network, spaces: main }), updateExclusion } });
  await user.click(await screen.findByRole("button", { name: "Edit 192.0.2.250/32" }));
  expect(screen.queryByLabelText("Where")).toBeNull();
  await user.type(screen.getByLabelText("Why"), "!{Enter}");
  await screen.findByText("Saved 192.0.2.250/32.");
  expect(updateExclusion.mock.calls[0]![1]).toMatchObject({ cidr: "192.0.2.250/32", spaceId: "aspace_main" });
});

test("deleting one warns that it's scanned again", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/exclusions");
  await user.click(await screen.findByRole("button", { name: "Delete 192.0.2.96/28" }));
  expect(screen.getByText(/it's scanned from the next sweep on/)).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Delete the exclusion" }));
  await screen.findByText("192.0.2.96/28 isn't excluded any more.");
});

test("whoever excludes an address of a switch reads beforehand that it isn't read any more", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const createExclusion = vi.fn(sample.createExclusion);
  renderSettings("/settings/exclusions", { api: { ...sample, createExclusion } });
  await user.click(await screen.findByRole("button", { name: "Exclude something" }));
  const cidr = await screen.findByLabelText("Address or network");
  await user.type(cidr, "203.0.113.8");
  expect((await screen.findByText(/won't be read any more/)).closest("p")!.textContent).toContain("sw-office won't be read any more, not at 192.0.2.8 either.");
  expect(createExclusion).not.toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: "Exclude it" }));
  await waitFor(() => expect(createExclusion).toHaveBeenCalledTimes(1));
});

test("its own address, and a network with several of them", async () => {
  const user = userEvent.setup();
  const stopped = Array.from({ length: 6 }, (_, i) => ({ switch: { id: `s${i}`, name: i === 0 ? "sw\u202e" : `sw-${i}` }, address: `192.0.2.${i}`, excluded: `192.0.2.${i}` }));
  const previewExclusion = vi.fn(async (cidr: string) => (cidr === "192.0.2.0/24" ? { stopped, more: 3 } : cidr === "192.0.2.1" ? { stopped: stopped.slice(0, 1), more: 0 } : { stopped: [], more: 0 }));
  renderSettings("/settings/exclusions", { api: { previewExclusion } });
  await user.click(await screen.findByRole("button", { name: "Exclude something" }));
  const cidr = await screen.findByLabelText("Address or network");
  await user.type(cidr, "192.0.2.1");
  const one = (await screen.findByText(/won't be read any more/)).closest("p")!.textContent!;
  expect(one).toContain("sw\\u202e won't be read any more.");
  expect(one).not.toContain("either");
  await user.clear(cidr);
  await user.type(cidr, "192.0.2.0/24");
  await waitFor(() => expect(screen.getByText(/won't be read any more:/).closest("p")!.textContent).toMatch(/^9 switches, routers or access points won't be read any more: .*sw-4 and 4 more\./));
});

test("whoever is faster than the answer has to press again", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const createExclusion = vi.fn(sample.createExclusion);
  let answer = (_: Awaited<ReturnType<typeof sample.previewExclusion>>) => {};
  const previewExclusion = () => new Promise<Awaited<ReturnType<typeof sample.previewExclusion>>>((resolve) => (answer = resolve));
  renderSettings("/settings/exclusions", { api: { ...sample, createExclusion, previewExclusion } });
  await user.click(await screen.findByRole("button", { name: "Exclude something" }));
  await user.type(await screen.findByLabelText("Address or network"), "192.0.2.8");
  await user.click(screen.getByRole("button", { name: "Exclude it" }));
  answer({ stopped: [{ switch: { id: "s", name: "sw-office" }, address: "192.0.2.8", excluded: "192.0.2.8" }], more: 0 });
  expect((await screen.findByRole("alert")).textContent).toContain("press again if that's what you want");
  expect(createExclusion).not.toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: "Exclude it" }));
  await waitFor(() => expect(createExclusion).toHaveBeenCalledTimes(1));
});
