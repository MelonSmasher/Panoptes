import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { createSampleSettings } from "../data/sample";
import { renderSettings } from "../testing";

const entry = async (name: string) => (await screen.findByRole("heading", { name })).closest("li")!;

function setUp() {
  const sample = createSampleSettings();
  const setCommonPorts = vi.fn(sample.setCommonPorts);
  return { api: { ...sample, setCommonPorts }, setCommonPorts };
}

test("shows the list for every site, and those of sites with their own", async () => {
  renderSettings("/settings/ports");
  expect((await entry("Every other site")).textContent).toContain("The list that Panoptes comes with");
  expect((await entry("Lab")).textContent).toContain("22, 80, 443, 3000, 5025, 8000-8003, 9090");
  // What's built in can't be reset.
  expect(within(await entry("Every other site")).queryByRole("button", { name: /Reset/ })).toBeNull();
});

test("a new list starts with what's common everywhere", async () => {
  const user = userEvent.setup();
  const { api, setCommonPorts } = setUp();
  const { commonPorts, sites } = await api.network();
  renderSettings("/settings/ports", { api });
  await user.click(await screen.findByRole("button", { name: "Add a list for a site" }));
  await user.selectOptions(await screen.findByLabelText("Site"), "Office");
  expect(screen.queryByRole("option", { name: "Lab" })).toBeNull();
  await user.type(screen.getByLabelText("TCP"), " 65535");
  await user.click(screen.getByRole("button", { name: "Add the list" }));
  await screen.findByText("Added a list for Office.");
  const { tcp, udp } = commonPorts[0]!;
  expect(setCommonPorts).toHaveBeenCalledWith(sites.find((s) => s.name === "Office")!.id, { tcp: [...tcp, 65535], udp });
});

test("a mistake is pointed out before anything is saved", async () => {
  const user = userEvent.setup();
  const { api, setCommonPorts } = setUp();
  renderSettings("/settings/ports", { api });
  await user.click(await screen.findByRole("button", { name: "Edit Lab" }));
  await user.clear(screen.getByLabelText("UDP"));
  await user.type(screen.getByLabelText("UDP"), "53 dns");
  await user.click(screen.getByRole("button", { name: "Save the list" }));
  expect((await screen.findByRole("alert")).textContent).toContain(`"dns" isn't a port`);
  expect(setCommonPorts).not.toHaveBeenCalled();
});

test("the list for every site can be changed, and put back", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/ports");
  await user.click(await screen.findByRole("button", { name: "Edit Every other site" }));
  await user.clear(screen.getByLabelText("TCP"));
  await user.type(screen.getByLabelText("TCP"), "22");
  await user.click(screen.getByRole("button", { name: "Save the list" }));
  await user.click(await screen.findByRole("button", { name: "Reset Every other site" }));
  await user.click(screen.getByRole("button", { name: "Reset the list" }));
  expect((await entry("Every other site")).textContent).toContain("The list that Panoptes comes with");
});

test("a site without its own list goes by the one for every site", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/ports");
  await user.click(await screen.findByRole("button", { name: "Delete Lab" }));
  await user.click(screen.getByRole("button", { name: "Delete the list" }));
  await screen.findByText("Lab goes by the list for every site again.");
  expect(await entry("Every site")).toBeTruthy();
  expect(screen.queryByRole("heading", { name: "Lab" })).toBeNull();
});
