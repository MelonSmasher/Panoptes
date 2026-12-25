import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { createSampleSettings } from "../data/sample";
import { renderSettings } from "../testing";

const row = async (name: string, level: number) => (await screen.findByRole("heading", { level, name })).closest("li")!;

test("lists the sites, and which address space each is in", async () => {
  renderSettings("/settings/sites");
  expect((await row("Office", 2)).textContent).toContain("3 ranges, in the address space main");
  expect((await row("main", 3)).textContent).toContain("For Office and Warehouse");
  expect((await row("guest", 3)).textContent).toContain("For 1 range, and no whole site");
});

test("the first site needs nothing but a name", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings({ empty: true });
  const createSite = vi.fn(sample.createSite);
  renderSettings("/settings/sites/add", { api: { ...sample, createSite } });
  await waitFor(() => expect(document.activeElement).toBe(screen.getByLabelText("Name")));
  expect(screen.queryByLabelText("Address space")).toBeNull();
  await user.keyboard("Home{Enter}");
  await screen.findByText("Added Home.");
  const [home] = (await sample.network()).sites;
  expect(within(screen.getByText("Added Home.").closest("p")!).getByRole("link", { name: "Add an eye there" }).getAttribute("href")).toBe(`/settings/eyes/add?site=${home!.id}`);
  expect(createSite).toHaveBeenCalledWith({ name: "Home", spaceId: "" });
  expect((await row("Home", 2)).textContent).toContain("Nothing is scanned there yet, in the address space Home");
});

test("another one can share an address space", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const createSite = vi.fn(sample.createSite);
  renderSettings("/settings/sites", { api: { ...sample, createSite } });
  await user.click(await screen.findByRole("button", { name: "Add a site" }));
  await user.type(await screen.findByLabelText("Name"), "Annex");
  await user.selectOptions(screen.getByLabelText("Address space"), "main");
  await user.click(screen.getByRole("button", { name: "Add the site" }));
  await screen.findByText("Added Annex.");
  expect(createSite).toHaveBeenCalledWith({ name: "Annex", spaceId: "aspace_main" });
});

test("a name that's taken is said in the server's words", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/sites");
  await user.click(await screen.findByRole("button", { name: "Edit Lab" }));
  const name = within(screen.getByRole("group", { name: "Edit Lab" })).getByLabelText("Name");
  await user.clear(name);
  await user.type(name, "office{Enter}");
  expect((await screen.findByRole("alert")).textContent).toBe("The name office is taken.");
});

test("a site in use can't be deleted, and it says why", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/sites");
  await user.click(await screen.findByRole("button", { name: "Delete Office" }));
  await user.click(screen.getByRole("button", { name: "Delete the site" }));
  expect((await screen.findByRole("alert")).textContent).toContain("Move or delete them first.");
});

test("address spaces can be added, renamed and deleted", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/sites");
  await user.click(await screen.findByRole("button", { name: "Add an address space" }));
  await user.keyboard("cameras{Enter}");
  await user.click(await screen.findByRole("button", { name: "Rename cameras" }));
  await user.clear(screen.getByLabelText("Name"));
  await user.keyboard("cctv{Enter}");
  await screen.findByText("cameras is now called cctv.");
  await user.click(await screen.findByRole("button", { name: "Delete cctv" }));
  await user.click(screen.getByRole("button", { name: "Delete the address space" }));
  await screen.findByText("Deleted cctv.");
});
