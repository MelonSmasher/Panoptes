import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { parseQuery } from "../../search/data/sample/parse";
import { createSampleSettings } from "../data/sample";
import { renderSettings } from "../testing";

const row = async (name: string) => (await screen.findByRole("heading", { name })).closest("li")!;

test("says how many visitors a network has, and finds them", async () => {
  renderSettings("/settings/visitors");
  const guests = await row("203.0.113.0/24");
  expect(guests.textContent).toContain("12 addresses now, 118 in the last 7 days");
  expect(guests.textContent).toContain("VLAN 50, in guest, seen by eye-office");
  expect(within(guests).getByRole("link", { name: "12 addresses now" }).getAttribute("href")).toBe("/?q=visitor%3Atrue+status%3Aactive+net%3A203.0.113.0%2F24");
});

test("marking one asks who there is no visitor, with the gateway chosen", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const markVisitors = vi.fn(sample.markVisitors);
  renderSettings("/settings/visitors", { api: { ...sample, markVisitors } });
  await user.click(await screen.findByRole("button", { name: "Mark a network" }));
  // The one that's marked isn't there to choose.
  const network = screen.getByLabelText("Network");
  expect(within(network).queryByRole("option", { name: /203\.0\.113\.0\/24/ })).toBeNull();
  await user.selectOptions(network, "198.51.100.0/24, Warehouse, main");
  expect((await screen.findByText(/become visitors/)).textContent).toContain("26 devices become visitors. 2 others have been in another network too, and stay as they are.");
  const residents = screen.getByRole("group", { name: "Which of these are no visitors?" });
  const box = (name: string) => within(residents).getByRole<HTMLInputElement>("checkbox", { name });
  expect([box("gw-warehouse").checked, box("lobby-tv").checked]).toEqual([true, false]);
  expect(residents.textContent).toMatch(/198\.51\.100\.9, TV, there for \d months/);
  await user.click(box("lobby-tv"));
  expect(screen.getByLabelText<HTMLInputElement>("VLANs").value).toBe("30");
  await user.clear(screen.getByLabelText("VLANs"));
  await user.type(screen.getByLabelText("VLANs"), "31, 30 31");
  await user.click(screen.getByLabelText("Scan visitors"));
  await user.click(screen.getByRole("button", { name: "Mark the network" }));
  await screen.findByText("198.51.100.0/24 is for visitors from now on. 2 devices there are known, and stay as they are.");
  expect(markVisitors).toHaveBeenCalledWith(expect.stringContaining("main"), "198.51.100.0/24", { vlans: [30, 31], scan: true, askNames: false }, ["dev_11", "dev_12"]);
  expect((await row("198.51.100.0/24")).textContent).toContain("Going through the devices that are there");
});

test("one that isn't a range can be typed, and it says if that won't do", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/visitors");
  await user.click(await screen.findByRole("button", { name: "Mark a network" }));
  await user.selectOptions(screen.getByLabelText("Network"), "Another one, or several at once");
  const action = screen.getByRole<HTMLButtonElement>("button", { name: "Mark the network" });
  expect(action.disabled).toBe(true);
  await user.selectOptions(screen.getByLabelText("Address space"), "main");
  await user.type(screen.getByLabelText("Its address"), "10.99.0.0/16");
  expect((await screen.findByRole("alert")).textContent).toBe("None of your ranges is in 10.99.0.0/16.");
  expect(action.disabled).toBe(true);
  await user.clear(screen.getByLabelText("Its address"));
  await user.type(screen.getByLabelText("Its address"), "198.51.0.0/16");
  await screen.findByText(/become visitors/);
  expect(action.disabled).toBe(false);
});

test("a VLAN that can't be is pointed out where it was typed", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/visitors");
  await user.click(await screen.findByRole("button", { name: /Edit/ }));
  const vlans = screen.getByLabelText<HTMLInputElement>("VLANs");
  expect(vlans.value).toBe("50");
  await user.clear(vlans);
  await user.type(vlans, "guests");
  await user.click(screen.getByRole("button", { name: "Save it" }));
  expect(await screen.findByRole("textbox", { name: "VLANs", description: /from 1 to 4094/ })).toBeTruthy();
  await user.clear(vlans);
  await user.click(screen.getByLabelText("Ask what they're called"));
  await user.click(screen.getByRole("button", { name: "Save it" }));
  await screen.findByText("Saved 203.0.113.0/24.");
  const guests = await row("203.0.113.0/24");
  expect(guests.textContent).toContain("VLAN unknown");
  expect(guests.textContent).toContain("Visitors there are asked what they're called.");
});

test("taking the mark off says what becomes of them", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/visitors");
  await user.click(await screen.findByRole("button", { name: /Take the mark off/ }));
  await screen.findByText(/The 12 visitors there become ordinary devices/);
  await user.click(screen.getByRole("button", { name: "Take the mark off" }));
  await screen.findByText("203.0.113.0/24 is a network like the others again.");
  expect(await screen.findByRole("heading", { name: "No networks are marked for visitors" })).toBeTruthy();
});

test("without a range there's nothing to mark", async () => {
  renderSettings("/settings/visitors", { api: createSampleSettings({ empty: true }) });
  await screen.findByText(/One can be marked once a range has it/);
  expect(screen.queryByRole("button", { name: "Mark a network" })).toBeNull();
});

test("before a mark is taken off, it says who came meanwhile without anybody hearing of it", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/visitors");
  await user.click(await screen.findByRole("button", { name: /Take the mark off/ }));
  const link = screen.getByRole("link", { name: "431 devices" });
  expect(link.parentElement!.textContent).toBe("431 devices came since it was marked, and nobody heard of them.");
  const query = new URL(link.getAttribute("href")!, "http://x").searchParams.get("q")!;
  expect(query).toMatch(/^visitor:true net:203\.0\.113\.0\/24 first_seen:>=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/); // those from earlier that day don't count
  expect(parseQuery(query).parsed.errors).toEqual([]);
});

test("as long as the server doesn't let anybody mark one, there's no button, and it says why", async () => {
  renderSettings("/settings/visitors", { api: { ...createSampleSettings(), visitors: async () => [], canMarkVisitors: async () => false } });
  await screen.findByRole("heading", { name: "This server doesn't support marking guest networks" });
  expect(screen.queryByRole("button", { name: "Mark a network" })).toBeNull();
});

test("a larger one takes in the smaller one that's marked already, and says so first", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/visitors");
  const small = await row("203.0.113.0/24");
  expect(small.textContent).toContain("VLAN 50");
  await user.click(screen.getByRole("button", { name: "Mark a network" }));
  await user.selectOptions(screen.getByLabelText("Network"), "Another one, or several at once");
  await user.selectOptions(screen.getByLabelText("Address space"), "guest");
  await user.type(screen.getByLabelText("Its address"), "203.0.0.0/16");
  await screen.findByText("203.0.113.0/24 becomes part of it.");
  await user.clear(screen.getByLabelText("VLANs"));
  await user.type(screen.getByLabelText("VLANs"), "60");
  await user.click(screen.getByRole("button", { name: "Mark the network" }));
  await screen.findByText(/^203\.0\.0\.0\/16 is for visitors from now on\./);
  expect((await row("203.0.0.0/16")).textContent).toContain("VLAN 50 and 60");
  expect(screen.queryByRole("heading", { name: "203.0.113.0/24" })).toBeNull();
});
