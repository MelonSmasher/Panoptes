import { Code, ConnectError } from "@connectrpc/connect";
import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { expect, test, vi } from "vitest";
import { createSampleSettings } from "../data/sample";
import type { Switch } from "../data/types";
import { renderSettings } from "../testing";

const out = "/settings/switches/out-of-service";
const row = async (name: string) => (await screen.findByRole("heading", { name })).closest("li")!;

test("a switch goes out of service, waits with what's known of it, and comes back", async () => {
  const user = userEvent.setup();
  const api = createSampleSettings();
  renderSettings("/settings/switches", { api });
  const warehouse = await row("sw-warehouse");
  await user.click(within(warehouse).getByRole("button", { name: "Take out of service sw-warehouse" }));
  expect(warehouse.textContent).toContain("its history, notes and login stay");
  await user.click(within(warehouse).getByRole("button", { name: "Take it out of service" }));
  await user.click(await screen.findByRole("link", { name: "See what's out of service" }));

  const gone = await row("sw-warehouse");
  expect(gone.textContent).toContain("Out of service for 1 minute");
  expect(gone.textContent).toContain("It was at 198.51.100.8, at Warehouse");
  expect(within(gone).getByRole("link", { name: "sw-warehouse" }).getAttribute("href")).toBe("/device/dev_sw_warehouse");
  await user.click(within(gone).getByRole("button", { name: "Bring it back sw-warehouse" }));
  expect(gone.textContent).toContain("An eye sends its login to 198.51.100.8 again");
  await user.click(within(gone).getByRole("button", { name: "Bring it back" }));
  await screen.findByText("sw-warehouse is back in service.");
  expect((await api.switches()).map((s) => s.settings.name)).toContain("sw-warehouse");
  expect((await api.outOfService()).map((s) => s.settings.name)).not.toContain("sw-warehouse");
});

test("what a button opens is brought into view, as it's often below the edge of a phone", async () => {
  const user = userEvent.setup();
  const seen: Element[] = [];
  Element.prototype.scrollIntoView = function () { seen.push(this); };
  try {
    renderSettings(out);
    const attic = await row("sw-attic");
    expect(seen).toEqual([]);
    await user.click(within(attic).getByRole("button", { name: /^Bring it back/ }));
    expect(seen).toEqual([within(attic).getByRole("group", { name: "Bring it back sw-attic" })]);
  } finally {
    delete (Element.prototype as Partial<Element>).scrollIntoView;
  }
});

test("one whose address is taken says by whom, and what helps", async () => {
  const user = userEvent.setup();
  const bringBack = vi.fn();
  renderSettings(out, { api: { bringBack } });
  const old = await row("sw-office-old");
  await user.click(within(old).getByRole("button", { name: /^Bring it back/ }));
  expect(old.textContent).toContain("sw-office has its address now.");
  expect(within(old).getByRole("link", { name: "make them one" }).getAttribute("href")).toBe("/settings/switches/same/switch_office_before?with=switch_office");
  expect(within(old).getAllByRole("button", { name: /^Bring it back/ })).toHaveLength(1);
  expect(bringBack).not.toHaveBeenCalled();
});

test("a refusal is said where the button was", async () => {
  const user = userEvent.setup();
  renderSettings(out, { api: { bringBack: () => Promise.reject(new ConnectError("core\u202e has its address", Code.AlreadyExists)) } });
  const attic = await row("sw-attic");
  await user.click(within(attic).getByRole("button", { name: /^Bring it back/ }));
  await user.click(within(attic).getByRole("button", { name: "Bring it back" }));
  expect((await within(attic).findByRole("alert")).textContent).toContain("\\u202e");
});

test("one that was never read has nothing to join", async () => {
  renderSettings(out);
  const attic = await row("sw-attic");
  expect(attic.textContent).toContain("It was never read");
  expect(within(attic).queryByRole("link", { name: /same device/ })).toBeNull();
});

test("an empty list says how something gets there", async () => {
  renderSettings(out, { api: { outOfService: async () => [] } });
  await screen.findByText("Nothing is out of service");
});

test("the list of those in use asks about a second entry, and leads to the others", async () => {
  renderSettings("/settings/switches");
  const office = await row("sw-office");
  expect((await within(office).findByRole("link", { name: "Is it the same device?" })).getAttribute("href")).toBe("/settings/switches/same/switch_office?with=switch_office_before");
  expect(within(await row("sw-warehouse")).queryByRole("link", { name: "Is it the same device?" })).toBeNull();
  expect(screen.getByRole("link", { name: "2 more are out of service" }).getAttribute("href")).toBe(out);
});

test("two entries become one, with what comes of it said before, and it can be undone", async () => {
  const user = userEvent.setup();
  const api = createSampleSettings();
  renderSettings("/settings/switches/same/switch_office_before?with=switch_office", { api });
  const pair = await screen.findByRole("region", { name: "sw-office-old and sw-office" });
  const yes = await within(pair).findByRole("button", { name: "Yes, make them one device" });
  const [before, now] = within(pair).getAllByRole("article");
  expect(before!.textContent).toContain("00:00:5e:00:53:f3");
  expect(before!.textContent).toContain("Out of service for 12 days");
  expect(now!.textContent).toContain("In use, read by eye-office");
  expect(pair.textContent).toContain("A replacement is a different device, even with the same address.");
  expect(pair.textContent).toContain("sw-office goes on being read");
  await user.click(yes);
  const said = await screen.findByText(/now, with both histories/);
  await waitFor(() => expect(document.activeElement).toBe(said.closest("[role=status]")));
  expect((await api.outOfService()).map((s) => s.settings.name)).toEqual(["sw-attic"]);
  expect(await screen.findByRole("region", { name: "sw-office" })).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Undo" }));
  await screen.findByText(/^That's undone/);
  expect((await api.outOfService()).map((s) => s.settings.name)).toEqual(["sw-office-old", "sw-attic"]);
});

test("two that are two aren't asked about again, and that can be undone later", async () => {
  const user = userEvent.setup();
  const api = createSampleSettings();
  renderSettings("/settings/switches/same/switch_office_before?with=switch_office", { api });
  await user.click(await screen.findByRole("button", { name: "No, they're two" }));
  await screen.findByText("They stay two devices.");
  cleanup();

  renderSettings("/settings/switches", { api });
  await row("sw-office");
  await waitFor(() => expect(screen.queryByRole("link", { name: "Is it the same device?" })).toBeNull());
  cleanup();

  renderSettings("/settings/switches/same/switch_office", { api });
  const decided = await screen.findByRole("region", { name: "What was decided about it" });
  expect(decided.textContent).toContain("It isn't the same as sw-office-old.");
  await user.click(within(decided).getByRole("button", { name: "Undo: sw-office-old" }));
  await screen.findByText(/^That's undone/);
});

test("whoever comes back to undo a merge finds it, and isn't told that there's nothing", async () => {
  const user = userEvent.setup();
  const api = createSampleSettings();
  const { id } = await api.joinSwitches("dev_sw_office_before", "dev_sw_office");
  expect(id).toBe("dev_sw_office");
  renderSettings("/settings/switches/same/switch_office", { api });
  const decided = await screen.findByRole("region", { name: "What was decided about it" });
  expect(decided.textContent).toContain("sw-office-old is a part of it.");
  expect(screen.queryByText("There's nothing it could be the same as")).toBeNull();
  await user.click(within(decided).getByRole("button", { name: "Undo: sw-office-old" }));
  await screen.findByText(/^That's undone/);
  expect((await api.outOfService()).map((s) => s.settings.name)).toContain("sw-office-old");
});

test("of two in use, it says beforehand which one isn't read any more, and afterwards what undoing it leaves", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const twin = await sample.createSwitch({ ...(await sample.switches())[0]!.settings, name: "sw-twin", address: "192.0.2.30" }, { version: "v2c", community: "c", byVrf: {} });
  const all = async () => (await sample.switches()).map((s) => (s.id === twin.id ? { ...s, deviceId: "dev_twin" } : s));
  const pair = { one: { deviceId: "dev_twin", macs: [] }, other: { deviceId: "dev_sw_office", macs: [] }, name: "sw-office", atOnce: true };
  const joinSwitches = vi.fn(async () => ({ id: "dev_sw_office", decision: "d" }));
  renderSettings(`/settings/switches/same/${twin.id}?with=switch_office`, { api: { ...sample, switches: all, compareSwitches: async () => pair, joinSwitches, undoSwitchDecision: async () => {} } });
  await user.click(await screen.findByRole("button", { name: /^Yes/ }).then((yes) => {
    const said = screen.getByRole("region", { name: "sw-twin and sw-office" }).textContent;
    expect(said).toContain("sw-office goes on being read, and sw-twin isn't read any more.");
    return yes;
  }));
  expect(joinSwitches).toHaveBeenCalledWith("dev_twin", "dev_sw_office");
  await user.click(await screen.findByRole("button", { name: "Undo" }));
  expect((await screen.findByText(/^That's undone/)).textContent).toContain("sw-twin is out of service until you bring it back");
});

test("one at another site isn't offered, and a refusal is in the server's words", async () => {
  renderSettings("/settings/switches/same/switch_warehouse");
  await screen.findByText("There's nothing it could be the same as");
  cleanup();
  renderSettings("/settings/switches/same/switch_office?with=switch_office_before", { api: { compareSwitches: () => Promise.reject(new ConnectError("one is somewhere else", Code.FailedPrecondition)) } });
  expect((await screen.findByRole("alert")).textContent).toContain("They can't be one device. One is somewhere else");
  expect(screen.queryByRole("button", { name: /^Yes/ })).toBeNull();
});

test("of two that are both out of service, the one that was added first goes on", async () => {
  const sample = createSampleSettings();
  const [old, attic] = await sample.outOfService();
  const other = { ...attic!, deviceId: "dev_attic", added: new Date(0) };
  const pair = { one: { deviceId: old!.deviceId, macs: [] }, other: { deviceId: other.deviceId, macs: [] }, name: "sw-attic", atOnce: false };
  renderSettings(`/settings/switches/same/${old!.id}?with=${other.id}`, { api: { ...sample, outOfService: async () => [old!, other], compareSwitches: async () => pair } });
  await screen.findByRole("button", { name: /^Yes/ });
  expect(screen.getByRole("region", { name: "sw-office-old and sw-attic" }).textContent).toContain("sw-attic stays out of service, and the other entry goes.");
});

test("two that were there at once are most likely two", async () => {
  const sample = createSampleSettings();
  renderSettings("/settings/switches/same/switch_office?with=switch_office_before", { api: { ...sample, compareSwitches: async (a, b) => ({ ...(await sample.compareSwitches(a, b)), atOnce: true }) } });
  await screen.findByText(/^Both were seen at the same time/);
});

test.each([out, "/settings/switches/same/switch_office?with=switch_office_before"])("nothing on %s is out of reach", async (at) => {
  renderSettings(at);
  await screen.findAllByText("sw-office-old");
  if (at !== out) await screen.findByRole("button", { name: /^Yes/ });
  const { violations } = await axe.run(document.body, { rules: { "color-contrast": { enabled: false }, region: { enabled: false } } });
  expect(violations.map((v) => v.id)).toEqual([]);
});

const v3 = { version: "v3", user: "panoptes", auth: "sha256", priv: "aes128" };

test.each([
  ["with a login of its own", true, v3, "Its login is deleted with it, and it can't be brought back."],
  ["with a shared one", true, { ...v3, login: { id: "l", name: "Office switches" } }, "It can't be brought back. The login Office switches stays."],
  ["without any", true, undefined, "It can't be brought back."],
  ["with a login of its own, and never read", false, v3, "Its login is deleted with it, and it can't be brought back."],
  ["with a shared one, and never read", false, { ...v3, login: { id: "l", name: "Office\u202e" } }, "It can't be brought back. The login Office\\u202e stays."],
  ["without any, and never read", false, undefined, "It can't be brought back."],
])("whoever deletes one %s reads what becomes of its login", async (_, isOut, access, says) => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const name = isOut ? "sw-office-old" : "sw-office";
  const change = async (all: ReturnType<typeof sample.switches>) => (await all).map((s) => (s.settings.name === name ? { ...s, access, deviceId: isOut ? s.deviceId : "" } : s));
  renderSettings(isOut ? out : "/settings/switches", { api: { ...sample, switches: () => change(sample.switches()), outOfService: () => change(sample.outOfService()) } });
  const one = await row(name);
  await user.click(within(one).getByRole("button", { name: `Delete ${name}` }));
  const panel = within(one).getByRole("group", { name: `Delete ${name}` });
  const ps = panel.querySelectorAll("p");
  expect(ps[0]!.textContent).toBe(says);
  expect(ps[1]!.textContent).toBe("Its network leaves it alone until somebody ticks it again.");
});

test("the list says which one went out of service by itself", async () => {
  const [old, attic] = await createSampleSettings().outOfService();
  const stuck = "Something else is at its old address now.";
  renderSettings(out, { api: { outOfService: async () => [{ ...old!, retiredAfterDays: 14, message: stuck }, attic!] } });
  expect((await row(old!.settings.name)).textContent).toContain("Out of service for 12 days, after 14 days without a sign");
  expect((await row(old!.settings.name)).textContent).toContain(stuck);
  expect((await row(attic!.settings.name)).textContent).not.toContain("without a sign");
});

test("one whose address other hardware has says so, and isn't taken for that one", async () => {
  const user = userEvent.setup();
  const api = createSampleSettings();
  const [old] = await api.outOfService();
  const used = await api.switches();
  const next = used.find((s) => s.settings.address === old!.settings.address)!;
  const second = { ...next, id: "switch_second", deviceId: "dev_second", settings: { ...next.settings, name: "sw-second", address: "192.0.2.44" } };
  const replaced = { ...old!, replacedBy: { id: next.id, name: next.settings.name } };
  // Of this one, nobody knows. Once the page asks about it, it has loaded what it needs to ask about the other one, too.
  const unknown = { ...old!, id: "switch_unknown", deviceId: "dev_unknown", settings: { ...old!.settings, name: "sw-unknown", address: second.settings.address } };
  renderSettings(out, { api: { ...api, switches: async () => [...used, second], outOfService: async () => [replaced, unknown] } });
  await within(await row("sw-unknown")).findByRole("link", { name: "Is it the same device?" });
  expect((await row("sw-unknown")).textContent).not.toContain("now uses its address");
  const one = await row(old!.settings.name);
  expect(one.textContent).toContain("Out of service for 12 days");
  expect(one.textContent).toContain(`${next.settings.name} now uses its address.`);
  const replacement = within(one).getByRole("link", { name: next.settings.name });
  expect(replacement.getAttribute("href")).toBe(`/settings/switches/edit/${next.id}`);
  expect(within(one).queryByRole("link", { name: "Is it the same device?" })).toBeNull();
  expect(within(one).getByRole("link", { name: /^It's the same device as another one/ })).toBeTruthy();
  replacement.focus();
  await user.keyboard("{Enter}");
  expect((await screen.findByLabelText<HTMLInputElement>("Name")).value).toBe(next.settings.name);
});

test("nor is the other hardware taken for the one whose address it has", async () => {
  const api = createSampleSettings();
  const [old] = await api.outOfService();
  const used = await api.switches();
  const next = used.find((s) => s.settings.address === old!.settings.address)!;
  const second = { ...next, id: "switch_second", deviceId: "dev_second", settings: { ...next.settings, name: "sw-second", address: "192.0.2.44" } };
  const replaced = { ...old!, replacedBy: { id: next.id, name: next.settings.name } };
  const unknown = { ...old!, id: "switch_unknown", deviceId: "dev_unknown", settings: { ...old!.settings, name: "sw-unknown", address: second.settings.address } };
  renderSettings("/settings/switches", { api: { ...api, switches: async () => [...used, second], outOfService: async () => [replaced, unknown] } });
  await within(await row("sw-second")).findByRole("link", { name: "Is it the same device?" });
  expect(within(await row(next.settings.name)).queryByRole("link", { name: "Is it the same device?" })).toBeNull();
});

test("one that Panoptes took out can be kept out for good", async () => {
  const user = userEvent.setup();
  const api = createSampleSettings();
  const [old] = await api.outOfService();
  const list = vi.fn(async (): Promise<Switch[]> => [{ ...old!, retiredAfterDays: 14 }]);
  const takeOutOfService = vi.fn(async (id: string) => {
    expect(id).toBe(old!.id);
    list.mockResolvedValue([old!]);
    return old!;
  });
  renderSettings(out, { api: { outOfService: list, takeOutOfService } });
  const { name } = old!.settings;
  await user.click(within(await row(name)).getByRole("button", { name: `Keep it out ${name}` }));
  await screen.findByText(`${name} stays out of service.`);
  expect(takeOutOfService).toHaveBeenCalledOnce();
  await waitFor(async () => expect((await row(name)).textContent).not.toContain("without a sign"));
  expect(screen.queryByRole("button", { name: /^Keep it out/ })).toBeNull();
});
