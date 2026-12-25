import { Code, ConnectError } from "@connectrpc/connect";
import { act, cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { expect, test, vi } from "vitest";
import { createSampleSettings } from "../data/sample";
import { renderSettings } from "../testing";

const at = "/settings/switches/look-after";
const byHand = () => createSampleSettings({ byHand: true });

test("whoever has set up all by hand sees the offer before anything else, and not once it's taken", async () => {
  const user = userEvent.setup();
  const api = byHand();
  renderSettings("/settings/switches", { api });
  const offer = await screen.findByRole("region", { name: "6 are set up by hand" });
  expect(offer.textContent).toContain("Reading doesn't stop for it.");
  expect(offer.compareDocumentPosition(screen.getByRole("heading", { name: "In use" })) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  await user.click(within(offer).getByRole("link", { name: "Let Panoptes look after these 6" }));
  await user.click(await screen.findByRole("button", { name: "Let Panoptes look after these 6" }));
  await screen.findByRole("heading", { name: "Panoptes looks after them now" });
  await user.click(screen.getByRole("link", { name: "Back to the network gear" }));
  await screen.findByRole("heading", { name: "Where the gear is managed" });
  // Two stay as they are, and that's nothing to offer.
  expect(screen.queryByText(/set up by hand/)).toBeNull();
});

test("where gear is only listed, nothing is offered that wouldn't happen", async () => {
  const api = { ...byHand(), readsGear: async () => false };
  renderSettings(at, { api });
  // The page of its own leads to the one with everything.
  await screen.findByRole("heading", { level: 1, name: "Network gear" });
  await screen.findByRole("heading", { name: "In use" });
  await screen.findByRole("heading", { name: "Logins" });
  expect(screen.queryByText(/set up by hand|look after/)).toBeNull();
});

test("one press shares the logins, names the networks and hands all of it over", async () => {
  const user = userEvent.setup();
  const sample = byHand();
  const [shareLogin, createManagementNetwork, readGear] = [vi.fn(sample.shareLogin), vi.fn(sample.createManagementNetwork), vi.fn(sample.readGear)];
  renderSettings(at, { api: { ...sample, shareLogin, createManagementNetwork, readGear } });
  const office = await screen.findByRole("group", { name: "With the same login, 4" });
  expect(within(office).getAllByRole("checkbox").every((c) => (c as HTMLInputElement).checked)).toBe(true);
  expect(within(office).getByLabelText<HTMLInputElement>("What to call it").value).toBe("Office");
  const stay = screen.getByRole("region", { name: "These stay as they are" });
  expect(stay.textContent).toContain("It's read on port 1161");
  expect(stay.textContent).toContain("It's read with a community string");
  // What it sets going is said before the button.
  const then = screen.getByRole("heading", { name: "What this starts" });
  expect(then.parentElement!.textContent).toContain("Panoptes looks for network gear in 192.0.2.0/24 and 198.51.100.0/24. Once a day, their eyes ask every address there, without a login");
  expect(then.parentElement!.textContent).toContain("In 192.0.2.0/24, each of these 4 is tried with the login Office, encrypted, from eye-office.");
  expect(then.parentElement!.textContent).toContain("What's there and hasn't answered yet is read by itself as soon as it does, if it says for sure what it is.");
  expect(then.parentElement!.textContent).not.toContain("wait");
  expect(then.parentElement!.textContent).toContain("Whoever enters something else for one of these logins later changes it for all that take it.");
  // An eye that's only off keeps its devices, and nothing goes out of service by itself yet.
  expect(screen.getByRole("main").textContent).not.toMatch(/7 days|goes out of service|gone out of service|another eye if/);
  const button = screen.getByRole("button", { name: "Let Panoptes look after these 6" });
  expect(then.compareDocumentPosition(button) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  expect(shareLogin).not.toHaveBeenCalled();

  await user.click(within(office).getByRole("checkbox", { name: /ap-lobby/ }));
  await user.click(screen.getByRole("button", { name: "Let Panoptes look after these 5" }));
  const done = await screen.findByRole("heading", { name: "Panoptes looks after them now" });
  expect(document.activeElement).toBe(done);
  expect(shareLogin.mock.calls.map(([ids, into]) => [ids.toSorted(), into])).toEqual([[["h1", "h2", "h3"], { name: "Office" }], [["h5", "h6"], { name: "Warehouse" }]]);
  expect(createManagementNetwork.mock.calls.map(([n]) => [n.cidr, n.eyeIds, n.loginIds.length])).toEqual([["192.0.2.0/24", ["eye_eye-office"], 1], ["198.51.100.0/24", ["eye_eye-warehouse"], 1]]);
  // Nothing else that's there is read because of it: it waits for somebody.
  expect(readGear.mock.calls.map((c) => c.slice(2))).toEqual([[[], [], false, ["hand_h1", "hand_h2", "hand_h3"]], [[], [], false, ["hand_h5", "hand_h6"]]]);
  const said = screen.getByRole("region", { name: "192.0.2.0/24" }).textContent;
  expect(said).toContain("it goes on with its own. They're tried a few at a time, and one after the other if they say that they're the same device.");
  expect(said).not.toMatch(/minute/); // nobody knows how long it takes
});

test("after a login that couldn't be shared, the next press goes on without sharing the others again", async () => {
  const user = userEvent.setup();
  const sample = byHand();
  const shareLogin = vi.fn(async (...given: Parameters<typeof sample.shareLogin>) => {
    if (shareLogin.mock.calls.length === 2) throw new ConnectError("another login goes by that name", Code.AlreadyExists);
    return sample.shareLogin(...given);
  });
  renderSettings(at, { api: { ...sample, shareLogin } });
  await user.click(await screen.findByRole("button", { name: "Let Panoptes look after these 6" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/another login goes by that name/i);
  const dock = screen.getByRole("group", { name: "With the same login, 2" });
  await user.type(within(dock).getByLabelText("What to call it"), " dock");
  // What it's called is said wherever it's named.
  expect(screen.getByRole("region", { name: "What this starts" }).textContent).toContain("In 198.51.100.0/24, each of these 2 is tried with the login Warehouse dock,");
  await user.click(screen.getByRole("button", { name: "Let Panoptes look after these 6" }));
  await screen.findByRole("heading", { name: "Panoptes looks after them now" });
  expect(shareLogin.mock.calls.map(([ids, into]) => [ids.length, into])).toEqual([[4, { name: "Office" }], [2, { name: "Warehouse" }], [2, { name: "Warehouse dock" }]]);
});

test("if only the answer got lost, the login that's there by then is used", async () => {
  const user = userEvent.setup();
  const sample = byHand();
  const shareLogin = vi.fn(async (...given: Parameters<typeof sample.shareLogin>) => {
    const login = await sample.shareLogin(...given);
    if (shareLogin.mock.calls.length === 1) throw new ConnectError("the connection was lost", Code.Unavailable);
    return login;
  });
  renderSettings(at, { api: { ...sample, shareLogin } });
  await user.click(await screen.findByRole("button", { name: "Let Panoptes look after these 6" }));
  await screen.findByRole("alert");
  await user.click(screen.getByRole("button", { name: "Let Panoptes look after these 6" }));
  await screen.findByRole("heading", { name: "Panoptes looks after them now" });
  expect(shareLogin.mock.calls.map(([ids]) => ids.length)).toEqual([4, 2]);
});

test.each(["halfway", "done"])("whoever is slower than another window makes nothing twice, if that is %s", async (other) => {
  const user = userEvent.setup();
  const sample = byHand();
  const createManagementNetwork = vi.fn(sample.createManagementNetwork);
  const readGear = vi.fn(sample.readGear);
  const shareLogin = vi.fn(async (): Promise<never> => {
    // Right before this press, the other window has shared the logins and named the networks, and maybe done all of it.
    const [all, { same }] = await Promise.all([sample.switches(), sample.logins()]);
    for (const [name, cidr, eye] of [["Office", "192.0.2.0/24", "eye_eye-office"], ["Warehouse", "198.51.100.0/24", "eye_eye-warehouse"]] as const) {
      const ids = same.find((s) => s.switches.some((x) => all.find((y) => y.id === x.id)?.site.name === name))!.switches.map((s) => s.id).filter((id) => id !== "h8");
      const login = await sample.shareLogin(ids, { name });
      const made = await sample.createManagementNetwork({ cidr, spaceId: "aspace_main", siteId: "", loginIds: [login.id], eyeIds: [eye] });
      const list = await sample.gear(made.id);
      if (other === "done") await sample.readGear(made.id, list.revision, [], [], false, list.all.flatMap((g) => g.handOverKey || []));
    }
    throw new ConnectError("sw-office takes a login already", Code.FailedPrecondition);
  });
  renderSettings(at, { api: { ...sample, shareLogin, createManagementNetwork, readGear } });
  const button = await screen.findByRole("button", { name: "Let Panoptes look after these 6" });
  await user.click(button);
  if (other === "done") {
    // There's nothing left to press.
    await screen.findByText("6 are being tried");
    expect(screen.queryByRole("button", { name: /^Let Panoptes/ })).toBeNull();
    expect(readGear).not.toHaveBeenCalled();
    return;
  }
  await screen.findByRole("alert");
  // What went wrong stays on the page while it looks at the networks that have turned up.
  await new Promise((done) => setTimeout(done, 50));
  expect(screen.getByRole("alert").textContent).toMatch(/takes a login already/);
  await user.click(screen.getByRole("button", { name: "Let Panoptes look after these 6" }));
  await screen.findByRole("heading", { name: "Panoptes looks after them now" });
  expect(screen.queryByText(/^Not looked after/)).toBeNull();
  expect([shareLogin.mock.calls.length, createManagementNetwork.mock.calls.length, readGear.mock.calls.length]).toEqual([1, 0, 2]);
});

test("if another window names the network at the same moment, that one is used", async () => {
  const user = userEvent.setup();
  const sample = byHand();
  const readGear = vi.fn(sample.readGear);
  const createManagementNetwork = vi.fn(async (settings: Parameters<typeof sample.createManagementNetwork>[0]): Promise<never> => {
    await sample.createManagementNetwork(settings);
    throw new ConnectError(`${settings.cidr} overlaps with ${settings.cidr}, which has been added already`, Code.FailedPrecondition);
  });
  renderSettings(at, { api: { ...sample, createManagementNetwork, readGear } });
  await user.click(await screen.findByRole("button", { name: "Let Panoptes look after these 6" }));
  await screen.findByRole("heading", { name: "Panoptes looks after them now" });
  expect(screen.queryByText(/^Not looked after|overlaps/)).toBeNull();
  expect(readGear.mock.calls.map((c) => c[5].length)).toEqual([4, 2]);
  expect(await sample.managementNetworks()).toHaveLength(2);
});

test.each([
  ["at another site", { site: { id: "site_elsewhere", name: "Elsewhere" } }],
  ["where no eye asks", { asks: false }],
])("a network %s isn't the one that was on the page, and what the server said first is what counts", async (_, change) => {
  const user = userEvent.setup();
  const sample = byHand();
  const readGear = vi.fn(sample.readGear);
  let refused = false;
  const createManagementNetwork = async (settings: Parameters<typeof sample.createManagementNetwork>[0]): Promise<never> => {
    await sample.createManagementNetwork(settings);
    refused = true;
    throw new ConnectError(`${settings.cidr} overlaps with another one`, Code.FailedPrecondition);
  };
  const managementNetworks = async () => (await sample.managementNetworks()).map((m) => ({ ...m, ...change }));
  renderSettings(at, { api: { ...sample, createManagementNetwork, managementNetworks, readGear } });
  await user.click(await screen.findByRole("button", { name: "Let Panoptes look after these 6" }));
  const office = await screen.findByRole("region", { name: "192.0.2.0/24" });
  expect(refused).toBe(true);
  expect(office.textContent).toMatch(/^192\.0\.2\.0\/24Not looked after:.*overlaps with another one\. Everything goes on being read as before\./);
  expect(readGear).not.toHaveBeenCalled();
});

test("if the second look for a network fails, the page says why the first one was refused", async () => {
  const user = userEvent.setup();
  const sample = byHand();
  let gone = false;
  const createManagementNetwork = async (): Promise<never> => {
    gone = true;
    throw new ConnectError("eye-office doesn't get there", Code.InvalidArgument);
  };
  const managementNetworks = async () => {
    if (gone) throw new ConnectError("the database doesn't answer", Code.Unavailable);
    return sample.managementNetworks();
  };
  renderSettings(at, { api: { ...sample, createManagementNetwork, managementNetworks } });
  await user.click(await screen.findByRole("button", { name: "Let Panoptes look after these 6" }));
  expect((await screen.findByRole("region", { name: "192.0.2.0/24" })).textContent).toContain("Eye-office doesn't get there.");
});

test("if the other window gave the login another name, that one is used", async () => {
  const user = userEvent.setup();
  const sample = byHand();
  const createManagementNetwork = vi.fn(sample.createManagementNetwork);
  let first = true;
  const shareLogin = vi.fn(async (...given: Parameters<typeof sample.shareLogin>) => {
    if (!first) return sample.shareLogin(...given);
    first = false;
    await sample.shareLogin(given[0], { name: "By somebody else" });
    throw new ConnectError("sw-office takes a login already", Code.FailedPrecondition);
  });
  renderSettings(at, { api: { ...sample, shareLogin, createManagementNetwork } });
  await user.click(await screen.findByRole("button", { name: "Let Panoptes look after these 6" }));
  await screen.findByRole("alert");
  await user.click(screen.getByRole("button", { name: "Let Panoptes look after these 6" }));
  await screen.findByRole("heading", { name: "Panoptes looks after them now" });
  const theirs = (await sample.logins()).all.find((l) => l.name === "By somebody else")!;
  expect(createManagementNetwork.mock.calls[0]![0].loginIds).toEqual([theirs.id]);
});

test.each(["login", "eye"])("nothing is handed over if somebody has given the network another %s since the page was opened", async (what) => {
  const user = userEvent.setup();
  const sample = byHand();
  const secret = { version: "v3", user: "core", auth: "sha256", authPassphrase: "one two three four", priv: "aes128", privPassphrase: "five six seven eight" } as const;
  const [core, other] = [await sample.createLogin("Core", secret), await sample.createLogin("Other", { ...secret, user: "other" })];
  const settings = { cidr: "192.0.2.0/24", spaceId: "", siteId: "", loginIds: [core.id], eyeIds: ["eye_eye-office"] };
  const made = await sample.createManagementNetwork(settings);
  const readGear = vi.fn(sample.readGear);
  renderSettings(at, { api: { ...sample, readGear } });
  const button = await screen.findByRole("button", { name: "Let Panoptes look after these 6" });
  await sample.updateManagementNetwork(made.id, { ...settings, ...(what === "login" ? { loginIds: [other.id] } : { eyeIds: ["eye_eye-warehouse"] }) });
  await user.click(button);
  const office = await screen.findByRole("region", { name: "192.0.2.0/24" });
  expect(office.textContent).toContain("Not looked after: ap-lobby, sw-office, sw-rack-1, and sw-rack-2. Somebody has changed its logins or eyes. Look at it again. Everything goes on being read as before.");
  expect(readGear.mock.calls.map(([id]) => id)).not.toContain(made.id);
});

test("while they're being tried, it doesn't say that Panoptes looks after them", async () => {
  const sample = byHand();
  for (const [name, cidr, eye] of [["Office", "192.0.2.0/24", "eye_eye-office"], ["Warehouse", "198.51.100.0/24", "eye_eye-warehouse"]] as const) {
    const all = await sample.switches();
    const login = await sample.shareLogin(all.filter((s) => s.site.name === name && s.access?.version === "v3" && s.settings.port === 161).map((s) => s.id), { name });
    const made = await sample.createManagementNetwork({ cidr, spaceId: "", siteId: "", loginIds: [login.id], eyeIds: [eye] });
    const list = await sample.gear(made.id);
    await sample.readGear(made.id, list.revision, [], [], false, list.all.flatMap((g) => g.handOverKey || []));
  }
  renderSettings(at, { api: sample });
  const tried = await screen.findByRole("region", { name: "Being tried" });
  expect(tried.textContent).toContain("sw-dock198.51.100.21It goes on being read with its own login until the network's has worked.");
  screen.getByText("6 are being tried");
  expect(screen.queryByText(/looks after all|by hand any more/)).toBeNull();
});

test("a double press is one", async () => {
  const sample = byHand();
  const shareLogin = vi.fn(sample.shareLogin);
  renderSettings(at, { api: { ...sample, shareLogin } });
  const button = await screen.findByRole("button", { name: "Let Panoptes look after these 6" });
  act(() => {
    button.click();
    button.click();
  });
  await screen.findByRole("heading", { name: "Panoptes looks after them now" });
  expect(shareLogin).toHaveBeenCalledTimes(2); // for two logins
});

test("in a network that's there, its own logins and eyes are named, and what waits there goes on waiting", async () => {
  const sample = byHand();
  const login = await sample.createLogin("Core", { version: "v3", user: "core", auth: "sha256", authPassphrase: "one two three four", priv: "aes128", privPassphrase: "five six seven eight" });
  const other = await sample.createLogin("Old", { version: "v3", user: "old", auth: "sha256", authPassphrase: "one two three four", priv: "aes128", privPassphrase: "five six seven eight" });
  await sample.createManagementNetwork({ cidr: "192.0.2.0/24", spaceId: "", siteId: "", loginIds: [login.id, other.id], eyeIds: ["eye_eye-office"] });
  renderSettings(at, { api: sample });
  const starts = await screen.findByRole("region", { name: "What this starts" });
  expect(starts.textContent).toContain("In 192.0.2.0/24, each of these 4 is tried with the logins Core, then Old, until one works, encrypted, from eye-office.");
  // Eight can be chosen. The three that haven't answered are read once they do, so they aren't among them.
  expect(starts.textContent).toContain("In 192.0.2.0/24, 8 devices wait for you, and go on waiting.");
  expect(starts.textContent).not.toContain("looks for network gear in 192.0.2.0/24");
  cleanup();
  // Once reading goes on by itself there, that's said in the network's own list.
  const gear = async (id: string) => ({ ...(await sample.gear(id)), goesOn: { ...(await sample.gear(id)).goesOn, since: new Date() } });
  renderSettings(at, { api: { ...sample, gear } });
  expect((await screen.findByRole("region", { name: "What this starts" })).textContent).not.toContain("on waiting");
});

test("two logins in one network are tried on each device, its own first", async () => {
  const sample = byHand();
  const switches = async () => (await sample.switches()).map((s) => (s.settings.name.match(/dock|yard/) ? { ...s, settings: { ...s.settings, address: s.settings.address.replace("198.51.100", "192.0.2") } } : s));
  renderSettings(at, { api: { ...sample, switches } });
  const starts = await screen.findByRole("region", { name: "What this starts" });
  expect(starts.textContent).toContain("In 192.0.2.0/24, each of these 6 is tried with the login that it has first, and then with the logins Office, then Warehouse, until one works, encrypted, from");
});

test("one that couldn't come along isn't among those that did", async () => {
  const user = userEvent.setup();
  const sample = byHand();
  const gear = async (id: string) => {
    const list = await sample.gear(id);
    return { ...list, all: list.all.map((g) => (g.name === "ap-lobby" ? { ...g, handOverKey: "", handOverProblem: "it's read at port 1161" } : g)) };
  };
  renderSettings(at, { api: { ...sample, gear } });
  await user.click(await screen.findByRole("button", { name: "Let Panoptes look after these 6" }));
  await screen.findByRole("heading", { name: "Some of it is done" });
  const office = screen.getByRole("region", { name: "192.0.2.0/24" });
  expect(office.textContent).toContain("Not looked after: ap-lobby. It isn't in the list any more as it was, and goes on being read as before.");
  expect(office.textContent!.match(/ap-lobby/g)).toHaveLength(1);
});

test("a network that's refused holds none of the others up, and the next press goes on from there", async () => {
  const user = userEvent.setup();
  const sample = byHand();
  let refuse = true;
  const createManagementNetwork = vi.fn(async (given: Parameters<typeof sample.createManagementNetwork>[0]) => {
    if (refuse && given.cidr === "192.0.2.0/24") throw new ConnectError("eye-office doesn't get there\u202e", Code.InvalidArgument);
    return sample.createManagementNetwork(given);
  });
  const shareLogin = vi.fn(sample.shareLogin);
  const api = { ...sample, createManagementNetwork, shareLogin };
  renderSettings(at, { api });
  await user.click(await screen.findByRole("button", { name: "Let Panoptes look after these 6" }));
  await screen.findByRole("heading", { name: "Some of it is done" });
  const office = screen.getByRole("region", { name: "192.0.2.0/24" });
  expect(office.textContent).toContain("doesn't get there\\u202e");
  expect(office.textContent).toContain("Everything goes on being read as before.");
  cleanup();

  refuse = false;
  renderSettings(at, { api });
  // They share the login by now, so it isn't named again.
  await screen.findByRole("group", { name: "With the login Office, 4" });
  expect(screen.queryByLabelText("What to call it")).toBeNull();
  await user.click(screen.getByRole("button", { name: "Let Panoptes look after these 4" }));
  await screen.findByRole("heading", { name: "Panoptes looks after them now" });
  expect(shareLogin).toHaveBeenCalledTimes(2);
});

test("logins that can be guessed take a tick, once the server has said which", async () => {
  const user = userEvent.setup();
  const sample = byHand();
  const readGear = vi.fn(sample.readGear);
  const gear = async (id: string) => {
    const list = await sample.gear(id);
    // As over a network: what the page remembers meanwhile is from before the press.
    await new Promise((done) => setTimeout(done, 50));
    return { ...list, shortLogins: list.goesOn.logins.filter((l) => l.name === "Office") };
  };
  renderSettings(at, { api: { ...sample, readGear, gear } });
  await user.click(await screen.findByRole("button", { name: "Let Panoptes look after these 6" }));
  const office = await screen.findByRole("region", { name: "192.0.2.0/24" });
  expect(readGear).toHaveBeenCalledTimes(1);
  await user.click(within(office).getByRole("checkbox", { name: "I know that a passphrase under 16 characters can be guessed" }));
  await user.click(within(office).getByRole("button", { name: "Let Panoptes look after them" }));
  await screen.findByRole("heading", { name: "Panoptes looks after them now" });
  await waitFor(() => expect(readGear).toHaveBeenCalledTimes(2));
  const [accepted, keys] = readGear.mock.calls[1]!.slice(4) as [boolean, string[]];
  expect([accepted, keys.toSorted()]).toEqual([true, ["hand_h1", "hand_h2", "hand_h3", "hand_h4"]]);
  await user.click(within(screen.getByRole("region", { name: "192.0.2.0/24" })).getByRole("link", { name: /^See how they're doing/ }));
  await screen.findByRole("region", { name: /are read$/ });
  expect(screen.queryByRole("button", { name: /^Read these|^Let Panoptes/ })).toBeNull();
});

test("without anything set up by hand, it says so, and axe has nothing to say to either", async () => {
  const wrong = async () => (await axe.run(document.body, { rules: { "color-contrast": { enabled: false }, region: { enabled: false } } })).violations.map((v) => `${v.id}: ${v.nodes[0]?.html}`);
  renderSettings(at, { api: { switches: async () => [] } });
  await screen.findByText("Panoptes looks after all of them");
  expect(await wrong()).toEqual([]);
  cleanup();
  renderSettings(at, { api: byHand() });
  await screen.findByRole("button", { name: "Let Panoptes look after these 6" });
  expect(await wrong()).toEqual([]);
});
