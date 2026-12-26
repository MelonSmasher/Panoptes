import { Code, ConnectError } from "@connectrpc/connect";
import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { fakeAuth } from "../../../test/render";
import { createSampleApi } from "../data/sample";
import { renderSearch, resultsFor } from "../testing";

// The cable of a laptop, and its Wi-Fi, which calls itself the same.
const laptop = "ws-birch";
const [cable] = await (async () => {
  const { hits } = await createSampleApi().search({ query: `hostname:${laptop}`, page: 1, pageSize: 9, facets: [] });
  return hits.map((h) => h.id);
})();

const hint = () => screen.findByRole("region", { name: "Probably one device" });
const belongs = () => screen.findByRole("region", { name: "One device, or two?" });

test("a device that's probably another one says why, and what that doesn't prove", async () => {
  renderSearch(`/device/${cable}`);
  const text = (await hint()).textContent;
  expect(text).toContain(`Probably the same device as ${laptop} at 192.0.2.161`);
  expect(text).toContain(`Both call themselves ${laptop}, and both are here at the same time`);
  expect(text).toContain("Any device can take that name.");
});

test("two that answer for each other's addresses are probably one, or somebody is faking it", async () => {
  renderSearch("/device/dev_10");
  const text = (await hint()).textContent;
  expect(text).toContain("Probably the same device as scale-4.dc.example.net at 198.51.100.204");
  expect(text).toContain("Both answer for 198.51.100.200 and 198.51.100.204.");
  expect(text).toContain("Somebody taking over an address looks the same.");
  expect(text).not.toContain("call themselves");
});

test("the eye's own computer is asked about on the eye's word, and says so", async () => {
  const user = userEvent.setup();
  renderSearch("/device/dev_0e");
  const text = (await hint()).textContent;
  expect(text).toContain("The eye eye-office says that it runs on both.");
  await user.click(within(await hint()).getByRole("button", { name: "No, they're two" }));
  await waitFor(() => expect(screen.queryByRole("region", { name: "Probably one device" })).toBeNull());
});

test("several reasons are all there, and the best one is first", async () => {
  const eye = { id: "e", name: "ea\u202est" };
  const pair = { id: cable!, other: { id: "x", name: "den" }, sharedIps: ["192.0.2.3", "192.0.2.4"], atOnce: true };
  renderSearch(`/device/${cable}`, { likelySame: () => Promise.resolve([{ ...pair, name: "den", eye }, { ...pair, other: { id: "y", name: "hall" }, name: "hall" }]) });
  const [first, second] = (await screen.findAllByRole("region", { name: "Probably one device" })).map((r) => r.textContent!);
  expect(first).toMatch(/The eye .*says that it runs on both\. They also both answer for 192\.0\.2\.3 and 192\.0\.2\.4\. Both call themselves den\./);
  expect(first).not.toContain("\u202e");
  // The other one has none of the addresses, and is here all the same.
  expect(document.querySelectorAll(".twin__one--gone")).toHaveLength(0);
  expect(second).toMatch(/Both answer for 192\.0\.2\.3 and 192\.0\.2\.4\. .* They also call themselves hall\./);
});

test("one that a router lists as its own interface is asked about on the router's word, on both pages", async () => {
  const listed = { byOther: true, name: "ge-0/0/1\u202e", mac: "00:00:5e:00:53:52", ip: "192.0.2.61" };
  const pair = { id: cable!, other: { id: "x", name: "edge" }, otherIp: "10.9.0.1", sharedIps: [], atOnce: true };
  const on = async (more: object) => {
    renderSearch(`/device/${cable}`, { likelySame: () => Promise.resolve([{ ...pair, ...more }]) });
    const text = (await hint()).textContent;
    cleanup();
    return text;
  };
  const host = await on({ listed });
  expect(host).toMatch(/edge lists this device as an interface of its own, ge-0\/0\/1.*, next to 192\.0\.2\.61\./);
  expect(host).not.toContain("\u202e");
  const router = await on({ listed: { ...listed, byOther: false, name: undefined } });
  expect(router).toContain("This device lists the other one as an interface of its own, next to 192.0.2.61.");
  // It goes along with a better reason.
  expect(await on({ listed, eye: { id: "e", name: "east" } })).toMatch(/The eye east says .* edge lists this device/);
});

test("one press makes them one device, and another one takes that back", async () => {
  const user = userEvent.setup();
  renderSearch(`/device/${cable}`);
  await user.click(within(await hint()).getByRole("button", { name: "Yes, it's one device" }));
  const news = await screen.findByText(/one device now|They're/);
  await waitFor(() => expect(document.activeElement).toBe(news.closest("[role=status]")));
  await waitFor(() => expect(screen.queryByRole("region", { name: "Probably one device" })).toBeNull());
  const section = await belongs();
  await waitFor(() => expect(section.textContent).toMatch(/ws-birch with 00:00:5e:00:53:\w\w was merged into it by hand/));
  expect(section.textContent).toContain("you");
  await user.click(screen.getAllByRole("button", { name: /^Undo/ })[0]!);
  await screen.findByText(/That's undone/);
  await hint();
});

test("one press says that they're two, and nobody is asked again", async () => {
  const user = userEvent.setup();
  renderSearch(`/device/${cable}`);
  await user.click(within(await hint()).getByRole("button", { name: "No, they're two" }));
  await screen.findByText(/They stay two devices/);
  await waitFor(() => expect(screen.queryByRole("region", { name: "Probably one device" })).toBeNull());
  await waitFor(async () => expect((await belongs()).textContent).toContain(`It isn't the same as ${laptop}`));
});

test("whoever may only look sees the hint without the buttons", async () => {
  renderSearch(`/device/${cable}`, {}, fakeAuth({ signedIn: { username: "kit", role: "viewer" } }));
  expect(within(await hint()).queryByRole("button")).toBeNull();
  expect(screen.queryByRole("region", { name: "One device, or two?" })).toBeNull();
});

test("if it can't be done, it says why, and the question stays", async () => {
  const user = userEvent.setup();
  renderSearch(`/device/${cable}`, { merge: () => Promise.reject(new ConnectError("one is at Office and the other at Lab\u202e, so they can't be the same device", Code.FailedPrecondition)) });
  await user.click(within(await hint()).getByRole("button", { name: "Yes, it's one device" }));
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toMatch(/Nothing was changed.*one is at Office/i);
  expect(alert.textContent).not.toContain("\u202e");
  await hint();
});

test("a page without the hint is a page like any other", async () => {
  const likelySame = vi.fn(() => Promise.reject(new ConnectError("no such call", Code.Unimplemented)));
  renderSearch(`/device/${cable}`, { likelySame });
  await screen.findByRole("heading", { level: 1, name: laptop });
  await waitFor(() => expect(likelySame).toHaveBeenCalled());
  expect(screen.queryByRole("alert")).toBeNull();
});

test("any two can be made one, after a look at what they'd be", async () => {
  const user = userEvent.setup();
  renderSearch("/device/dev_02");
  await user.click(within(await belongs()).getByRole("button", { name: "It's the same as another one" }));
  await user.keyboard("prn-front-desk{Enter}");
  await user.click(await screen.findByRole("radio", { name: /prn-front-desk/ }));
  const form = screen.getByRole("group", { name: "Which one is it the same as?" });
  await waitFor(() => expect(form.textContent).toContain("Together, they'd be tank"));
  expect(form.textContent).toContain("192.0.2.21");
  await user.click(within(form).getByRole("button", { name: "Make them one device" }));
  await waitFor(async () => expect((await belongs()).textContent).toContain("prn-front-desk with"));
  expect(screen.queryByRole("group", { name: "Which one is it the same as?" })).toBeNull();
});

test("two that can't be one say why before anybody presses the button", async () => {
  const user = userEvent.setup();
  renderSearch("/device/dev_02");
  await user.click(within(await belongs()).getByRole("button", { name: "It's the same as another one" }));
  await user.keyboard("scope-2{Enter}");
  await user.click(await screen.findByRole("radio", { name: /scope-2/ }));
  expect((await screen.findByRole("alert")).textContent).toContain("One is at Office and the other at Lab");
  expect(screen.getByRole("button", { name: "Make them one device" })).toHaveProperty("disabled", true);
});

test("a part can be split off, but not everything", async () => {
  const user = userEvent.setup();
  renderSearch(`/device/${cable}`);
  await user.click(within(await hint()).getByRole("button", { name: "Yes, it's one device" }));
  await user.click(await screen.findByRole("button", { name: "A part of it is another one" }));
  const form = screen.getByRole("form", { name: "What isn't a part of it?" });
  const [first, second] = within(form).getAllByRole("checkbox");
  const split = within(form).getByRole("button", { name: "Split it off" });
  expect(split).toHaveProperty("disabled", true);
  await user.click(first!);
  await user.click(second!);
  expect(form.textContent).toContain("Leave at least one.");
  expect(split).toHaveProperty("disabled", true);
  await user.click(first!);
  await waitFor(() => expect(split).toHaveProperty("disabled", false));
  await user.click(split);
  await screen.findByRole("link", { name: "a device of its own" });
  const section = await belongs();
  await waitFor(() => expect(section.textContent).toMatch(/was split off by hand, and is ws-birch now/));
  // The merge can only be undone once the split is.
  expect(within(section).getAllByRole("button", { name: /^Undo/ })).toHaveLength(1);
  expect(section.textContent).toContain("Undo the newer one first");
});

// An address that both used while they were one.
const lan = { id: "lan", name: "LAN" };
const shared = [{ ip: "192.0.2.7", space: lan, from: new Date(2026, 10, 3, 9, 30), to: new Date(2026, 10, 9, 13, 5) }];

test("undoing a merge says which address nobody can tell apart, and since when", async () => {
  const user = userEvent.setup();
  renderSearch(`/device/${cable}`, { undo: () => Promise.resolve({ shared }) });
  await user.click(within(await hint()).getByRole("button", { name: "Yes, it's one device" }));
  await user.click((await screen.findAllByRole("button", { name: /^Undo/ }))[0]!);
  const news = (await screen.findByText(/That's undone/)).textContent;
  expect(news).toContain("Nobody can say which of them had 192.0.2.7 between November 3 at 9:30");
  expect(news).toMatch(/ and November 9 at 1:05.PM\.\s*$/);
  expect(news).not.toMatch(/undone\.\s*$/);
});

test("in the sample, a laptop's cable and its Wi-Fi had the same address while they were one", async () => {
  const api = createSampleApi();
  const { hits } = await api.search({ query: `hostname:${laptop}`, page: 1, pageSize: 9, facets: [] });
  const { decision } = await api.merge(hits[0]!.id, hits[1]!.id);
  expect((await api.undo(decision)).shared.map((s) => s.ip)).toEqual([hits[1]!.addresses[0]!.ip]);
});

test("undoing a split that had undone a merge makes them one again, and that can be undone too", async () => {
  const user = userEvent.setup();
  const undo = vi.fn((id: string) => Promise.resolve({ shared: [], decision: id === "again" ? undefined : "again" }));
  renderSearch(`/device/${cable}`, { undo });
  await user.click(within(await hint()).getByRole("button", { name: "Yes, it's one device" }));
  await user.click((await screen.findAllByRole("button", { name: /^Undo/ }))[0]!);
  const news = await screen.findByText(/They're one device again/);
  await user.click(within(news).getByRole("button", { name: "Undo" }));
  await screen.findByText("That's undone.");
  expect(undo).toHaveBeenLastCalledWith("again");
});

test("before a part is split off, the page says which addresses nobody can tell apart", async () => {
  const user = userEvent.setup();
  const api = createSampleApi();
  const both = [...shared, { ip: "2001:db8::7", space: lan, from: new Date(2026, 10, 2, 8), to: new Date(2026, 10, 4, 8) }];
  const previewSplit = async (...args: Parameters<typeof api.previewSplit>) => ({ ...(await api.previewSplit(...args)), shared: both });
  renderSearch(`/device/${cable}`, { ...api, previewSplit });
  await user.click(within(await hint()).getByRole("button", { name: "Yes, it's one device" }));
  await user.click(await screen.findByRole("button", { name: "A part of it is another one" }));
  const form = screen.getByRole("form", { name: "What isn't a part of it?" });
  await user.click(within(form).getAllByRole("checkbox")[0]!);
  await waitFor(() => expect(form.textContent).toMatch(/Nobody can say which of them had 192\.0\.2\.7 and 2001:db8::7 between November 2 at 8:00.AM and November 9 at 1:05.PM\./));
});

test.each(["Full", "One line each"])("a list says it once for the two, and it takes one press there too (%s)", async (view) => {
  const user = userEvent.setup();
  renderSearch(resultsFor('vendor:"Corvid Systems"'));
  await user.click(await screen.findByRole("button", { name: view }));
  const yes = await screen.findByRole("button", { name: "Yes, it's one, 192.0.2.101 and 192.0.2.161" });
  expect(screen.getAllByText(/^Probably the same device as/)).toHaveLength(1);
  expect(screen.getByText(/Both call themselves/).textContent).toContain(`Both call themselves ${laptop}`);
  await user.click(yes);
  const news = await screen.findByText(/^They're .*now\.$/);
  await waitFor(() => expect(document.activeElement).toBe(news));
  await waitFor(() => expect(screen.getAllByRole("link", { name: laptop })).toHaveLength(1));
  await user.click(within(news).getByRole("button", { name: "Undo" }));
  await screen.findByRole("button", { name: /^Yes, it's one/ });
  await waitFor(() => expect(screen.getAllByRole("link", { name: laptop })).toHaveLength(3)); // both, and the hint about one
});

test("a list says in short why two are probably one", async () => {
  renderSearch(resultsFor("site:Warehouse"));
  expect((await screen.findByText(/^Both answer for|\. Both answer for/)).textContent).toMatch(/Both answer for 198\.51\.100\.200 and 198\.51\.100\.204\./);
});

test("a no in a list is remembered on the pages of both", async () => {
  const user = userEvent.setup();
  const api = createSampleApi();
  renderSearch(resultsFor(`hostname:${laptop}`), api);
  await user.click(await screen.findByRole("button", { name: /^No, they're two/ }));
  await screen.findByText(/They stay two devices/);
  const { hits } = await api.search({ query: `hostname:${laptop}`, page: 1, pageSize: 9, facets: [] });
  expect(await api.likelySame(hits.map((h) => h.id))).toEqual([]);
  for (const { id } of hits) expect((await api.decisions(id)).decisions.map((d) => d.what)).toEqual(["kept_apart"]);
});

test("whoever may only look has no buttons in the list either", async () => {
  renderSearch(resultsFor(`hostname:${laptop}`), {}, fakeAuth({ signedIn: { username: "kit", role: "viewer" } }));
  await screen.findByText(/^Probably the same device as/);
  expect(screen.queryByRole("button", { name: /it's one|they're two/ })).toBeNull();
});

test("a device with two cards by the same maker names it once", async () => {
  const api = createSampleApi();
  const find = () => api.search({ query: `hostname:${laptop}`, page: 1, pageSize: 9, facets: [] });
  const [one, two] = (await find()).hits;
  await api.merge(one!.id, two!.id);
  expect((await find()).hits.map((h) => [h.macs.length, h.vendors])).toEqual([[2, ["Corvid Systems"]]]);
});

test("the timeline says who decided that, and who took it back", async () => {
  const at = new Date(2026, 10, 20);
  const [part, other] = [{ id: "", name: "den\u202e" }, { id: "x", name: "hall" }];
  const what = ["merged", "split_off", "merged_into", "split_from", "kept_apart"] as const;
  const entries = what.flatMap((w, i) => [false, true].map((undone) => ({ kind: "decided" as const, at, what: w, other: i === 0 && !undone ? part : other, by: i < 4 ? "sam" : undefined, undone })));
  renderSearch(`/device/${cable}/timeline`, { timeline: () => Promise.resolve({ entries }) });
  await screen.findByText(/said that it isn't/);
  const said = screen.getAllByRole("listitem").map((li) => li.textContent!).filter((t) => /sam|Somebody/.test(t)).map((t) => t.replace(/^.*?(?=sam|Somebody)/, ""));
  expect(said.map((t) => t.trim())).toEqual([
    expect.stringMatching(/^sam merged den.* into it$/),
    "sam undid the merge with hall, so they're two devices again",
    "sam split off hall",
    "sam undid the split, so hall is a part of it again",
    "sam merged it into hall",
    "sam undid the merge with hall, so it's a device of its own again",
    "sam split it off from hall",
    "sam undid the split from hall",
    "Somebody said that it isn't the same device as hall",
    "Somebody took back that it isn't the same device as hall",
  ]);
  expect(document.body.textContent).not.toContain("\u202e");
  expect(screen.getAllByRole("link", { name: "hall" })[0]!.getAttribute("href")).toBe("/device/x");
});

test("what Panoptes found out by itself isn't said to be anybody's decision, and can be undone", async () => {
  const at = new Date(2026, 10, 20);
  const other = { id: "", name: "den" };
  renderSearch(`/device/${cable}`, {
    decisions: async (id: string) => ({
      ...(await createSampleApi().decisions(id)),
      decisions: [{ id: "1", at, by: "", what: "merged" as const, other, macs: [], ips: ["198.51.100.1"], canUndo: true, itself: true }],
    }),
  });
  const said = await belongs();
  expect(said.textContent).toContain("Panoptes found that out");
  expect(said.textContent).not.toContain("Somebody");
  expect(within(said).getByRole("button", { name: /^Undo/ })).toBeTruthy();
});

test("the timeline doesn't say that somebody did it, either", async () => {
  const entries = [{ kind: "decided" as const, at: new Date(2026, 10, 20), what: "merged" as const, other: { id: "", name: "den" }, undone: false, itself: true }];
  renderSearch(`/device/${cable}/timeline`, { timeline: () => Promise.resolve({ entries }) });
  await screen.findByText("den");
  expect(screen.getAllByRole("listitem").map((li) => li.textContent!).filter((t) => t.includes("merged"))).toEqual([expect.stringMatching(/Panoptes merged den into it$/)]);
});

test("in the sample, both timelines tell of it", async () => {
  const api = createSampleApi();
  const { hits } = await api.search({ query: `hostname:${laptop}`, page: 1, pageSize: 9, facets: [] });
  const [one, two] = hits.map((h) => h.id);
  const said = async (id: string) => (await api.timeline(id)).entries.flatMap((e) => (e.kind === "decided" ? [`${e.what} ${e.other.id}${e.undone ? " undone" : ""}`] : []));
  const { id, decision } = await api.merge(one!, two!);
  expect(await said(id)).toEqual(["merged "]);
  await api.undo(decision);
  const gone = [one, two].find((x) => x !== id)!;
  expect(await said(id)).toEqual([`merged ${gone} undone`, "merged "]);
  expect(await said(gone)).toEqual([`merged_into ${id} undone`, `merged_into ${id}`]);
});
