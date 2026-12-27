import { Code, ConnectError } from "@connectrpc/connect";
import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import type { Holder, Holders } from "../data/address";
import type { SearchResult } from "../data/types";
import { leadsTo } from "../results/Results";
import { renderSearch, resultsFor } from "../testing";
import { missed, seen, span } from "./AddressPage";
import { reach, stretches } from "./Around";
import { forField } from "./when";

const lan = { id: "lan", name: "LAN" };
const at = (day: number, hour = 12, minute = 0) => new Date(2026, 10, day, hour, minute);
const had = (name: string, from: Date, to?: Date, more: Partial<Holder> = {}): Holder => ({
  device: { id: `dev-${name}`, name }, retired: false, space: lan, from, lastSeen: to ?? new Date(), to, ended: to && "taken", contested: false, certain: false, ...more,
});
const [nas, tablet, phone] = [had("nas", at(20)), had("tablet", at(10), at(20), { lastSeen: at(15), ended: "absent", mac: "00:00:5e:00:53:07" }), had("old\u202ephone", at(1), at(9), { retired: true })];
const all = [nas, tablet, phone];
/** An API that says this about any time. */
const saying = (then: Partial<Holders>) => vi.fn((_ip: string, which?: { at?: Date; cursor?: string }) => Promise.resolve(which?.at ? { holders: [], ...then } : { holders: all }));
const link = (when: Date) => `/address/192.0.2.7?at=${encodeURIComponent(when.toISOString())}`;
const everybody = () => screen.findByRole("region", { name: "Everybody who had it" });
/** What each line of the table says, cell by cell. */
const rowsOf = (section: HTMLElement) => within(section).getAllByRole("row").slice(1).map((r) => [...r.children].map((c) => c.textContent!.replaceAll("\u202f", " ")));
/** The lines with a plate: whoever had it at the time that was asked for. */
const marked = (section: HTMLElement) => within(section).getAllByRole("row").filter((r) => r.getAttribute("aria-current")).map((r) => [r.children[0]!.textContent, r.children[1]!.textContent]);
/** What's said about a doubt, above the table. */
const answer = async () => {
  await screen.findByText(/^On .* at .*/, { selector: "time" });
  const section = document.querySelector<HTMLElement>(".held__then")!;
  return { who: [...section.querySelectorAll(".held__answer")].map((p) => p.textContent), why: [...section.querySelectorAll(".held__why li")].map((li) => li.textContent!.trim()), all: section.textContent! };
};

test("everybody who had an address, the newest first, and why it was over", async () => {
  renderSearch("/address/192.0.2.7", { holders: saying({}) });
  await screen.findByRole("heading", { level: 1, name: "192.0.2.7" });
  const rows = rowsOf(await everybody());
  expect(document.querySelector(".device__now")!.textContent).toBe(""); // the table says who has it
  expect(rows).toEqual([
    ["nas", "November 20 at 12:00 PM", "Now, seen just now", "", ""],
    ["tablet", "November 10 at 12:00 PM", "November 15 at 12:00 PM", "Nobody answered", "00:00:5e:00:53:07"],
    [expect.stringMatching(/phone hidden$/), "November 1 at 12:00 PM", "November 9 at 12:00 PM", "Another device", ""],
  ]);
  expect(document.body.textContent).not.toContain("\u202e");
  expect(screen.getAllByRole("link", { name: "nas" })[0]!.getAttribute("href")).toBe("/device/dev-nas");
});

test("one that comes and goes is one line, which opens to each time", async () => {
  const user = userEvent.setup();
  const watch = [had("watch", at(22)), had("watch", at(20), at(21), { ended: "absent" }), had("watch", at(12), at(13), { ended: "absent" })];
  renderSearch("/address/192.0.2.7", { holders: vi.fn(() => Promise.resolve({ holders: [watch[0]!, watch[1]!, had("tablet", at(15), at(16)), watch[2]!] })) });
  const section = await everybody();
  const rows = rowsOf(section);
  expect(rows.map((r) => r.slice(0, 4))).toEqual([
    ["watch", "3 times", "November 12 at 12:00 PM", "Now, seen just now"],
    ["tablet", "", "November 15 at 12:00 PM", "November 16 at 12:00 PM"],
  ]);
  const button = within(section).getByRole("button", { name: "3 times" });
  await user.click(button);
  expect(button.getAttribute("aria-expanded")).toBe("true");
  expect(within(section).getAllByRole("listitem").map((li) => li.textContent!.replaceAll("\u202f", " "))).toEqual([
    "Since November 22 at 12:00 PM", expect.stringMatching(/^From November 20 .* to November 21 /), expect.stringMatching(/^From November 12 .* to November 13 /),
  ]);
  await user.click(button);
  expect(within(section).queryAllByRole("listitem")).toEqual([]);
});

test("if only a router still says so, it says when anybody else saw the device", async () => {
  const quiet = { ...nas!, remembered: at(21, 14, 18) };
  renderSearch("/address/192.0.2.7", { holders: vi.fn(() => Promise.resolve({ holders: [quiet] })) });
  const section = await everybody();
  expect(rowsOf(section)[0]![2]).toMatch(/^Now, says only the router, seen \d+ \w+ ago$/);
  expect(within(section).getByTitle(/^Nobody has seen the device itself since November 21/)).toBeTruthy();
});

test("a line from a log is enough, and the link can be passed on", async () => {
  const user = userEvent.setup();
  const holders = saying({ holders: [{ ...tablet, certain: true, seenBefore: at(12, 11, 58), seenAfter: at(12, 12, 3) }] });
  const app = renderSearch("/address/192.0.2.7", { holders });
  await user.click(await screen.findByLabelText("The time, or a line from a log"));
  await user.paste("Nov 12 12:00:00 gw-1 filterlog: block,in,192.0.2.7,203.0.113.9");
  await user.click(screen.getByRole("button", { name: "Find out" }));
  const { who, why, all } = await answer();
  expect(holders).toHaveBeenLastCalledWith("192.0.2.7", { at: at(12) }, expect.anything());
  // It's sure, so the table says it all. Whoever can't see the plate hears it.
  expect([who, why]).toEqual([[], []]);
  expect(all).toContain("tablet had it.");
  expect(all).toContain("On November 12, 2026"); // whoever misread the time zone sees it
  expect(all).toContain("UTC");
  expect(app.location()).toContain("192.0.2.7");
  expect(screen.getByLabelText("The time, or a line from a log")).toHaveProperty("value", forField(at(12), false));
  expect(marked(await everybody())).toEqual([["tablet", "Seen 2 minutes before, 3 minutes after"]]);
  expect(rowsOf(await everybody()).map(([name]) => name)).toEqual(["tablet", "nas", expect.stringContaining("phone")]);
});

test("a time without a zone can be in UTC", async () => {
  const user = userEvent.setup();
  const holders = saying({});
  renderSearch("/address/192.0.2.7", { holders });
  await user.selectOptions(await screen.findByLabelText("If it doesn't say the time zone"), "It's UTC");
  await user.type(screen.getByLabelText("The time, or a line from a log"), "2026-11-12 12:00{Enter}");
  await answer();
  expect(holders).toHaveBeenLastCalledWith("192.0.2.7", { at: new Date(Date.UTC(2026, 10, 12, 12)) }, expect.anything());
});

test.each([["yesterday", /^That isn't a time\. Write it like/], ["2999-01-01 00:00", /still to come/]])("%s isn't a time to ask about, and it says so", async (text, says) => {
  const user = userEvent.setup();
  const holders = saying({});
  renderSearch("/address/192.0.2.7", { holders });
  await user.type(await screen.findByLabelText("The time, or a line from a log"), `${text}{Enter}`);
  expect((await screen.findByRole("alert")).textContent).toMatch(says);
  expect(screen.getByLabelText("The time, or a line from a log").getAttribute("aria-invalid")).toBe("true");
  expect(holders).toHaveBeenCalledTimes(1);
});

test("what speaks against it is said: who else used it, and when nobody was looking", async () => {
  const rival = had("printer", at(12, 11), at(12, 13), { ended: "contested" });
  renderSearch(link(at(12)), { holders: saying({ holders: [{ ...tablet, seenBefore: at(12, 9), seenAfter: at(12, 14) }], others: [rival], unwatched: [{ space: lan, from: at(12, 9), to: at(12, 14), eyes: [{ id: "e", name: "eye-lab" }] }] }) });
  const { who, why } = await answer();
  expect(who).toEqual(["tablet or printer"]);
  expect(why).toEqual([
    expect.stringMatching(/^tablet: It was seen with the address 3 hours before, and again 2 hours after\./),
    expect.stringMatching(/^printer used the address too, from November 12 at 11:00.AM to 1:00.PM\.$/),
    expect.stringMatching(/^No eye was looking at this address from November 12 at 9:00.AM to 2:00.PM: eye-lab was offline, or lost what it saw\.$/),
  ]);
  expect(marked(await everybody())).toEqual([["tablet", "Seen 3 hours before, 2 hours after"], ["printer", "Used it too"]]);
});

test("after it was last seen, the next one could have been there already", async () => {
  renderSearch(link(at(17)), { holders: saying({ holders: [tablet], others: [nas], forgotten: true }) });
  const { who, why } = await answer();
  expect(who).toEqual(["Probably tablet"]);
  expect(why).toEqual([
    expect.stringMatching(/^It was last seen with the address on November 15 at 12:00.PM, 2 days before\./),
    "nas was first seen with it 3 days after.",
    "Whether an eye was looking then is only kept for three months.",
  ]);
  expect(marked(await everybody())).toEqual([["tablet", "Probably, seen 2 days before"]]);
});

test("if nobody was seen with it, nobody knows, and it says who had it before and after", async () => {
  renderSearch(link(at(9, 18)), { holders: saying({ others: [tablet, phone] }) });
  const { who, why } = await answer();
  expect(who).toEqual(["Nobody knows"]);
  expect(why).toEqual(["Nobody was seen with it then.", "tablet was first seen with it 18 hours after.", expect.stringMatching(/was last seen with it 6 hours before\.$/)]);
});

test("the same address in two networks is two answers", async () => {
  const lab = { id: "lab", name: "Lab" };
  renderSearch(link(at(12)), { holders: saying({ holders: [{ ...tablet, certain: true }, had("printer", at(1), undefined, { space: lab })] }) });
  const { who, all } = await answer();
  // Only the doubtful one takes more than its line.
  expect(who).toEqual(["Probably printer"]);
  expect(all).toMatch(/tablet had it\..*Lab.*printer/s);
  expect(rowsOf(await everybody()).slice(0, 2).map((r) => r.slice(0, 3))).toEqual([["tablet", expect.any(String), "LAN"], ["printer", expect.any(String), "Lab"]]);
});

test("an address that nobody ever had, and a link with a time that isn't one", async () => {
  renderSearch("/address/192.0.2.9?at=yesterday", { holders: () => Promise.resolve({ holders: [] }) });
  await screen.findByText("Nobody was ever seen with this address.");
  expect(document.querySelector(".held__answer")).toBeNull();
});

test("a server that says no is quoted", async () => {
  renderSearch("/address/nonsense", { holders: () => Promise.reject(new ConnectError('"nonsense" isn\'t an IP address', Code.InvalidArgument)) });
  expect((await screen.findByRole("alert")).textContent).toContain("isn't an IP address");
});

test("older ones come when they're asked for", async () => {
  const user = userEvent.setup();
  const pages = (_ip: string, which?: { cursor?: string }) => Promise.resolve(which?.cursor ? { holders: all.slice(1) } : { holders: all.slice(0, 1), next: "1" });
  renderSearch("/address/192.0.2.7", { holders: pages });
  await user.click(await screen.findByRole("button", { name: "Show who had it before that" }));
  await waitFor(async () => expect(within(await everybody()).getAllByRole("rowheader")).toHaveLength(3));
  expect(screen.queryByRole("button", { name: "Show who had it before that" })).toBeNull();
});

test("a device's page says since when it has its address, and leads to who had it before", async () => {
  const user = userEvent.setup();
  renderSearch("/device/dev_15");
  await user.click(await screen.findByRole("link", { name: /^since .*, who else had 192\.0\.2\.101$/ }));
  await screen.findByRole("heading", { level: 1, name: "192.0.2.101" });
  expect(within(await everybody()).getAllByRole("rowheader").map((th) => th.textContent)).toEqual([expect.stringMatching(/^ws-birch/), expect.stringMatching(/^old-laptop-1/), expect.stringMatching(/^old-laptop-2/)]);
});

test("a search for an address leads to the device that has it, and says why", async () => {
  const app = renderSearch(resultsFor("192.0.2.101"));
  await screen.findByText(/You searched for/);
  expect(app.location()).toBe("/device/dev_15");
  expect(document.querySelector(".device__searched")!.textContent).toMatch(/^You searched for 192\.0\.2\.101\. This device has had it since .+\. Who had it before$/);
  expect(screen.getByRole("link", { name: "Who had it before" }).getAttribute("href")).toBe("/address/192.0.2.101");
});

test("a search for an address that nobody was seen at leads to the switch that has it on an interface", async () => {
  const app = renderSearch(resultsFor("203.0.113.250"));
  await screen.findByText(/You searched for/);
  expect(app.location()).toBe("/device/dev_sw_warehouse");
  expect(document.querySelector(".device__searched")!.textContent).toBe("You searched for 203.0.113.250. This switch has it on an interface. Who had it before");
});

test("where a search for an address leads", () => {
  const found = (more: { contested?: boolean; lastKnown?: boolean }, onlyHolder: string | undefined = "a/b") =>
    leadsTo(" 192.0.2.7 ", { onlyHolder, hits: [{ id: "a/b", addresses: [{ ip: "192.0.2.9", space: lan, lastKnown: false, contested: true, matched: false }, { ip: "192.0.2.7", space: lan, lastKnown: false, contested: false, matched: true, ...more }] }] } as unknown as SearchResult)?.to;
  expect(found({})).toBe("/device/a%2Fb");
  expect(found({ lastKnown: true })).toBe("/address/192.0.2.7"); // it isn't that one's any more
  expect(found({ contested: true })).toBeUndefined();
  expect(leadsTo("192.0.2.7", { hits: [] } as unknown as SearchResult)).toBeUndefined();
  expect(leadsTo("192.0.2.7", { hits: [], onlyHolder: "x" } as unknown as SearchResult)?.to).toBe("/address/192.0.2.7"); // so long ago that it isn't among the results
  expect(leadsTo("192.0.2.7", { hits: [], onlyHolder: "x", namedBy: "a/b" } as unknown as SearchResult)).toEqual({ to: "/device/a%2Fb", named: true });
});

test("with several sites, a device that isn't on a known port says at which one it is", async () => {
  const user = userEvent.setup();
  const sites = () => [...document.querySelectorAll(".row__at")].map((x) => x.textContent!.trim()).filter((x) => x.startsWith("at "));
  renderSearch(resultsFor("hostname:bench-pi OR ip:198.51.100.219"));
  await user.click(await screen.findByRole("button", { name: "One line each" }));
  expect(sites()).toEqual(["at Office", "at Warehouse"]);
  cleanup();
  renderSearch(resultsFor("ip:198.51.100.200 OR ip:198.51.100.219"));
  await user.click(await screen.findByRole("button", { name: "One line each" }));
  await waitFor(() => expect(document.querySelectorAll(".row__at")).toHaveLength(2));
  expect(sites()).toEqual([]);
});

test("a search for an address that several use leads nowhere", async () => {
  renderSearch(resultsFor("192.0.2.52"));
  await screen.findByRole("link", { name: "bench-pi" });
  expect(screen.queryByText(/You searched for/)).toBeNull();
});

test("a search for an address that nobody has leads there too", async () => {
  renderSearch(resultsFor("192.0.2.250"));
  expect((await screen.findByRole("link", { name: "See who had 192.0.2.250 before" })).getAttribute("href")).toBe("/address/192.0.2.250");
});

test("when it was seen, in words", () => {
  const h = { ...tablet, lastSeen: at(15), to: at(20) };
  expect(seen({ ...h, seenBefore: at(12), seenAfter: at(12, 12, 4) }, at(12))).toBe("It was seen with the address in that very minute.");
  expect(seen({ ...h, seenBefore: at(15) }, at(16))).toBe("It was seen with the address 24 hours before, and never again after that.");
  expect(seen({ ...h, to: undefined, seenBefore: at(15) }, at(15, 12, 20))).toBe("It was seen with the address 20 minutes before, and not since.");
  expect(seen({ ...h, seenAfter: at(12, 12, 20) }, at(12))).toBe("It was seen with the address 20 minutes after.");
  expect(seen(h, at(12))).toMatch(/^It was seen with the address from November 10 .* on, and last on November 15 [^.]*\.$/);
  expect(span(at(3), at(3))).toMatch(/^on November 3 at 12:00.PM$/);
  expect(span(at(3), at(4))).toMatch(/^from November 3 at 12:00.PM to November 4 at 12:00.PM$/);
  expect(missed({ space: lan, to: at(3), eyes: [] })).toMatch(/^No eye was meant to look at this address before November 3/);
  expect(missed({ space: lan, from: at(3), eyes: [{ id: "a", name: "a" }, { id: "b", name: "b" }] })).toMatch(/since November 3 at 12:00.PM: a and b were offline, or lost what they saw\.$/);
});

test("the hours around it are solid where it was seen, and hollow where it wasn't", () => {
  const t = (d: Date) => d.getTime();
  expect(stretches(tablet, t(at(25)))).toEqual([{ from: t(at(10)), to: t(at(15)), seen: true }, { from: t(at(15)), to: t(at(20)), seen: false }]);
  expect(stretches({ ...nas, lastSeen: at(25), seenBefore: at(22), seenAfter: at(23) }, t(at(25)))).toEqual([
    { from: t(at(20)), to: t(at(22)), seen: true }, { from: t(at(22)), to: t(at(23)), seen: false }, { from: t(at(23)), to: t(at(25)), seen: true },
  ]);
  expect(stretches({ ...nas, lastSeen: at(25), seenBefore: at(22), seenAfter: at(22, 12, 5) }, t(at(25)))).toHaveLength(1);
  const hour = 3_600_000;
  expect([reach(t(at(12)), []), reach(t(at(12)), [at(12, 2)]), reach(t(at(12)), [undefined, at(12, 14)])]).toEqual([hour, 13 * hour, 2.6 * hour]);
});

test("if several use it now, the page names both with their dates, and none of them as the one", async () => {
  const minutes = (n: number) => new Date(Date.now() - n * 60_000);
  const [bench, spare] = [had("bench", at(20), undefined, { contested: true, lastSeen: minutes(2) }), had("spare", at(22), undefined, { contested: true, lastSeen: minutes(41) })];
  renderSearch("/address/192.0.2.7", { holders: async () => ({ holders: [bench, tablet], alsoUsing: [spare] }) });
  const rows = rowsOf(await everybody());
  expect(document.querySelector(".device__now")!.textContent).toBe("In use by more than one device");
  expect(rows.map((r) => r.slice(0, 3))).toEqual([
    ["spareUsed twice", "November 22 at 12:00 PM", "Now, seen 41 minutes ago"],
    ["benchUsed twice", "November 20 at 12:00 PM", "Now, seen 2 minutes ago"],
    ["tablet", "November 10 at 12:00 PM", "November 15 at 12:00 PM"],
  ]);
});

test("if nobody can name the other one, it says that", async () => {
  renderSearch("/address/192.0.2.7", { holders: async () => ({ holders: [had("bench", at(20), undefined, { contested: true })], alsoUsing: [] }) });
  await everybody();
  expect(document.querySelector(".device__now")!.textContent).toBe("In use by more than one device, one of them unknown");
});

test("an address that's in use in many networks says in how many, and only a few doubts at once", async () => {
  const user = userEvent.setup();
  const spaces = Array.from({ length: 9 }, (_, i) => ({ id: `s${i}`, name: `Branch ${i}` }));
  const has = spaces.map((space, i) => had(`pc-${i}`, at(1), undefined, { space, certain: i < 4, seenBefore: at(12, 11, 58), seenAfter: at(12, 12, 3) }));
  // Where nobody had it then, there's nothing to say as long as somebody had it elsewhere.
  const others = [had("gone", at(1), at(5), { space: { id: "s9", name: "Branch 9" } })];
  renderSearch(link(at(12)), { holders: async (_ip: string, which?: { at?: Date }) => (which?.at ? { holders: has, others } : { holders: [...has, ...others] }) });
  const { who } = await answer();
  expect(document.querySelector(".device__now")!.textContent).toBe("In use in 9 address spaces");
  expect(who).toEqual(["Probably pc-4", "Probably pc-5", "Probably pc-6"]);
  expect(marked(await everybody())).toHaveLength(9);
  await user.click(screen.getByRole("button", { name: "Show 2 more doubtful answers" }));
  expect((await answer()).who).toHaveLength(5);
});

test("nobody can know that nobody has it, only that nobody is known to", async () => {
  renderSearch("/address/192.0.2.7", { holders: async () => ({ holders: [tablet] }) });
  await everybody();
  expect(document.querySelector(".device__now")!.textContent).toBe("Nobody is known to have it now");
});
