import { Code, ConnectError } from "@connectrpc/connect";
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { expect, test, vi } from "vitest";
import { createSampleLeases, type DhcpGiven } from "../../../api/dhcpLeases";
import type { RangeOccupancy } from "../data/occupancy";
import type { RangeAddresses, Stretch } from "../data/rangeAddresses";
import { fakeAuth } from "../../../test/render";
import { renderSearch } from "../testing";
import { Given } from "./Given";
import { readSpan } from "./Say";
import { about, lackWords, lookedWords, span } from "./sentences";

const nobody = { id: "", name: "" };
const stretch = (more: Partial<Stretch>): Stretch => ({ first: "192.0.2.7", last: "192.0.2.7", state: "silent", who: nobody, daysLooked: 0, longestGap: 0, ...more });
const range = (more: Partial<RangeAddresses> = {}): RangeAddresses => ({
  cidr: "192.0.2.0/29", site: { id: "s", name: "Office" }, space: { id: "a", name: "LAN" }, windowDays: 30, block: "192.0.2.0/29",
  blocks: [{ cidr: "192.0.2.0/29", in_use: 1, had: 1, reserved: 0, dhcp: 0, unsure: 1, silent: 5 }],
  stretches: [
    stretch({ first: "192.0.2.0", last: "192.0.2.3", since: "2026-11-03", daysLooked: 20 }),
    stretch({ first: "192.0.2.4", last: "192.0.2.4", state: "in_use", holder: "device", who: { id: "nas", name: "nas" }, lastSeen: new Date() }),
    stretch({ first: "192.0.2.5", last: "192.0.2.5", state: "had", who: { id: "old", name: "old\u202ebackup" }, lastSeen: new Date(Date.now() - 90 * 86_400_000), mac: "00:00:5e:00:53:05" }),
    stretch({ first: "192.0.2.6", last: "192.0.2.6", state: "unsure", doubt: "listed", on: "2026-12-20" }),
    stretch({ first: "192.0.2.7", last: "192.0.2.7", since: "2026-11-03", daysLooked: 20 }),
  ],
  ...more,
});
const rows = () => within(document.querySelector<HTMLElement>(".stretches")!).getAllByRole("listitem").map((li) => li.textContent!);
const plates = () => [...document.querySelectorAll<HTMLButtonElement>(".wall button")];

test("says of every address who has it, had it, or since when nobody has answered", async () => {
  renderSearch("/range/r1", { rangeAddresses: async () => range() });
  await screen.findByRole("heading", { level: 1, name: "192.0.2.0/29" });
  expect(rows()).toHaveLength(5);
  expect(rows()[0]).toMatch(/^192\.0\.2\.0 to \.3 ?4 addresses ?No answer since November 3/);
  expect(rows()[1]).toMatch(/^192\.0\.2\.4 ?nas ?Last seen just now/);
  expect(rows()[2]).toMatch(/had it ?Last seen 3 months ago, with 00:00:5e:00:53:05/);
  expect(rows()[3]).toContain("A router still knew somebody there on December 20");
  expect(screen.getByRole("link", { name: "nas" }).getAttribute("href")).toBe("/device/nas");
  expect(plates().map((p) => p.textContent)).toEqual(["0", "1", "2", "3", "4", "5", "6", "7"]);
  expect(document.body.textContent).not.toContain("\u202e");
});

test("says looks free with since when, never bare free or available", async () => {
  renderSearch("/range/range_office");
  await screen.findByRole("heading", { level: 1 });
  const text = document.querySelector("main")!.textContent!;
  expect(text).toMatch(/Looks free since /);
  expect(text).not.toMatch(/(?<!looks )\bfree\b|available|unused/i);
});

test("says whose word it relies on, what's missing, and lets editors confirm reachability", async () => {
  const user = userEvent.setup();
  const setAllReachable = vi.fn(async () => {});
  const saidAt = new Date(Date.now() - 5 * 86_400_000);
  renderSearch("/range/r1", {
    rangeAddresses: async () =>
      range({
        dhcpPart: { spans: [], by: { id: "u1", name: "kim" }, at: saidAt },
        routed: true,
        allReachable: { by: { id: "u2", name: "sam" }, at: saidAt },
        reliedOnReach: true,
        lacks: ["too_few_days", "dhcp_outdated"],
        daysLeft: 7,
        stretches: [
          stretch({ first: "192.0.2.0", last: "192.0.2.0", since: "2026-11-03", daysLooked: 30, noHost: true }),
          stretch({ first: "192.0.2.1", last: "192.0.2.3", since: "2026-11-03", daysLooked: 30, looksFree: true, freeSince: "2026-11-10" }),
        ],
      }),
    setAllReachable,
  });
  await screen.findByRole("heading", { level: 1 });
  const text = document.querySelector("main")!.textContent!;
  expect((await screen.findByText("There's no DHCP here.")).title).toBe("kim said so 5 days ago");
  expect(screen.getByText("All devices here can reach each other.").title).toBe("sam said so 5 days ago");
  expect(text).toContain("Nothing here looks free yet. 7 more days still have to count. What was said about DHCP is too old.");
  expect(row(/^192\.0\.2\.0/).textContent).toContain("No host can have it");
  expect(within(row(/^192\.0\.2\.0/)).queryByRole("button", { name: /^Reserve/ })).toBeNull();
  expect(row(/^192\.0\.2\.1/).textContent).toContain("Looks free since November 10");
  // Even on a mixed range (routed=true), an existing allReachable word keeps the button visible so it can be taken back.
  expect(screen.getByRole("button", { name: "All devices reach each other" })).toBeTruthy();
});

test("which addresses are listed is in the page's address, so that a reload keeps it", async () => {
  const user = userEvent.setup();
  const { location } = renderSearch("/range/range_office?only=reserved");
  const reserved = await screen.findByRole("button", { name: /^Reserved \d/ });
  expect(reserved.getAttribute("aria-pressed")).toBe("true");
  const lines = () => [...document.querySelectorAll(".stretches > li")].map((li) => li.textContent);
  expect(lines().length).toBeGreaterThan(0);
  for (const line of lines()) expect(line).toContain("Reserved for");
  await user.click(screen.getByRole("button", { name: /^In use \d/ }));
  await waitFor(() => expect(location()).toBe("/range/range_office?only=in_use"));
  await user.click(screen.getByRole("button", { name: /^In use \d/ }));
  await waitFor(() => expect(location()).toBe("/range/range_office"));
});

test("mixed ranges show the reachability button when a word exists or reachability is lacking, purely routed ranges hide it", async () => {
  const user = userEvent.setup();
  const setAllReachable = vi.fn(async () => {});
  const saidAt = new Date(Date.now() - 3 * 86_400_000);
  // Mixed range with an existing word: editor can take it back.
  renderSearch("/range/r1", {
    rangeAddresses: async () => range({ routed: true, allReachable: { by: { id: "u1", name: "sam" }, at: saidAt } }),
    setAllReachable,
  });
  await user.click(await screen.findByRole("button", { name: "All devices reach each other" }));
  await user.click(screen.getByLabelText("Take that back"));
  await user.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(setAllReachable).toHaveBeenCalledWith("r1", false));

  // Mixed range lacking nobody_says_reach: editor can confirm it.
  cleanup();
  renderSearch("/range/r1", {
    rangeAddresses: async () => range({ routed: true, lacks: ["nobody_says_reach"] }),
    setAllReachable,
  });
  expect(await screen.findByRole("button", { name: "All devices reach each other" })).toBeTruthy();

  // Purely routed range with only too_few_days and no existing word: button stays hidden.
  cleanup();
  renderSearch("/range/r1", {
    rangeAddresses: async () => range({ routed: true, lacks: ["too_few_days"], daysLeft: 10 }),
    setAllReachable,
  });
  await screen.findByRole("heading", { level: 1 });
  expect(screen.queryByRole("button", { name: "All devices reach each other" })).toBeNull();
});

test("editors can confirm or take back that all devices reach each other on attached ranges", async () => {
  const user = userEvent.setup();
  const setAllReachable = vi.fn(async () => {});
  renderSearch("/range/r1", {
    rangeAddresses: async () => range({ lacks: ["nobody_says_reach"], routed: false }),
    setAllReachable,
  });
  await user.click(await screen.findByRole("button", { name: "All devices reach each other" }));
  await user.click(screen.getByRole("button", { name: "Confirm" }));
  await waitFor(() => expect(setAllReachable).toHaveBeenCalledWith("r1", true));
});

test("shows the reachability button when a router has only just begun reporting reachability", async () => {
  const user = userEvent.setup();
  const setAllReachable = vi.fn(async () => {});
  renderSearch("/range/r1", {
    rangeAddresses: async () => range({ lacks: ["too_few_days"], daysLeft: 20, routed: false }),
    setAllReachable,
  });
  await user.click(await screen.findByRole("button", { name: "All devices reach each other" }));
  await user.click(screen.getByRole("button", { name: "Confirm" }));
  await waitFor(() => expect(setAllReachable).toHaveBeenCalledWith("r1", true));
});

test("editors can take back allReachable when already set, viewers cannot", async () => {
  const user = userEvent.setup();
  const setAllReachable = vi.fn(async () => {});
  const saidAt = new Date(Date.now() - 2 * 86_400_000);
  renderSearch("/range/r1", {
    rangeAddresses: async () => range({ allReachable: { by: { id: "u1", name: "sam" }, at: saidAt }, routed: false }),
    setAllReachable,
  });
  await user.click(await screen.findByRole("button", { name: "All devices reach each other" }));
  await user.click(screen.getByLabelText("Take that back"));
  await user.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(setAllReachable).toHaveBeenCalledWith("r1", false));
});

test("lackWords covers every lack plainly", () => {
  expect(lackWords("too_few_days", 1)).toBe("1 more day still has to count");
  expect(lackWords("too_few_days", 12)).toBe("12 more days still have to count");
  expect(lackWords("router_unread")).toContain("router");
  expect(lackWords("kept_apart")).toContain("can't reach the eye");
});

test("the key lists one kind of address, and everything again", async () => {
  const user = userEvent.setup();
  renderSearch("/range/r1", { rangeAddresses: async () => range() });
  await user.click(await screen.findByRole("button", { name: "Had by somebody 1" }));
  expect(rows()).toHaveLength(1);
  expect(plates().filter((p) => p.className.includes("address--other"))).toHaveLength(7);
  await user.click(screen.getByRole("button", { name: "Had by somebody 1" }));
  expect(rows()).toHaveLength(5);
});

test("No answer emphasizes silent addresses and the others can still be opened", async () => {
  const scrolled = vi.fn();
  Element.prototype.scrollIntoView = scrolled;
  const user = userEvent.setup();
  renderSearch("/range/r1", { rangeAddresses: async () => range() });
  await user.click(await screen.findByRole("button", { name: "No answer 5" }));
  expect(document.querySelectorAll(".wall--filtered .address--silent:not(.address--other)")).toHaveLength(5);
  const occupied = document.querySelector<HTMLButtonElement>(".wall .address--in_use.address--other")!;
  await user.click(occupied);
  await waitFor(() => expect(scrolled).toHaveBeenCalled());
  expect(document.querySelector(".wall--filtered")).toBeNull();
  expect(rows()).toHaveLength(5);
});

test("a plate leads to its line, also if that isn't listed just now", async () => {
  const user = userEvent.setup();
  const scrolled = vi.fn();
  Element.prototype.scrollIntoView = scrolled;
  renderSearch("/range/r1", { rangeAddresses: async () => range() });
  await user.click(await screen.findByRole("button", { name: "In use 1" }));
  await user.click(plates()[2]!);
  expect(rows()).toHaveLength(5);
  expect(document.querySelector(".stretch--at")!.textContent).toContain("192.0.2.0 to .3");
  await waitFor(() => expect(scrolled).toHaveBeenCalled());
});

test("a larger range comes 256 addresses at a time", async () => {
  const user = userEvent.setup();
  const blocks = ["10.1.0.0/24", "10.1.1.0/24"].map((cidr, i) => ({ cidr, in_use: i, had: 0, reserved: 0, dhcp: 0, unsure: 0, silent: 256 - i }));
  const rangeAddresses = vi.fn(async (_id: string, block = "10.1.0.0/24") => range({ cidr: "10.1.0.0/23", blocks, block, stretches: [stretch({ first: block.replace("0/24", "0"), last: block.replace("0/24", "255") })] }));
  const app = renderSearch("/range/wide", { rangeAddresses });
  await user.selectOptions(await screen.findByLabelText("Which 256 addresses"), "10.1.1.0/24");
  await waitFor(() => expect(rows()[0]).toContain("10.1.1.0 to .255"));
  expect(rangeAddresses).toHaveBeenLastCalledWith("wide", "10.1.1.0/24", expect.anything());
  expect(app.location()).toContain("part=10.1.1.0%2F24"); // so it can be passed on
});

test("what can't be listed says why", async () => {
  renderSearch("/range/huge", { rangeAddresses: () => Promise.reject(new ConnectError("10.0.0.0/8 is too large to list its addresses; that works up to a /16", Code.InvalidArgument)) });
  expect((await screen.findByRole("alert")).textContent).toContain("too large to list its addresses");
});

test("the file has all of it", async () => {
  renderSearch("/range/r1", { rangeAddresses: async () => range(), rangeFile: (id) => `/files/${id}` });
  expect((await screen.findByRole("link", { name: "Download as CSV" })).getAttribute("href")).toBe("/files/r1");
});

const now = new Date("2026-12-23T12:00:00Z");
test.each([
  [{ since: "2026-12-23", daysLooked: 1, longestGap: 0 }, "Looked at on one day so far"],
  [{ since: "2026-12-14", daysLooked: 10, longestGap: 0 }, "Looked at on all 10 days"],
  // Nobody has to have looked yet today.
  [{ since: "2026-12-13", daysLooked: 10, longestGap: 0 }, "Looked at on all 10 days"],
  [{ since: "2026-12-04", daysLooked: 12, longestGap: 7 }, "Looked at on 12 of 19 days"],
  [{ since: "2026-12-04", daysLooked: 18, longestGap: 1 }, "Looked at on 18 of 19 days"],
])("%o is said as %s", (looked, want) => expect(lookedWords(looked, now)).toBe(want));

test.each<[Partial<Stretch>, string]>([
  [{ state: "in_use", holder: "eye", who: { id: "", name: "east" } }, "The eye east"],
  [{ state: "in_use", holder: "router", who: { id: "", name: "core-1" } }, "The router core-1"],
  [{ state: "in_use", holder: "virtual_gateway" }, "A gateway that several routers share"],
  [{ state: "in_use", holder: "somebody", on: "2026-12-20" }, "Somebody answered on December 20, and nobody knows who"],
  [{ state: "in_use", holder: "device", who: { id: "nb", name: "nb-1" }, lastSeen: new Date(), remembered: new Date(2025, 10, 21, 14, 18) }, "nb-1Nobody has seen the device itself since November 21, 2025"],
  [{ state: "unsure", doubt: "entered", mac: "00:00:5e:00:53:09" }, "Somebody has entered it in a router by handFor 00:00:5e:00:53:09"],
  [{ state: "unsure", doubt: "leased", on: "2026-12-20" }, "Somebody got it from DHCP, or wanted it on December 20Nobody answered"],
  [{ state: "unsure", doubt: "asked_for", on: "2026-12-20", who: { id: "nb", name: "nb-1" } }, "nb-1 still asked for it on December 20Nobody answered"],
  [{ state: "unsure", doubt: "spoken_for" }, "Something answers there that answers for others as well"],
  [{ state: "unsure", doubt: "left_out" }, "It's excluded"],
  [{ state: "unsure", doubt: "not_looked_at" }, "Nobody has looked there yet"],
  [{ state: "unsure", doubt: "not_looked_at", on: "2026-12-20" }, "Nobody has looked since December 20"],
])("%o is said as %s", (more, want) => {
  const { said, more: besides } = about(stretch(more));
  const { container } = render(<MemoryRouter>{said}{besides}</MemoryRouter>);
  expect(container.textContent).toBe(want);
});

test("one address has no count", () => {
  expect(span({ first: "192.0.2.7", last: "192.0.2.7" })).toEqual({ from: "192.0.2.7" });
  expect(span({ first: "192.0.2.7", last: "192.0.2.8" })).toEqual({ from: "192.0.2.7 to .8", count: "2 addresses" });
});

const row = (text: string | RegExp) => within(document.querySelector<HTMLElement>(".stretches")!).getAllByRole("listitem").find((li) => li.textContent!.match(text))!;

test("addresses can be reserved, and DNS is asked before that", async () => {
  const user = userEvent.setup();
  renderSearch("/range/range_office");
  await user.click(await screen.findByRole("button", { name: "Reserve addresses" }));
  await user.type(screen.getByLabelText("Address"), "192.0.2.40");
  await user.tab();
  expect((await screen.findByText(/DNS has a name for it/)).closest("p")!.textContent).toContain("192.0.2.40 is old-files.office.example.com.");
  await user.type(screen.getByLabelText("What it's for"), "Label printer");
  await user.click(screen.getByRole("button", { name: "Reserve" }));
  await screen.findByText("Reserved 192.0.2.40.");
  await waitFor(() => expect(row(/^192\.0\.2\.40/).textContent).toContain("Reserved for Label printer"));
});

test("DNS is only asked about one whole address, and it's left out if there's nobody to ask", async () => {
  const user = userEvent.setup();
  const dnsNames = vi.fn(async () => ({ names: [], unanswered: false, nobodyToAsk: true }));
  renderSearch("/range/range_office", { dnsNames });
  await user.click(await screen.findByRole("button", { name: "Reserve addresses" }));
  await user.type(screen.getByLabelText("Address"), "192.0.2.4");
  expect(dnsNames).not.toHaveBeenCalled(); // it could go on
  await user.type(screen.getByLabelText("Address"), "5");
  await user.type(screen.getByLabelText("Up to"), "192.0.2.47");
  await user.tab();
  expect(dnsNames.mock.calls).toEqual([["range_office", "192.0.2.45", expect.anything()]]);
  await user.clear(screen.getByLabelText("Address"));
  await user.type(screen.getByLabelText("Address"), "192.0.2.46");
  await user.tab();
  expect(dnsNames).toHaveBeenCalledTimes(1); // several are meant by now
  expect(screen.queryByText(/DNS (has|didn't)/)).toBeNull();
});

test("one that's reserved or in use says so, and the form stays", async () => {
  const user = userEvent.setup();
  renderSearch("/range/range_office");
  await user.click(await screen.findByRole("button", { name: "Reserve addresses" }));
  await user.type(screen.getByLabelText("Address"), "192.0.2.42");
  await user.type(screen.getByLabelText("What it's for"), "x");
  await user.click(screen.getByRole("button", { name: "Reserve" }));
  expect((await screen.findByRole("alert")).textContent).toContain("is reserved already, for Second file server and its backup, by sam");
  await user.clear(screen.getByLabelText("Address"));
  await user.type(screen.getByLabelText("Address"), "192.0.2.10");
  await user.click(screen.getByRole("button", { name: "Reserve" }));
  await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("192.0.2.10 is in use"));
});

test("a line can be reserved from there, and a reservation canceled", async () => {
  const user = userEvent.setup();
  renderSearch("/range/range_office");
  await screen.findByRole("heading", { level: 1 });
  await user.click(within(row("Second file server")).getByRole("button", { name: /^Cancel the reservation/ }));
  await screen.findByText("Canceled the reservation of 192.0.2.41 to 192.0.2.44.");
  await waitFor(() => expect(row("Second file server")).toBeUndefined());
  const quiet = row(/^192\.0\.2\.5 to/);
  await user.click(within(quiet).getByRole("button", { name: /^Reserve/ }));
  // Only one of them: nobody means all of a stretch.
  expect(within(quiet).getByLabelText<HTMLInputElement>("Address").value).toBe("192.0.2.5");
  expect(within(quiet).getByLabelText<HTMLInputElement>("Up to").value).toBe("");
});

test("an address can be let go of, if whoever had it doesn't need it any more", async () => {
  const user = userEvent.setup();
  const letGo = vi.fn(async () => {});
  renderSearch("/range/r1", { rangeAddresses: async () => range(), letGo });
  await screen.findByRole("heading", { level: 1 });
  await user.click(within(row("had it")).getByRole("button", { name: /^No longer needed/ }));
  await waitFor(() => expect(letGo).toHaveBeenCalledWith("r1", "192.0.2.5"));
  expect(within(row("nas")).queryByRole("button")).toBeNull();
});

test("what DHCP gives out can be said, a part in each line", async () => {
  const user = userEvent.setup();
  const setDhcpPart = vi.fn(async () => {});
  const heard = { first: "192.0.2.2", last: "192.0.2.6" };
  renderSearch("/range/r1", { rangeAddresses: async () => range({ dhcpHeard: heard }), setDhcpPart });
  expect(await screen.findByText(/^Nobody has said which addresses DHCP gives out\. It was heard giving out some from 192\.0\.2\.2 to 192\.0\.2\.6/)).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "What DHCP gives out" }));
  await user.type(screen.getByLabelText("Which ones"), "all of them");
  await user.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(document.body.textContent).toContain("\"all of them\" isn't one."));
  expect(setDhcpPart).not.toHaveBeenCalled();
  await user.clear(screen.getByLabelText("Which ones"));
  await user.type(screen.getByLabelText("Which ones"), "192.0.2.2 to 192.0.2.4\n192.0.2.6");
  await user.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(setDhcpPart).toHaveBeenCalledWith("r1", [{ first: "192.0.2.2", last: "192.0.2.4" }, { first: "192.0.2.6", last: "192.0.2.6" }], undefined));
  await user.click(await screen.findByRole("button", { name: "What DHCP gives out" }));
  await user.click(screen.getByLabelText("There's none here"));
  await user.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(setDhcpPart).toHaveBeenLastCalledWith("r1", [], undefined));
});

test("what DHCP gives out stays while somebody writes it, even if the range is gone", async () => {
  const user = userEvent.setup();
  let gone = false;
  const rangeAddresses = async () => {
    if (gone) throw new ConnectError("there's no such range", Code.NotFound);
    return range();
  };
  renderSearch("/range/r1", { rangeAddresses, setDhcpPart: async () => { throw new ConnectError("there's no such range", Code.NotFound); } });
  await user.click(await screen.findByRole("button", { name: "What DHCP gives out" }));
  await user.type(screen.getByLabelText("Which ones"), "192.0.2.2 to 192.0.2.4");
  gone = true;
  vi.useFakeTimers({ toFake: ["Date"], now: Date.now() + 60_000 }); // what the page has is old by now
  try {
    act(() => void window.dispatchEvent(new Event("visibilitychange")));
    await screen.findByText(/^This is gone now/);
    expect(screen.getByLabelText<HTMLTextAreaElement>("Which ones").value).toBe("192.0.2.2 to 192.0.2.4");
  } finally {
    vi.useRealTimers();
  }
});

test("viewers only look", async () => {
  renderSearch("/range/range_office", {}, fakeAuth({ signedIn: { username: "kit", role: "viewer" } }));
  await screen.findByRole("heading", { level: 1 });
  expect(screen.queryByRole("button", { name: /^Reserve( |$)|Cancel the reservation|No longer needed|What DHCP gives out|All devices reach each other/ })).toBeNull();
  expect(row("Second file server").textContent).toContain("By sam");
});

test("an address that's reserved and in use says both", async () => {
  const kept = { id: "k", first: "192.0.2.4", last: "192.0.2.4", purpose: "Rack 4", by: { id: "u", name: "kim" }, at: new Date() };
  const one = range();
  renderSearch("/range/r1", { rangeAddresses: async () => ({ ...one, stretches: one.stretches.map((s) => (s.state === "in_use" ? { ...s, reservation: kept } : s)) }) });
  await screen.findByRole("heading", { level: 1 });
  expect(row("nas").textContent).toContain("Reserved for Rack 4 by kim");
});

test.each([
  ["192.0.2.100 to 192.0.2.199", { first: "192.0.2.100", last: "192.0.2.199" }],
  ["192.0.2.100-192.0.2.199", { first: "192.0.2.100", last: "192.0.2.199" }],
  ["192.0.2.100 - 199", { first: "192.0.2.100", last: "192.0.2.199" }],
  ["192.0.2.100 to .199", { first: "192.0.2.100", last: "192.0.2.199" }],
  [" 192.0.2.7 ", { first: "192.0.2.7", last: "192.0.2.7" }],
  ["192.0.2.0/24", undefined],
  ["192.0.2.1 to 192.0.2.5 to 192.0.2.9", undefined],
  ["the top half", undefined],
])("%s is read as %o", (line, want) => expect(readSpan(line)).toEqual(want));

const eye = { id: "e", name: "eye-lab" };
const occupied = (more: Partial<RangeOccupancy> = {}): RangeOccupancy => ({ id: "r1", cidr: "192.0.2.0/29", site: { id: "s", name: "Office" }, space: { id: "a", name: "LAN" }, inUse: 2, isNew: 0, wrong: 0, gone: 0, parts: [], partPrefix: 32, marks: [], ...more });
const held = (host: number, name: string, days: number) => stretch({ first: `192.0.2.${host}`, last: `192.0.2.${host}`, state: "in_use", holder: "device", who: { id: name, name }, lastSeen: new Date(Date.now() - days * 86_400_000) });
const with_ = (more: Partial<RangeOccupancy>, stretches = [held(4, "nas", 0), held(5, "laptop", 20)]) =>
  renderSearch("/range/r1", { rangeAddresses: async () => range({ stretches }), occupancy: async () => ({ ranges: [occupied(more)], more: 0, offline: [], unwatched: [] }) });

test("only what was seen lately is solid, however long the server calls an address in use", async () => {
  with_({});
  await screen.findByRole("button", { name: "In use 1" });
  expect(screen.getByRole("button", { name: "Not seen lately 1" })).toBeTruthy();
  expect(plates().map((p) => p.className)).toEqual(["address address--in_use", "address address--away"]);
});

test("a device that only a router still has isn't there, whatever the router said last", async () => {
  with_({}, [held(4, "nas", 0), { ...held(5, "laptop", 0), remembered: new Date(Date.now() - 4 * 3_600_000) }]);
  await screen.findByRole("button", { name: "In use 1" });
  expect(plates().map((p) => p.className)).toEqual(["address address--in_use", "address address--away"]);
});

test("if nobody is looking there, it says since when and why, and nothing is solid", async () => {
  with_({ notWatched: { since: new Date(Date.now() - 600_000), watchers: [{ who: eye, offline: true }] } });
  expect((await screen.findByText(/^Nobody has looked since/)).closest("p")!.textContent).toMatch(/^Nobody has looked since .*, because eye-lab is offline\.$/);
  expect(document.querySelector(".address--in_use:not(.wall__key i)")).toBeNull();
});

test("what's red on the first page is red here, with why, and it says if that isn't all", async () => {
  const mark = { part: 4, ip: "192.0.2.4", device: { id: "nas", name: "nas" }, wrong: true, isNew: false };
  with_({ wrong: 1, marks: [mark] });
  expect(await screen.findByText("Something's wrong")).toBeTruthy();
  expect(plates()[0]!.className).toContain("address--bad");
  expect(screen.queryByText(/more that's new or wrong/)).toBeNull();
  cleanup();
  with_({ wrong: 30, marks: [mark] });
  expect(await screen.findByText("There's more that's new or wrong than what's red here.")).toBeTruthy();
});

test("a server's own list says what DHCP gives out if nobody has, and who else does", async () => {
  const listed = { spans: [{ first: "192.0.2.4", last: "192.0.2.5" }], servers: ["DHCP East", "DHCP West"], others: [] };
  const by = { id: "u", name: "kim" };
  const context = async (more: Partial<RangeAddresses>) => {
    cleanup();
    renderSearch("/range/r1", { rangeAddresses: async () => range({ dhcpPart: undefined, dhcpHeard: { first: "192.0.2.5", last: "192.0.2.5" }, ...more }) });
    await screen.findByRole("heading", { level: 1 });
    if (!more.dhcpListed || more.dhcpListed.servers.length > 0) await screen.findByText(/^DHCP gives out/);
    return [...document.querySelectorAll(".range__context p")].map((p) => p.textContent);
  };
  expect(await context({ dhcpListed: listed })).toEqual(["DHCP gives out 192.0.2.4 to 192.0.2.5."]);
  expect(screen.getByText("DHCP gives out 192.0.2.4 to 192.0.2.5.").title).toBe("DHCP East and DHCP West say so");
  // It's also there if somebody's word doesn't count any more, and then that one isn't.
  expect(await context({ dhcpPart: { spans: [], by, at: new Date() }, dhcpListed: { ...listed, servers: ["DHCP East"] } })).toEqual(["DHCP gives out 192.0.2.4 to 192.0.2.5."]);
  expect(screen.getByText("DHCP gives out 192.0.2.4 to 192.0.2.5.").title).toBe("DHCP East says so");
  expect((await context({ dhcpListed: { ...listed, others: ["192.0.2.9"] }, lacks: ["dhcp_other"] }))[1]).toBe("Nothing here looks free yet. 192.0.2.9 gives out addresses here too.");
  expect((await context({ dhcpListed: { ...listed, others: ["192.0.2.9", "DHCP North"] }, lacks: ["dhcp_other"] }))[1]).toBe("Nothing here looks free yet. 192.0.2.9 and DHCP North give out addresses here too.");
  expect((await context({ dhcpListed: listed, lacks: ["dhcp_other"] }))[1]).toBe("Nothing here looks free yet. Another DHCP server gives out addresses here too.");
  const old = { dhcpListed: { spans: [], servers: [], others: ["DHCP East"] }, lacks: ["dhcp_outdated" as const] };
  expect(await context(old)).toEqual(["Nothing here looks free yet. The list of DHCP East is too old."]);
  // Nor does it say what somebody said, if that's too old as well.
  expect(await context({ ...old, dhcpPart: { spans: [{ first: "192.0.2.4", last: "192.0.2.5" }], by, at: new Date() } })).toEqual(["Nothing here looks free yet. The list of DHCP East is too old."]);
  const many = Array.from({ length: 9 }, (_, i) => ({ first: `192.0.2.${10 * i}`, last: `192.0.2.${10 * i}` }));
  expect((await context({ dhcpListed: { ...listed, spans: many } }))[0]).toBe("DHCP gives out 192.0.2.0, 192.0.2.10, 192.0.2.20, 192.0.2.30, 192.0.2.40, and 4 more parts.");
});

test("the page says once which addresses DHCP gives out", async () => {
  const lines = async (first: string, last: string, block = "198.51.100.0/24") => {
    cleanup();
    const dhcpListed = { spans: [{ first, last }], servers: ["DHCP East"], others: [] };
    renderSearch("/range/range_warehouse", { rangeAddresses: async () => range({ cidr: "198.51.100.0/24", block, dhcpPart: undefined, dhcpListed }) });
    await screen.findByRole("list", { name: "What DHCP has given out" });
    return document.querySelector(".range__context")?.textContent;
  };
  expect(await lines("198.51.100.10", "198.51.100.209")).toBeUndefined();
  expect(await lines("198.51.100.10", "198.51.100.99")).toBe("DHCP gives out 198.51.100.10 to 198.51.100.99.");
  // Only a part of a larger range is on the page.
  expect(await lines("198.51.100.10", "198.51.100.127", "198.51.100.0/25")).toBeUndefined();
  expect(await lines("198.51.100.128", "198.51.100.209", "198.51.100.128/25")).toBeUndefined();
  expect(await lines("198.51.100.128", "198.51.100.200", "198.51.100.128/25")).toBe("DHCP gives out 198.51.100.128 to 198.51.100.200.");
});

test("what DHCP gives to devices as their gateway or DNS server says so, and nobody can reserve it", async () => {
  renderSearch("/range/r1", { rangeAddresses: async () => range({ stretches: [
    stretch({ first: "192.0.2.1", last: "192.0.2.1", state: "unsure", doubt: "gateway" }),
    stretch({ first: "192.0.2.2", last: "192.0.2.3", state: "unsure", doubt: "dns_server" }),
    stretch({ first: "192.0.2.4", last: "192.0.2.4", state: "unsure", doubt: "listed", on: "2026-12-20" }),
  ] }) });
  await screen.findByRole("heading", { level: 1 });
  expect(rows()[0]).toBe("192.0.2.1Gateway, by DHCP");
  expect(rows()[1]).toBe("192.0.2.2 to .32 addressesDNS server, by DHCP");
  expect(screen.getAllByRole("button", { name: /^Reserve (?!addresses)|^Reserve$/ })).toHaveLength(1);
});

test("that nobody has said what DHCP gives out is there once, with what follows from it", async () => {
  renderSearch("/range/r1", { rangeAddresses: async () => range({ dhcpPart: undefined, lacks: ["dhcp_unknown"] }) });
  await screen.findByRole("heading", { level: 1 });
  const text = document.querySelector("main")!.textContent!;
  expect(text.match(/Nobody has said which addresses DHCP gives out/g)).toHaveLength(1);
  expect(text).toContain("Nothing here looks free yet.");
  cleanup();
  renderSearch("/range/r1", { rangeAddresses: async () => range({ dhcpPart: undefined, lacks: ["dhcp_unknown", "kept_apart"] }) });
  await screen.findByText("Nothing here looks free yet. Some devices here can't reach the eye.");
});

test("a new first block and a reservation do not discard open range forms", async () => {
  const user = userEvent.setup();
  let data = range();
  const page = renderSearch("/range/r1", { rangeAddresses: async () => data });
  await user.click(await screen.findByRole("button", { name: "What DHCP gives out" }));
  await user.type(screen.getByLabelText("Which ones"), "192.0.2.3");
  await user.click(within(row("had it")).getByRole("button", { name: /^Reserve/ }));
  await user.type(screen.getByLabelText("What it's for"), "Printer");
  data = range({ block: "192.0.2.0/28", stretches: [stretch({ first: "192.0.2.5", last: "192.0.2.5", state: "in_use" })] });
  await page.refresh();
  await screen.findByText(/^This is gone now/);
  expect(screen.getByLabelText<HTMLTextAreaElement>("Which ones").value).toBe("192.0.2.3");
  expect(screen.getByLabelText<HTMLInputElement>("What it's for").value).toBe("Printer");
  data = range({ stretches: [] });
  await page.refresh();
  expect(screen.getByLabelText<HTMLInputElement>("What it's for").value).toBe("Printer");
});

test("says which DNS servers and gateway devices are given", () => {
  const said = new Date("2026-12-24T00:00:00Z");
  const [a, b, gateway] = [{ ip: "192.0.2.10", device: "dc/1" }, { ip: "192.0.2.11" }, { ip: "192.0.2.1" }];
  const one: DhcpGiven = { network: "192.0.2.0/24", dns: [a, b], gateways: [gateway], someDiffer: false, servers: ["DHCP East"], heardFrom: [], said };
  const text = (of: DhcpGiven[]) => {
    cleanup();
    const { container } = render(<MemoryRouter><Given of={of} /></MemoryRouter>);
    return [...container.querySelectorAll("dl")].map((dl) => [...dl.children].map((e) => e.textContent).join("|"));
  };
  expect(text([])).toEqual([]);
  expect(text([one])).toEqual(["DNS|192.0.2.10, 192.0.2.11|Gateway|192.0.2.1"]);
  // Only an address that a device has leads anywhere.
  expect(screen.getAllByRole("link").map((l) => l.getAttribute("href"))).toEqual(["/device/dc%2F1"]);
  expect(text([{ ...one, dns: [], someDiffer: true }])).toEqual(["DNS|None|Gateway|192.0.2.1|Some devices get others"]);
  expect(text([one, { ...one, dns: [b], servers: ["DHCP West", "DHCP North"] }])).toEqual([
    "DNS|192.0.2.10, 192.0.2.11|Gateway|192.0.2.1|DHCP East",
    "DNS|192.0.2.11|Gateway|192.0.2.1|DHCP West and DHCP North",
  ]);
  // What an eye hasn't heard isn't none.
  expect(text([{ ...one, gateways: [], servers: [], heardFrom: ["192.0.2.1"] }])).toEqual(["DNS|192.0.2.10, 192.0.2.11|Heard on December 24"]);
});

test("what devices are given is there too if nobody says how full the network is", async () => {
  const sample = createSampleLeases();
  const given: DhcpGiven[] = [{ network: "192.0.2.0/29", dns: [{ ip: "192.0.2.4" }], gateways: [], someDiffer: false, servers: [], heardFrom: ["192.0.2.1"], said: new Date("2026-12-24T00:00:00Z") }];
  renderSearch("/range/range_lab", {}, undefined, {}, {}, {}, { ...sample, networks: async () => ({ networks: [], total: 0, given }) });
  expect((await screen.findByRole("list", { name: "What DHCP has given out" })).textContent).toBe("DHCP 192.0.2.0/29DNS192.0.2.4Heard on December 24");
});

test("says how much DHCP has given out there, and nothing where no server says so", async () => {
  renderSearch("/range/range_warehouse");
  const fill = await screen.findByRole("list", { name: "What DHCP has given out" });
  expect(fill.textContent).toMatch(/^DHCP 198\.51\.100\.10 to 198\.51\.100\.209 ?48%96 of 200 addresses taken, 6 reservedDHCP EastDNS192\.0\.2\.10Gateway198\.51\.100\.1Some devices get others90 days, up to \d+% on /);
  cleanup();
  renderSearch("/range/range_lab");
  await screen.findByRole("heading", { level: 1 });
  expect(screen.queryByRole("list", { name: "What DHCP has given out" })).toBeNull();
});
