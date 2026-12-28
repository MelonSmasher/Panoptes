import { cleanup, fireEvent, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, test, vi } from "vitest";
import { createSampleApi } from "../data/sample";
import type { Hit, SearchApi, SearchResult } from "../data/types";
import { renderSearch, resultsFor } from "../testing";
import { flagOf } from "./flag";

const sample = createSampleApi();
const found = await sample.search({ query: "hostname:tank", page: 1, pageSize: 5, facets: [] });
const [tank] = found.hits as [Hit];
const now = Date.now();

/** Results with these devices, whatever the query is. */
const only = (...hits: Partial<Hit>[]): Partial<SearchApi> => ({
  search: async (): Promise<SearchResult> => ({ ...found, devices: hits.length, hits: hits.map((h, i) => ({ ...tank, id: `d${i}`, name: `device-${i}`, ...h })) }),
});

afterEach(() => sessionStorage.clear());

test("a result has one flag at the most: what's wrong comes before what's new", () => {
  const calm: Hit = { ...tank, worstVulnerability: undefined, services: [], status: "active", isNew: false, addresses: [] };
  const fresh = { isNew: true };
  const twice = { addresses: [{ ...tank.addresses[0]!, contested: true }] };
  const open = { services: [{ ...tank.services[0]!, service: { ...tank.services[0]!.service, noLogin: true } }] };
  const exploited = { worstVulnerability: { id: "CVE-1", severity: "low" as const, exploited: true } };
  const flag = (...more: Partial<Hit>[]) => flagOf(Object.assign({}, calm, ...more));
  expect(flag()).toBeUndefined();
  expect(flag(fresh)).toEqual({ kind: "new", text: "New in 24 hours" });
  // Young, but it was there when its network was first looked at: only the server knows.
  expect(flag({ firstSeen: new Date() })).toBeUndefined();
  // Whether it's there is said next to it, and hides nothing.
  expect(flag(fresh, { status: "stale" })?.text).toBe("New in 24 hours");
  expect(flag(fresh, twice)).toEqual({ kind: "wrong", text: "Address used twice" });
  expect(flag(fresh, twice, open)).toEqual({ kind: "wrong", text: "No password" });
  expect(flag(fresh, twice, open, exploited)).toEqual({ kind: "wrong", text: "Likely affected", which: "CVE-1" });
  expect(flag({ worstVulnerability: { ...exploited.worstVulnerability, exploited: false } })).toBeUndefined();
});

describe("one line each", () => {
  test("many results start like that, and few don't", async () => {
    renderSearch(resultsFor(""));
    expect((await screen.findByRole("button", { name: "One line each" })).getAttribute("aria-pressed")).toBe("true");
    expect(screen.queryByRole("article")).toBeNull();
  });

  test("a choice holds for the next search, however many it finds", async () => {
    const user = userEvent.setup();
    renderSearch(resultsFor("port:631"));
    await user.click(await screen.findByRole("button", { name: "One line each" }));
    expect(screen.queryByRole("article")).toBeNull();
    cleanup();
    renderSearch(resultsFor("port:22"));
    await screen.findByRole("button", { name: "One line each", pressed: true });
    expect(screen.queryByRole("article")).toBeNull();
  });

  test("storage that's blocked is no reason to fail", async () => {
    const user = userEvent.setup();
    const blocked = vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => { throw new DOMException("no"); });
    renderSearch(resultsFor("port:631"));
    await user.click(await screen.findByRole("button", { name: "One line each" }));
    expect(screen.queryByRole("article")).toBeNull();
    blocked.mockRestore();
  });

  test("a line has the name, the address, the port on the switch, what's open and what's wrong", async () => {
    sessionStorage.setItem("panoptes.results-view", "lines");
    renderSearch(resultsFor("port:445"));
    const link = await screen.findByRole("link", { name: "tank" });
    const line = link.closest("li")!;
    expect(link.getAttribute("title")).toBe("tank"); // for a name that's cut off
    expect(line.textContent).toMatch(/^tankStorage192\.0\.2\.10sw-office Gi1\/0\/2(at Office)?445/);
    // The one that was searched for comes first, and says so.
    expect(within(line).getByRole("link", { name: "445, which matched" }).textContent).toBe("445");
    expect(within(line).getByRole("link", { name: "80, likely affected by a vulnerability that's exploited elsewhere" }).className).toContain("plate--bad");
    expect(within(line).getByRole("link", { name: /^Likely affected/ }).getAttribute("href")).toBe("/device/dev_02/vulnerabilities#CVE-2999-10001");
  });

  test("ports that there's no room for are counted, and lead to the device's services", async () => {
    sessionStorage.setItem("panoptes.results-view", "lines");
    const open = Array.from({ length: 60 }, (_, i) => ({ port: 1000 + i, transport: "tcp" }));
    renderSearch(resultsFor("x"), only({ open, services: [], worstVulnerability: undefined, moreOpen: 3 }));
    const line = (await screen.findByRole("link", { name: "device-0" })).closest("li")!;
    const plates = within(line).getAllByRole("link").filter((a) => /^\d+$/.test(a.textContent!));
    const more = within(line).getByRole("link", { name: `+${63 - plates.length}` });
    expect(more.getAttribute("href")).toBe("/device/d0/services");
    expect(plates.length).toBeLessThanOrEqual(8);
  });
});

describe("in one line", () => {
  test("a device says what it is in short, with all of it in the symbol's title", async () => {
    sessionStorage.setItem("panoptes.results-view", "lines");
    const own = (value: string) => ({ value, several: [], probably: false });
    renderSearch(resultsFor("x"), only({ type: "switch", facts: { maker: own("Tamarind"), model: own("T-48P") } }, { type: "webcam", facts: { model: own("a-model-that-is-much-too-long-for-a-phone") } }, { type: undefined, facts: {} }));
    const [known, long, unknown] = await screen.findAllByRole("listitem").then((all) => all.filter((li) => li.classList.contains("row")));
    expect(within(known!).getByRole("img", { name: "Tamarind T-48P, switch" })).toBeTruthy();
    expect(known!.querySelector(".row__what")!.textContent).toBe("T-48P");
    expect(known!.className).toBe("row row--told");
    expect(long!.className).toBe("row");
    expect(unknown!.querySelector(".symbol")).toBeNull();
    expect(unknown!.querySelector(".row__what")!.childNodes).toHaveLength(0); // or the address has less room
  });

  test("a logo stands before the words, and never in place of the symbol", async () => {
    sessionStorage.setItem("panoptes.results-view", "lines");
    const facts = { maker: { value: "Example", several: [], probably: false } };
    renderSearch(resultsFor("x"), only({ type: "switch", facts: { ...facts, logo: "/api/v1/logos/example" } }, { type: "switch", facts }));
    const [one, other] = await screen.findAllByRole("img", { name: "Example switch" }).then((all) => all.map((x) => x.closest("li")!));
    const logo = one!.querySelector(".row__what img")!;
    expect(logo.getAttribute("src")).toBe("/api/v1/logos/example");
    expect(logo.getAttribute("alt")).toBe(""); // the words say it
    expect(one!.querySelector(".symbol path")).toBeTruthy();
    expect(other!.querySelector("img")).toBeNull();
    fireEvent.error(logo);
    expect(one!.querySelector("img")).toBeNull();
    expect(one!.querySelector(".row__what")!.textContent).toBe("Example switch");
  });

  test("one that's behind an access point says so, and not that it's in the switch", async () => {
    sessionStorage.setItem("panoptes.results-view", "lines");
    const [place] = tank.locations;
    renderSearch(resultsFor("x"), only({ locations: [{ ...place!, behind: { device: { id: "ap", name: "ap-hall" }, silent: true } }] }));
    const line = (await screen.findByRole("link", { name: "ap-hall" })).closest("li")!;
    expect(line.querySelector(".row__at")!.textContent).toBe("via ap-hall");
    expect(line.querySelector(".row__at")!.getAttribute("title")).toBe("Behind ap-hall, on sw-office Gi1/0/2");
    expect(within(line).getByRole("link", { name: "ap-hall" }).getAttribute("href")).toBe("/device/ap");
    expect(line.querySelector(".row__face")!.childNodes).toHaveLength(0);
    expect(line.textContent).not.toContain("Gi1/0/2");
    cleanup();
    renderSearch(resultsFor("x"), only({ locations: [{ ...place!, behind: { device: { id: "ap", name: "ap-hall" }, silent: true, others: [{ id: "b", name: "ap-yard" }] } }] }));
    expect((await screen.findByRole("link", { name: "ap-hall" })).closest(".row__at")!.textContent).toBe("via ap-hall or 1 other");
  });

  test("one that's only somewhere behind a port says so", async () => {
    const [place] = tank.locations;
    const show = () => renderSearch(resultsFor("x"), only({ locations: [{ ...place!, somewhereBehind: true }] }));
    sessionStorage.setItem("panoptes.results-view", "lines");
    show();
    const at = (await screen.findByRole("link", { name: "sw-office" })).closest(".row__at")!;
    expect(at.textContent).toBe("behind sw-office Gi1/0/2");
    expect(at.getAttribute("title")).toBe("Somewhere behind sw-office Gi1/0/2, and not plugged in there");
    expect(at.closest("li")!.querySelector(".row__face")!.childNodes).toHaveLength(0);
    cleanup();
    sessionStorage.setItem("panoptes.results-view", "cards");
    show();
    expect((await screen.findByRole("link", { name: "sw-office" })).closest(".result__plug")!.textContent).toContain("Somewhere behind sw-office Gi1/0/2");
  });

  test("the end of a MAC address behind a name stands apart, so that it's never cut off", async () => {
    sessionStorage.setItem("panoptes.results-view", "lines");
    renderSearch(resultsFor("x"), only({ name: "iPhone \u00b791:3f:a2" }, { name: "iPhone \u00b791:3f:a2 (Guests)" }, { name: "\u00b791:3f:a2" }));
    const [one, space, bare] = await screen.findAllByRole("link", { name: /91:3f:a2/ });
    expect(one!.textContent).toBe("iPhone \u00b791:3f:a2");
    expect(one!.querySelector(".name-in-line__end")!.textContent).toBe(" \u00b791:3f:a2");
    expect(space!.textContent).toBe("iPhone \u00b791:3f:a2 (Guests)");
    expect(bare!.querySelector(".name-in-line")).toBeNull();
  });
});

describe("in full", () => {
  test("says where it's plugged in, what it is and how it's tagged", async () => {
    renderSearch(resultsFor("hostname:tank"));
    const card = await screen.findByRole("article");
    expect(card.textContent).toContain("sw-office Gi1/0/2, VLAN 10");
    expect(card.textContent).toContain("storage, MAC registered to Tamarind Storage, Office");
    expect(within(card).getByRole("list", { name: "Tags" }).textContent).toBe("storagecritical");
    expect(within(card).getByRole("link", { name: "sw-office" }).getAttribute("href")).toContain("switch%3Adev_sw_office");
  });

  test("says what a device says itself before who its MAC is registered to", async () => {
    const own = (value: string, more = {}) => ({ value, several: [], probably: false, ...more });
    const system = { ...own("Edge"), key: "edge", version: "", product: true };
    renderSearch(resultsFor("x"), only(
      { facts: { maker: own("Tamarind"), model: own("T-48P"), system }, type: "switch" },
      { facts: { maker: own("Example", { probably: true }), model: own("", { several: ["A-1", "B-2"] }), system: { ...system, value: "NorthOS", version: "7", product: false } }, type: undefined },
    ));
    const [known, mixed] = await screen.findAllByRole("article");
    expect(known!.querySelector(".result__what")!.textContent).toBe("Tamarind T-48P, Edge switch, Office");
    expect(within(known!).getByRole("link", { name: "Tamarind" }).getAttribute("href")).toContain("vendor%3A%22Tamarind+Storage%22");
    expect(mixed!.querySelector(".result__what")!.textContent).toBe("A-1, B-2, NorthOS 7, probably by Example, MAC registered to Tamarind Storage, Office");
  });

  test("each thing that's only probable says so, whatever is certain next to it", async () => {
    const own = (value: string, probably = false) => ({ value, several: [], probably });
    const system = { ...own("Edge", true), key: "edge", version: "", product: true };
    renderSearch(resultsFor("x"), only(
      { facts: { maker: own("Tamarind"), model: own("T-48P", true), system }, type: "switch" },
      { facts: { maker: own("Tamarind", true), model: own("T-48P") }, type: "switch", vendors: [], probableVendors: [] },
    ));
    const [guessed, sure] = await screen.findAllByRole("article");
    expect(guessed!.querySelector(".result__what")!.textContent).toBe("Tamarind, probably T-48P, switch, probably Edge, Office");
    expect(sure!.querySelector(".result__what")!.textContent).toBe("T-48P, switch, probably by Tamarind, Office");
  });

  test("says what it's behind, and that one isn't yours instead of where it is", async () => {
    const [place] = tank.locations;
    renderSearch(resultsFor("x"), only({ locations: [{ ...place!, behind: { device: { id: "ap", name: "ap-hall" }, silent: true } }] }, { notOurs: true, locations: [], type: undefined }, { notOurs: true, vendors: [], probableVendors: [], type: undefined }));
    const [phone, provider, unknown] = await screen.findAllByRole("article");
    expect(phone!.textContent).toContain("Behind ap-hall, on sw-office Gi1/0/2, VLAN 10");
    expect(within(phone!).getByRole("link", { name: "ap-hall" }).getAttribute("href")).toBe("/device/ap");
    expect(provider!.textContent).toContain("MAC registered to Tamarind Storage, probably not yours");
    expect(provider!.textContent).not.toContain("Office");
    expect(unknown!.textContent).toContain("probably not yours");
  });

  test("a maker that's only probable is told apart from one that's certain", async () => {
    renderSearch(resultsFor("hostname:ap-lab"));
    const card = await screen.findByRole("article");
    expect(card.textContent).toContain("access point, probably by Northgate Networks, Lab");
    expect(card.textContent).not.toContain("randomized");
    expect(within(card).getByRole("link", { name: "Northgate Networks" }).getAttribute("href")).toContain("vendor.probably");
  });

  test("a search for makers that are certain leaves out the probable ones", async () => {
    const found = async (query: string) => (await createSampleApi().search({ query, page: 1, pageSize: 5, facets: [] })).devices;
    expect(await found("vendor.probably:northgate")).toBe(1);
    expect(await found("vendor:northgate hostname:ap-lab")).toBe(0);
    expect(await found("all:northgate hostname:ap-lab")).toBe(1);
  });

  test("a device that isn't there says so, however much is wrong with it", async () => {
    const gone = { status: "stale" as const, lastSeen: new Date(now - 16 * 86_400_000) };
    renderSearch(resultsFor("x"), only(gone));
    const card = await screen.findByRole("article");
    expect(card.textContent).toContain("Not seen for 16 days");
    expect(within(card).getByRole("link", { name: "Likely affected: CVE-2999-10001" })).toBeTruthy();
    // Its ports were open. Nobody knows about now.
    expect(card.textContent).toContain("Also open then");
    expect([...card.querySelectorAll(".plate")].filter((p) => !p.classList.contains("plate--was"))).toEqual([]);
    cleanup();
    sessionStorage.setItem("panoptes.results-view", "lines");
    renderSearch(resultsFor("x"), only(gone));
    const line = (await screen.findByRole("link", { name: "device-0" })).closest("li")!;
    expect(line.textContent).toMatch(/Not seen for 16 daysLikely affected: CVE-2999-10001$/);
    expect(line.querySelectorAll(".plate:not(.plate--was)")).toHaveLength(0);
  });

  test("a device that was seen a moment ago isn't here if nobody is looking any more", async () => {
    const blind = { status: "active" as const, lastSeen: new Date(now - 20 * 60_000), notWatched: { since: new Date(now - 20 * 60_000), watchers: [{ who: { id: "e", name: "eye-lab" }, offline: true }] } };
    renderSearch(resultsFor("x"), only(blind));
    const card = await screen.findByRole("article");
    expect(card.textContent).toMatch(/Last seen (yesterday )?at \d+:\d\d/);
    expect([...card.querySelectorAll(".plate")].filter((p) => !p.classList.contains("plate--was"))).toEqual([]);
    cleanup();
    sessionStorage.setItem("panoptes.results-view", "lines");
    renderSearch(resultsFor("x"), only(blind));
    expect((await screen.findByRole("link", { name: "device-0" })).closest("li")!.className).toContain("row--gone");
  });

  test("in one line, a device that isn't there, has what was searched for and has something else wrong with it says all three", async () => {
    sessionStorage.setItem("panoptes.results-view", "lines");
    const asked = [{ id: "CVE-2999-10004", exploited: false, likely: 0, possible: 3, places: [{ port: 22, product: "OpenSSH", version: "9.2p1", likely: false }] }];
    renderSearch(resultsFor("x"), only({ status: "stale", lastSeen: new Date(now - 16 * 86_400_000), asked }));
    const end = (await screen.findByRole("link", { name: "device-0" })).closest("li")!.querySelector(".row__end")!;
    expect([...end.children].map((c) => c.textContent)).toEqual(["Not seen for 16 days", "Possible on port 22 and 2 more: OpenSSH 9.2p1", "Likely affected: CVE-2999-10001"]);
    cleanup();
    // If what was searched for is what's wrong, once is enough.
    renderSearch(resultsFor("x"), only({ lastSeen: new Date(), asked: [{ ...asked[0]!, id: "CVE-2999-10001", exploited: true, likely: 1, possible: 0 }] }));
    const once = (await screen.findByRole("link", { name: "device-0" })).closest("li")!.querySelector(".row__end")!;
    expect([...once.children].map((c) => c.textContent)).toEqual(["Likely on port 22: OpenSSH 9.2p1"]);
    cleanup();
    // What a device runs itself has no port.
    const places = [{ port: 0, product: "ExtremeXOS", version: "30.7.1.1", likely: true }];
    renderSearch(resultsFor("x"), only({ lastSeen: new Date(), asked: [{ id: "CVE-2999-10001", exploited: true, likely: 1, possible: 0, places }] }));
    const itself = (await screen.findByRole("link", { name: "device-0" })).closest("li")!.querySelector(".row__end")!;
    expect([...itself.children].map((c) => c.textContent)).toEqual(["Likely: ExtremeXOS 30.7.1.1"]);
  });

  test("in one line, the domain that most of them share is only in the title, and the card has it", async () => {
    sessionStorage.setItem("panoptes.results-view", "lines");
    const names = ["nas.home.example", "printer.home.example", "tv.home.example", "scale"];
    renderSearch(resultsFor("x"), only(...names.map((name) => ({ name }))));
    const nas = await screen.findByRole("link", { name: "nas" });
    expect(nas.getAttribute("title")).toBe("nas.home.example");
    cleanup();
    sessionStorage.setItem("panoptes.results-view", "full");
    renderSearch(resultsFor("x"), only(...names.map((name) => ({ name }))));
    expect(await screen.findByRole("link", { name: "nas.home.example" })).toBeTruthy();
  });

  test("in one line, results from several sites all say at which they are, also those on a known port", async () => {
    sessionStorage.setItem("panoptes.results-view", "lines");
    const site = (name: string) => ({ site: { id: name, name } });
    renderSearch(resultsFor("x"), only(site("Office"), { ...site("Ashgrove"), locations: [] }));
    const lines = (await screen.findAllByRole("listitem")).filter((li) => li.classList.contains("row"));
    expect(lines.map((li) => li.querySelector(".row__site")!.textContent)).toEqual(["at Office", "at Ashgrove"]);
    cleanup();
    renderSearch(resultsFor("x"), only(site("Office"), site("Office")));
    await screen.findByRole("link", { name: "device-0" });
    expect(document.querySelector(".row__site")).toBeNull();
  });

  test("a device that isn't there says since when, and isn't red", async () => {
    renderSearch(resultsFor("x"), only({ status: "stale", worstVulnerability: undefined, hasVuln: false, services: [], open: [], lastSeen: new Date(now - 16 * 86_400_000) }));
    const card = await screen.findByRole("article");
    expect(card.textContent).toContain("Not seen for 16 days");
    expect(card.textContent).toContain("No open port that anyone has found");
    expect(card.querySelector(".flag")).toBeNull();
  });

  test("the same name on several ports is announced once, and the one that matched says so", async () => {
    const heard = (key: string, port: number, matched = false) => ({ service: { ...tank.services[0]!.service, key, port, protocol: "mdns", source: "passive" as const, product: undefined, fields: [{ filter: "mdns.name", value: "Shipping Labels" }] }, matched, marks: [] });
    renderSearch(resultsFor("x"), only({ services: [heard("a", 80), heard("b", 631, true), heard("c", 9100)], open: [] }));
    const card = await screen.findByRole("article");
    expect(card.textContent!.match(/Shipping Labels/g)).toHaveLength(1);
    expect(card.querySelector(".result__matched")!.textContent).toBe("mDNS Shipping Labels");
  });

  test("what the matched service answered can be opened on a phone", async () => {
    const user = userEvent.setup();
    renderSearch(resultsFor("hostname:tank port:445"));
    const button = await screen.findByRole("button", { name: "Show what it answered" });
    expect(button.getAttribute("aria-expanded")).toBe("false");
    await user.click(button);
    expect(screen.getByRole("button", { name: "Hide what it answered" }).getAttribute("aria-expanded")).toBe("true");
  });
});

test("a port with an exploited vulnerability is red in full results too, and says why", async () => {
  sessionStorage.setItem("panoptes.results-view", "full");
  renderSearch(resultsFor("hostname:tank"));
  const card = await screen.findByRole("article");
  const plate = within(card).getByRole("link", { name: "80, likely affected by a vulnerability that's exploited elsewhere" });
  expect([plate.textContent, plate.className]).toEqual(["80", "plate plate--bad"]);
  expect(within(card).getByRole("link", { name: "22" }).className).toBe("plate");
});

test("an open database is red, even if the server's few services don't have it", async () => {
  const open = [{ port: 22, transport: "tcp" }, { port: 53, transport: "tcp" }, { port: 53, transport: "udp" }, { port: 6379, transport: "tcp", wrong: "login" as const }];
  renderSearch(resultsFor("x"), only({ services: [], open, worstVulnerability: undefined }));
  const card = await screen.findByRole("article");
  expect(within(card).getByRole("link", { name: "No password" }).className).toBe("flag");
  expect(within(card).getAllByRole("link").map((a) => a.textContent).filter((t) => /^\d+$/.test(t!)).slice(-3)).toEqual(["6379", "22", "53"]);
  expect(within(card).getByRole("link", { name: "6379, without a password" }).className).toContain("plate--bad");
});

test("an answer says where in the network it is", async () => {
  renderSearch(resultsFor("port:3389"));
  const where = await screen.findByRole("list", { name: "Where they are" });
  const links = await within(where).findAllByRole("link");
  expect(links.map((a) => a.textContent)).toEqual(["6 Office in 192.0.2.0/24", "3 Lab in 192.0.2.0/24"]);
  expect(new URL(links[0]!.getAttribute("href")!, "http://x").searchParams.get("q")).toBe("port:3389 net:192.0.2.0/24 aspace:main");
});

test("the values to narrow it down start with the site and the type", async () => {
  renderSearch(resultsFor(""));
  const facets = within(await screen.findByRole("complementary", { name: "Narrow the search" }));
  expect(facets.getAllByRole("heading").map((h) => h.textContent)).toEqual(["Sites", "Types", "Makers", "Vendors", "Switches", "Access points", "Switch port speeds", "Ports", "Products", "Web technologies", "Operating systems", "Status", "Tags"]);
});

test.each(["192.0.2.52", "ip:192.0.2.52"])("a search for %s says that more than one device uses it, whatever else is wrong with the one that's found", async (query) => {
  renderSearch(resultsFor(query));
  const says = await screen.findByText(/^More than one device uses 192\.0\.2\.52/);
  expect(screen.getByText("No password")).toBeTruthy();
  expect(within(says).getByRole("link", { name: "See who had it when" }).getAttribute("href")).toBe("/address/192.0.2.52");
});

test("a search for anything else doesn't speak of one address", async () => {
  renderSearch(resultsFor("port:6379"));
  await screen.findByText("bench-pi");
  expect(screen.queryByText(/More than one device uses/)).toBeNull();
});

test("a virtual machine says what it runs first, and never probably twice", async () => {
  const fact = (value: string, probably: boolean) => ({ value, several: [], probably });
  const runs = (probably: boolean) => ({ ...fact("Windows", probably), key: "windows", version: "", product: false });
  const on = (value: string, key: string, probably: boolean) => ({ ...fact(value, probably), key, onProbably: false });
  const facts = [
    { system: runs(true), virtual: on("Proxmox", "proxmox", true) },
    { system: runs(false), virtual: on("Proxmox", "proxmox", true) },
    { system: runs(true), virtual: on("VMware", "vmware", false) },
    { system: runs(true), virtual: on("", "other", true) },
    { virtual: on("VMware", "vmware", true) },
  ];
  renderSearch("/?q=virtual:yes", only(...facts.map((f) => ({ type: "general purpose", vendors: [], probableVendors: [], facts: f }))));
  await screen.findByRole("link", { name: "device-0" });
  expect([...document.querySelectorAll(".result__what")].map((p) => p.textContent)).toEqual([
    "probably Windows in a virtual machine on Proxmox, Office",
    "Windows, probably a virtual machine, on Proxmox, Office",
    "probably Windows, virtual machine on VMware, Office",
    "probably Windows in a virtual machine, Office",
    "probably a virtual machine, on VMware, Office",
  ]);
});

test("a reverse proxy names each program once and marks the answer it passed on", async () => {
  const proxy = { key: "traefik", value: "Traefik", several: [], probably: false };
  const common = { type: undefined, vendors: [], probableVendors: [], services: [], facts: { reverseProxy: proxy } };
  const service = { ...tank.services[0]!.service, source: "active", port: 443, product: "Traefik", page: undefined };
  renderSearch("/?q=reverse_proxy:yes", only(
    common,
    { ...common, facts: { reverseProxy: { ...proxy, probably: true } } },
    { ...common, services: [{ ...tank.services[0]!, service }] },
    { ...common, services: [{ ...tank.services[0]!, service: { ...service, product: "nginx", page: { status: 200, title: "Traefik Proxy" } } }] },
    { ...common, type: "reverse proxy" },
    { ...common, facts: { reverseProxy: { ...proxy, key: "no" } } },
    { ...common, facts: { reverseProxy: { ...proxy, key: "", several: ["HAProxy", "Traefik"] } }, services: [{ ...tank.services[0]!, service: { ...service, product: "Apache", passedOn: true } }] },
  ));
  await screen.findByRole("link", { name: "device-0" });
  expect([...document.querySelectorAll(".result__what")].map((p) => p.textContent)).toEqual([
    "Reverse proxy, Traefik, Office", "Probably a reverse proxy, Traefik, Office", "Reverse proxy, Office",
    "Reverse proxy, Office", "reverse proxy, Traefik, Office", "Office", "Reverse proxy, HAProxy, Traefik, Office",
  ]);
  expect(screen.getByText("Passed on by this proxy")).toBeTruthy();
});

test("a card says by which name a web server was asked", async () => {
  const host = (value: string) => ({ filter: "http.host", value });
  const service = { ...tank.services[0]!.service, source: "active" as const, port: 443, protocol: "http", product: "nginx", version: "", page: undefined, certificate: undefined, askedAs: "gitlab.example.com", fields: [host("gitlab.example.com")] };
  const site = { ...service, passedOn: true, page: { status: 200, title: "GitLab" } };
  const proxy = { reverseProxy: { key: "caddy", value: "Caddy", several: [], probably: false } };
  const of = (service: object, facts = {}) => ({ facts, services: [{ ...tank.services[0]!, service: { ...tank.services[0]!.service, ...service } }] });
  renderSearch("/?q=http.host:example.com", only(
    of(service), of({ ...service, otherSites: 2, fields: ["gitlab", "wiki", "files", "gone"].map((name) => host(`${name}.example.com`)) }),
    // Beside a device that's called a reverse proxy, a site needs no word about that. Without its title, or that fact, it does.
    of(site, proxy), of({ ...site, page: undefined }, proxy), of(site), of(site, { reverseProxy: { ...proxy.reverseProxy, key: "no" } }),
  ));
  await screen.findByRole("link", { name: "device-0" });
  const rows = screen.getAllByRole("link", { name: "gitlab.example.com" }).map((link) => [...link.closest("tr")!.querySelectorAll("td")].map((td) => td.textContent));
  const passedOn = "As gitlab.example.com. Passed on by this proxy";
  expect(rows).toEqual([
    ["nginx", "As gitlab.example.com"], ["nginx", "As gitlab.example.com and 2 more"],
    ["nginx", "As gitlab.example.com. GitLab"], ["nginx", passedOn], ["nginx", `${passedOn}. GitLab`], ["nginx", `${passedOn}. GitLab`],
  ]);
});

test("a card counts the sites of a server that has no name of its own", async () => {
  const of = (otherSites: number) => ({ facts: {}, services: [{ ...tank.services[0]!, service: { ...tank.services[0]!.service, source: "active" as const, port: 443, protocol: "http", product: "nginx", version: "", page: undefined, certificate: undefined, askedAs: undefined, otherSites, fields: [] } }] });
  renderSearch("/?q=nginx", only(of(2), of(1)));
  await screen.findByRole("link", { name: "device-0" });
  expect(screen.getAllByText("2 sites")).toHaveLength(1);
  expect(screen.queryByText(/1 site/)).toBeNull();
});

test("a card says which of a server's sites was searched for", async () => {
  const fields = ["gitlab", "wiki", "files"].map((name) => ({ filter: "http.host", value: `${name}.example.com` }));
  const service = { ...tank.services[0]!.service, source: "active" as const, port: 443, protocol: "http", product: "nginx", version: "", page: { status: 200, title: "GitLab" }, certificate: undefined, askedAs: "gitlab.example.com", fields };
  renderSearch("/?q=wiki.example.com", only({ facts: {}, services: [{ ...tank.services[0]!, service }] }));
  const row = (await screen.findByRole("link", { name: "wiki.example.com" })).closest("tr")!;
  expect(row.querySelectorAll("td")[1]!.textContent).toBe("Also answers to wiki.example.com. As gitlab.example.com. GitLab");
});

test("a search finds a proxy by any of its names, counting only sites", async () => {
  const of = (names: number, otherSites?: number) => {
    const fields = Array.from({ length: names }, (_, i) => ({ filter: "http.host", value: `n${i}.example.com` }));
    const service = { ...tank.services[0]!.service, source: "active" as const, port: 443, protocol: "http", product: "nginx", version: "", page: undefined, certificate: undefined, askedAs: undefined, otherSites, fields };
    return { facts: {}, services: [{ ...tank.services[0]!, service }] };
  };
  renderSearch("/?q=n11.example.com", only(of(24), of(12, 5), of(12, 12)));
  await screen.findByRole("link", { name: "device-0" });
  const links = screen.getAllByRole("link", { name: "n11.example.com" });
  expect(links.map((a) => a.closest("td")!.textContent)).toEqual(["Also answers to n11.example.com", "Also answers to n11.example.com. 5 sites", "Also answers to n11.example.com. 12 sites"]);
  for (const a of links) expect(a.getAttribute("href")).toBe(`/?${new URLSearchParams({ q: "n11.example.com http.host:n11.example.com" })}`);
});
