import { cleanup, screen, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { createSampleApi } from "../data/sample";
import type { SearchApi } from "../data/types";
import { parseQuery } from "../data/sample/parse";
import { askedCve } from "../parts/asked";
import { askedCves } from "../parts/askedCves";
import { renderSearch, resultsFor } from "../testing";

const of = (query: string) => parseQuery(query).parsed;
const card = async (name: string) => (await screen.findByRole("heading", { level: 2, name })).closest("article")!;

test("the CVEs that a query is about are those that it doesn't rule out", () => {
  expect(askedCves(of("vuln:CVE-2999-10004"))).toEqual(["CVE-2999-10004"]);
  expect(askedCves(of("vuln:cve-2999-10004,CVE-2999-10001 port:22"))).toEqual(["CVE-2999-10004", "CVE-2999-10001"]);
  expect(askedCves(of("-vuln:CVE-2999-10004"))).toEqual([]);
  expect(askedCves(of("vuln.kev:true"))).toEqual([]);
  // How many of them are likely can only be said about one, and only if the query leaves that open.
  expect(askedCve(of("vuln:CVE-2999-10004 site:Office"))).toBe("CVE-2999-10004");
  expect(askedCve(of("vuln:CVE-2999-10004 vuln.confidence:likely"))).toBeUndefined();
  expect(askedCve(of("vuln:CVE-2999-10004,CVE-2999-10001"))).toBeUndefined();
  expect(askedCve(of("vuln:CVE-2999-10004 OR port:22"))).toBeUndefined();
});

test("a result says how sure the CVE is that was searched for, and where, before another one that's worse", async () => {
  renderSearch(resultsFor("vuln:CVE-2999-10004"));
  const tank = await card("tank");
  const asked = within(tank).getByRole("link", { name: "May have CVE-2999-10004" });
  expect(asked.getAttribute("href")).toBe("/device/dev_02/vulnerabilities#CVE-2999-10004");
  expect(asked.closest("li")!.textContent).toMatch(/OpenSSH 9\.2p1 on port 22/);
  // It's only possible, so it isn't red. The other one is worse, and still not what somebody asked about.
  expect(tank.querySelector(".flag")).toBeNull();
  const other = within(tank).getByRole("link", { name: "Also likely affected by CVE-2999-10001" });
  expect(asked.compareDocumentPosition(other) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
});

test("one that's exploited elsewhere is red, if the device has it as far as its version tells", async () => {
  renderSearch(resultsFor("vuln:CVE-2999-10001"));
  const asked = within(await card("tank")).getByRole("link", { name: "Likely affected by CVE-2999-10001" });
  expect(asked.className).toBe("flag");
  expect(within(await card("tank")).queryByRole("link", { name: /^Also/ })).toBeNull();
});

test("above the results, it says for how many of them it's likely", async () => {
  const found = await createSampleApi().count({ query: "vuln:CVE-2999-10004", facets: [] });
  const count = async (likely: number) => {
    const api: Partial<SearchApi> = { count: async ({ query }) => ({ ...found, devices: query === "vuln:CVE-2999-10004 vuln.confidence:likely" ? likely : found.devices }) };
    renderSearch(resultsFor("vuln:CVE-2999-10004"), api);
    const said = (await screen.findByText(/nobody has tested|only possible/i)).textContent;
    cleanup();
    return said;
  };
  expect(await count(0)).toContain("Only possible for each of them: something speaks against it");
  expect(await count(1)).toContain(`Likely for 1 of them, going by their versions, and only possible for the other ${found.devices - 1}.`);
  expect(await count(found.devices)).toContain("Nobody has tested them.");
});

test("if nobody is known to have it, it says who couldn't be compared, or that there's nothing to compare with", async () => {
  renderSearch(resultsFor("vuln:CVE-2999-99999"));
  await screen.findByRole("heading", { name: "No device is known to have CVE-2999-99999" });
  const unchecked = await screen.findByRole("link", { name: "1 device" });
  expect(unchecked.getAttribute("href")).toBe("/?q=vuln.unchecked%3Atrue");
  expect(unchecked.closest("p")!.textContent).toBe("1 device has software that doesn't say its version, so nobody can say whether it has it.");
  cleanup();
  const data = await createSampleApi().vulnerabilityData();
  renderSearch(resultsFor("vuln:CVE-2999-99999"), { vulnerabilityData: async () => ({ ...data, sources: data.sources.map((s) => ({ ...s, asOf: undefined })) }) });
  await screen.findByRole("heading", { name: "Nobody can say who has CVE-2999-99999" });
});

test("in one line each, it's how sure that is, and on which service", async () => {
  sessionStorage.setItem("panoptes.results-view", "lines");
  renderSearch(resultsFor("vuln:CVE-2999-10004"));
  const row = (await screen.findByRole("link", { name: "tank" })).closest("li")!;
  expect(within(row).getByRole("link", { name: /^Possible on port 22: OpenSSH 9\.2p1/ })).toBeDefined();
  // The other one is worse, and has to be said too.
  expect(row.querySelector(".flag")!.textContent).toBe("Likely affected: CVE-2999-10001");
  sessionStorage.clear();
});
