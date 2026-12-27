import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { createSampleApi } from "../data/sample";
import type { Hit } from "../data/types";
import type { DeviceVulnerabilities, SoftwareByName, Vulnerability, VulnerabilityByName, VulnerabilityData, VulnerableService } from "../data/vulnerabilities";
import { fakeAuth } from "../../../test/render";
import { renderSearch, resultsFor } from "../testing";

const at = "/device/dev_02/vulnerabilities";
const tank = await createSampleApi().device("dev_02");

const service = (more: Partial<VulnerableService> = {}): VulnerableService => ({
  ip: "192.0.2.10", port: 443, transport: "tcp", product: "nginx", version: "1.24.0", likely: true, caveats: [], platformUnknown: false,
  nvdVersions: ["before 1.25.3"], vendorVersions: [], evidence: "Server: nginx/1.24.0", ...more,
});
const cve = (id: string, more: Partial<Vulnerability> = {}): Vulnerability => ({ id, severity: "high", description: "A flaw.", matches: [service()], ...more });
const showing = (found: Vulnerability[], suppressions: DeviceVulnerabilities["suppressions"] = []) => ({
  vulnerabilities: async () => ({ found, suppressions }),
  vulnerabilitiesByName: async (): Promise<SoftwareByName[]> => [],
});
const list = (name: RegExp) => screen.findByRole("region", { name });
const line = async (id: string) => (await screen.findByRole("button", { name: id })).closest("tr")!;
/** What a line opens to. */
const opened = async (id: string) => {
  const button = within(await line(id)).getByRole("button", { name: id });
  if (button.getAttribute("aria-expanded") === "false") await userEvent.click(button);
  return document.getElementById(button.getAttribute("aria-controls")!)!;
};
const idsIn = (part: HTMLElement) => within(part).getAllByRole("button", { name: /^CVE-/ }).map((b) => b.textContent);
/** The software in a list, by what its heading says. */
const software = (part: HTMLElement) => [...part.querySelectorAll<HTMLElement>(".software")];
const cells = (row: HTMLElement) => [...row.children].map((c) => c.textContent);
/** The facts below it, by their names. */
const facts = (row: HTMLElement) => Object.fromEntries([...row.querySelectorAll("dl > div")].map((d) => [d.querySelector("dt")!.textContent, d.querySelector("dd")!.textContent]));
const update = { product: "nginx", version: "1.24.0", atLeast: "1.25.3", later: false, vulnerabilities: 1, exploited: 0, critical: 0, unrepaired: 0, ports: [443] };

test("what counts comes apart from what's only possible, and from what's suppressed", async () => {
  renderSearch(at, showing(
    [
      cve("CVE-2999-1"),
      cve("CVE-2999-2", { matches: [service({ likely: false, caveats: ["It comes from a distribution."] })] }),
      // Suppressed on one port, and not on the other.
      cve("CVE-2999-3", { matches: [service({ suppressedBy: "s1" }), service({ port: 8443 })] }),
      cve("CVE-2999-4", { matches: [service({ suppressedBy: "s2" })] }),
    ],
    [
      { id: "s1", vulnerability: "CVE-2999-3", port: 443, reason: "accepted", note: "", by: { id: "u", name: "sam" }, since: new Date() },
      { id: "s2", vulnerability: "CVE-2999-4", reason: "false_positive", note: "repaired by hand", by: { id: "u", name: "sam" }, since: new Date() },
      { id: "s3", vulnerability: "CVE-2999-5", reason: "accepted", note: "", by: { id: "u", name: "sam" }, since: new Date() },
    ],
  ));
  const names = async (name: RegExp) => {
    const part = await list(name);
    for (const fold of part.querySelectorAll("summary")) await userEvent.click(fold);
    return idsIn(part);
  };
  expect(await names(/^Likely \(2\)/)).toEqual(["CVE-2999-1", "CVE-2999-3"]);
  expect(await names(/^Possible \(1\)/)).toEqual(["CVE-2999-2"]);
  expect(await names(/^Suppressed \(2\)/)).toEqual(["CVE-2999-4", "CVE-2999-5"]);
  expect(cells(await line("CVE-2999-4")).at(-1)).toBe("Marked as wrong by sam just now: repaired by hand");
  expect(within(await opened("CVE-2999-4")).queryByRole("button", { name: /^Suppress/ })).toBeNull();
  expect(facts(await opened("CVE-2999-3")).Suppressed).toBe("Accepted by sam just now on port 443");
  expect(screen.getByRole("link", { name: "Vulnerabilities 3" })).toBeDefined();
});

test("a version that its maker has stopped with isn't healthy because nothing is known about it", async () => {
  const old = { ...update, product: "QTS", version: "9.1.4.7596", atLeast: undefined, vulnerabilities: 0, ports: [], oldestCounted: "9.2" };
  renderSearch(at, { vulnerabilities: async () => ({ found: [], suppressions: [], updates: [old] }) });
  expect(await screen.findByText(/^None of its services gives a version/)).toBeDefined();
  expect(screen.getByText(/^It runs/).textContent).toBe("It runs QTS 9.1.4.7596 and the maker only looks at versions from 9.2 on.");
  expect(document.querySelector(".software")).toBeNull();
});

test("each piece of software begins with what to do about it", async () => {
  const many = { ...update, vulnerabilities: 289, exploited: 2, critical: 13, ports: [80, 443, 8443] };
  renderSearch(at, {
    vulnerabilities: async () => ({
      found: [cve("CVE-2999-1"), cve("CVE-2999-2", { matches: [service({ product: "ISC BIND", version: "9.20.17", port: 53 })] }), cve("CVE-2999-3", { matches: [service({ port: 8443 }), service({ product: "Exim", version: "4.90", port: 25 })] })],
      suppressions: [],
      updates: [
        many,
        { ...many, product: "ISC BIND", version: "9.20.17", atLeast: "9.20.29", later: true, vulnerabilities: 1, exploited: 1, critical: 1, ports: [53] },
        { ...many, product: "Boa", version: "0.94", atLeast: undefined, vulnerabilities: 2, exploited: 0, critical: 0, ports: [81], oldestCounted: "0.95.1" },
        { ...many, product: "Exim", version: "4.90", atLeast: "4.98", vulnerabilities: 5, exploited: 1, critical: 0, unrepaired: 1, ports: [25] },
      ],
    }),
  });
  const all = software(await list(/^Likely \(3\)/));
  expect(all.map((s) => s.querySelector(".software__head")!.textContent)).toEqual([
    "Update nginx 1.24.0 to 1.25.3Ends 289, 13 of them critical and 2 exploited. On ports 80, 443 and 8443.",
    "Update ISC BIND 9.20.17 to a version after 9.20.29Ends the only one, which is critical and exploited. On port 53.",
    "No version that repairs Boa 0.94 is knownIt has 2. On port 81.The maker only looks at versions from 0.95.1 on.",
    "Update Exim 4.90 to 4.98Ends 4 of 5, one of them exploited. No repair is known for the other one. On port 25.",
  ]);
  // One that's in two of them is under both.
  expect(all.map((s) => s.querySelector("table") && idsIn(s))).toEqual([["CVE-2999-1", "CVE-2999-3"], ["CVE-2999-2"], null, ["CVE-2999-3"]]);
  expect(all.map((s) => s.querySelector(".entry__alarm") !== null)).toEqual([true, true, false, true]);
  // The heading counts all of them, and not only those that the server names.
  expect(all.map((s) => [...s.querySelectorAll("tr")].at(-1)?.textContent)).toEqual(["And 287 more", expect.stringContaining("CVE-2999-2"), undefined, "And 4 more"]);
});

test("possible ones have nothing to update, and are there right away if nothing is likely", async () => {
  const caveat = "It comes from a distribution.";
  const maybe = (more: Partial<VulnerableService> = {}) => service({ likely: false, caveats: [caveat], ...more });
  renderSearch(at, { vulnerabilities: async () => ({ found: [cve("CVE-2999-1", { matches: [maybe()] }), cve("CVE-2999-2", { matches: [maybe({ caveats: [caveat, "Nobody agrees."] })] })], suppressions: [], updates: [] }) });
  const part = await list(/^Possible \(2\)/);
  expect(part.querySelector("details")).toBeNull();
  // What speaks against all of them is said once.
  expect(software(part).map((s) => s.querySelector(".software__head")!.textContent)).toEqual([`nginx 1.24.0On port 443.${caveat}`]);
  expect(facts(await opened("CVE-2999-1"))).not.toHaveProperty("What speaks against it");
  expect(facts(await opened("CVE-2999-2"))["What speaks against it"]).toBe("Nobody agrees.");
});

test("possible ones are folded below likely ones", async () => {
  const user = userEvent.setup();
  renderSearch(at, showing([cve("CVE-2999-1"), cve("CVE-2999-2", { matches: [service({ likely: false })] })]));
  const part = await list(/^Possible \(1\)/);
  const fold = part.querySelector("details")!;
  expect(fold.open).toBe(false);
  await user.click(within(part).getByText("Show it"));
  expect(fold.open).toBe(true);
});

test("what to update of the device itself is on no port", async () => {
  const itself = { ...update, product: "ExtremeXOS", version: "31.7.2.28", atLeast: "31.7.4", vulnerabilities: 2, ports: [] };
  renderSearch(at, { vulnerabilities: async () => ({ found: [cve("CVE-2999-1", { matches: [service({ system: "snmp", port: 0, ip: "", product: "ExtremeXOS", version: "31.7.2.28" })] })], suppressions: [], updates: [itself] }) });
  const [one, ...others] = software(await list(/^Likely/));
  expect(one!.querySelector(".software__head")!.textContent!.trim()).toBe("Update ExtremeXOS 31.7.2.28 to 31.7.4Ends 2.");
  expect([idsIn(one!), others]).toEqual([["CVE-2999-1"], []]);
});

test("what the device runs itself has no port", async () => {
  const user = userEvent.setup();
  const itself = service({ ip: "", port: 0, transport: "", product: "ExtremeXOS", version: "30.7.1.1", evidence: "", nvdVersions: ["before 30.7.2"], system: "snmp" });
  renderSearch(at, showing([
    cve("CVE-2999-1", { matches: [itself], score: 8.8, needs: "Whoever uses it needs an account on the device." }),
    cve("CVE-2999-2", { matches: [itself, service()] }),
    cve("CVE-2999-3", { matches: [{ ...itself, system: "port" }] }),
  ]));
  const [exos] = software(await list(/^Likely/));
  expect(exos!.querySelector(".software__head")!.textContent).toBe("ExtremeXOS 30.7.1.1");
  const one = await opened("CVE-2999-1");
  expect(one.textContent).toContain("A flaw. Whoever uses it needs an account on the device.");
  expect(facts(one)["Found on"]).toBe("The device itself, as it says over SNMP");
  expect(one.textContent).not.toMatch(/\bport|undefined/);
  await user.click(within(one).getByRole("button", { name: /^Suppress/ }));
  expect(within(one).queryByRole("combobox", { name: "Where" })).toBeNull();
  expect(within(one).getByRole("combobox", { name: "For how long" })).toBeDefined();
  expect(facts(await opened("CVE-2999-3"))["Found on"]).toBe("The device itself");
  // It's below the system and below nginx.
  const [second] = screen.getAllByRole("button", { name: "CVE-2999-2" });
  await user.click(second!);
  expect(facts(document.getElementById(second!.getAttribute("aria-controls")!)!)["Found on"]).toBe("ExtremeXOS 30.7.1.1, the device itself, as it says over SNMPnginx 1.24.0, port 443/tcp at 192.0.2.10, Server: nginx/1.24.0");
});

test.each([
  ["a stack whose units run different versions doesn't look healthy", ["30.7.1.1", "30.7.2.1"], ""],
  ["a stack whose units run the same has nothing to say about that", [], "30.7.1.1"],
])("%s", async (_, several, version) => {
  const fact = { value: version, several, probably: false, from: "itself" as const, reasons: [] };
  const system = { ...fact, value: "ExtremeXOS", several: [], key: "exos", version, builtOn: "", builtOnVersion: "", product: false };
  renderSearch(at, { ...showing([]), device: async () => ({ ...tank, facts: { firmware: fact, system } }) });
  await screen.findByText(/None of its services gives a version/);
  expect(screen.queryAllByText("The units of this stack run different versions, so what they run isn't compared.")).toHaveLength(several.length ? 1 : 0);
});

test("a maker's own notice comes first, with its link", async () => {
  const notice = { by: "Extreme", url: "https://example.com/notice", versions: "from 30.7 before 30.7.2" };
  renderSearch(at, showing([
    cve("CVE-2999-1", { matches: [service({ notice, nvdVersions: ["before 30.7.1"] })] }),
    cve("CVE-2999-2", { matches: [service({ notice: { ...notice, url: "javascript:alert(1)" } })] }),
    cve("CVE-2999-3", { matches: [service({ notice: { ...notice, versions: "" }, likely: true, caveats: ["Its maker says that the repair only works with FIPS mode on."] })] }),
  ]));
  const one = await opened("CVE-2999-1");
  expect(facts(one)["Vulnerable versions"]).toBe("from 30.7 before 30.7.2, says Extremebefore 30.7.1, says the NVD");
  expect(within(one).getByRole("link", { name: "Extreme's notice" }).getAttribute("href")).toBe("https://example.com/notice");
  expect(within(await opened("CVE-2999-2")).queryByRole("link", { name: "Extreme's notice" })).toBeNull();
  // It says something else about this version, and nobody may read that it's vulnerable there.
  const other = await opened("CVE-2999-3");
  expect(within(other).getByRole("link", { name: "Extreme's notice" }).getAttribute("href")).toBe("https://example.com/notice");
  expect(facts(other)["What speaks against it"]).toBe("Its maker says that the repair only works with FIPS mode on.");
  expect(facts(other)["Vulnerable versions"]).not.toContain("Extreme");
});

test("a link to one of them leads there, also in a list that's cut", async () => {
  renderSearch(`${at}#CVE-2999-40`, showing(Array.from({ length: 40 }, (_, i) => cve(`CVE-2999-${i + 1}`))));
  const button = await screen.findByRole("button", { name: "CVE-2999-40" });
  expect(button.getAttribute("aria-expanded")).toBe("true");
  expect(document.activeElement).toBe(button);
  expect(idsIn(await list(/^Likely/))).toEqual([...Array.from({ length: 10 }, (_, i) => `CVE-2999-${i + 1}`), "CVE-2999-40"]);
  expect(screen.getByRole("button", { name: "Show 29 more" })).toBeDefined();
});

test("a link to a possible one unfolds them", async () => {
  renderSearch(`${at}#CVE-2999-2`, showing([cve("CVE-2999-1"), cve("CVE-2999-2", { matches: [service({ likely: false })] })]));
  expect((await list(/^Possible/)).querySelector("details")!.open).toBe(true);
  expect(document.activeElement?.textContent).toBe("CVE-2999-2");
});

test("says how many services aren't named, and suppresses it on those too", async () => {
  const user = userEvent.setup();
  renderSearch(at, showing([cve("CVE-2999-1", { more: { matches: 1246, likely: 1246 }, openPorts: [443, 9000] }), cve("CVE-2999-2", { more: { matches: 1, likely: 0 } })]));
  const one = await opened("CVE-2999-1");
  expect(facts(one)["Found on"]).toMatch(/^Port 443.*1,246 more services$/);
  expect(facts(await opened("CVE-2999-2"))["Found on"]).toMatch(/1 more service$/);
  await user.click(within(one).getByRole("button", { name: /^Suppress/ }));
  expect(within(one).getByRole("option", { name: "Only on port 9000" })).toBeDefined();
});

test("says how bad it is, and why it's listed", async () => {
  renderSearch(at, showing([
    cve("CVE-2999-1", {
      severity: "critical", score: 9.8, epss: 0.004, exploited: { since: "2026-11-30", action: "Update it.", ransomware: true },
      matches: [service(), service({ port: 80, platformUnknown: true })],
    }),
    cve("CVE-2999-2", { severity: "unknown", epss: 0.9996 }),
  ]));
  expect(cells(await line("CVE-2999-1"))).toEqual(["CVE-2999-1", "Critical", "9.8", "Less than 1%", expect.stringMatching(/^November 30(, 2026)?, also for ransomware$/), "A flaw."]);
  expect(cells(await line("CVE-2999-2"))).toEqual(["CVE-2999-2", "Not rated yet", "", "More than 99%", "", "A flaw."]);
  // Only what's exploited is red.
  expect([...document.querySelectorAll("table .flag")].map((f) => f.closest("tr"))).toEqual([await line("CVE-2999-1")]);
  const why = facts(await opened("CVE-2999-1"));
  // What only holds for one of its ports is said there.
  expect(why["Found on"]).toBe("Port 443/tcp at 192.0.2.10, Server: nginx/1.24.0Port 80/tcp at 192.0.2.10, Server: nginx/1.24.0 It only matters on some systems, and it isn't known whether this is one.");
  expect(why["What CISA says"]).toBe("Update it.");
  expect(within(await opened("CVE-2999-1")).getByRole("link", { name: "Every device that has it" }).getAttribute("href")).toBe("/?q=vuln%3ACVE-2999-1");
  expect(screen.getByText(/not endorsed or certified by the NVD/)).toBeDefined();
});

test("if the NVD and the vendor don't agree, both are heard", async () => {
  renderSearch(at, showing([
    cve("CVE-2999-1", { matches: [service({ caveats: ["They don't agree."], nvdVersions: ["before 1.20", "1.21"], vendorVersions: ["from 1.4 before 1.25.3"] })] }),
    cve("CVE-2999-2"),
    cve("CVE-2999-3", { matches: [service({ vendorVersions: ["before 1.25.3"] })] }),
  ]));
  // Each is there with who says so, and once if they agree.
  const versions = async (id: string) => facts(await opened(id))["Vulnerable versions"];
  expect(await versions("CVE-2999-2")).toBe("before 1.25.3, says the NVD");
  expect(await versions("CVE-2999-3")).toBe("before 1.25.3, say the NVD and the vendor");
  expect(await versions("CVE-2999-1")).toBe("before 1.20; 1.21, says the NVDfrom 1.4 before 1.25.3, says the vendor");
});

test("the timeline says when it turned out", async () => {
  const worst = [{ id: "CVE-2999-10001", severity: "critical", epss: 0.9, software: ["nginx 1.24.0"] }];
  renderSearch("/device/dev_02/timeline", {
    timeline: async () => ({
      entries: [
        { at: new Date(), kind: "likely_exploited", worst, total: 1 },
        { at: new Date(), kind: "exploited", worst, total: 1 },
        { at: new Date(), kind: "vulnerable", worst, total: 4 },
      ],
    }),
  });
  await screen.findByText(/exploited elsewhere/);
  const said = [...document.querySelectorAll(".timeline__what")].map((e) => e.textContent);
  // Only what's exploited is red.
  expect([...document.querySelectorAll(".timeline .flag")].map((e) => e.textContent)).toEqual([said[1]]);
  expect(said).toEqual([
    "Is likely affected by a vulnerability that attackers are expected to use soon: CVE-2999-10001 (90% within 30 days) in nginx 1.24.0",
    "Is likely affected by a vulnerability that's exploited elsewhere: CVE-2999-10001 (critical) in nginx 1.24.0",
    "Is likely affected by CVE-2999-10001 (critical) in nginx 1.24.0 and 3 more",
  ]);
});

test("somebody can suppress one, and take that back", async () => {
  const user = userEvent.setup();
  const sample = createSampleApi();
  const suppress = vi.fn(sample.suppress);
  renderSearch(at, { ...sample, suppress });
  const id = "CVE-2999-10001";
  await opened(id);
  await user.click(await screen.findByRole("button", { name: `Suppress ${id}` }));
  const panel = screen.getByRole("group", { name: `Suppress ${id}` });
  await user.click(within(panel).getByLabelText("It's wrong"));
  await user.selectOptions(within(panel).getByLabelText("For how long"), "90 days");
  await user.type(within(panel).getByLabelText("Note"), "repaired by hand");
  await user.click(within(panel).getByRole("button", { name: "Suppress it" }));
  const suppressed = await list(/^Suppressed \(1\)/);
  expect(idsIn(suppressed)).toEqual([id]);
  // It's still exploited, and nothing that somebody has to look at.
  expect(cells(await line(id))[4]).toMatch(/^November 30/);
  expect(suppressed.querySelector(".flag")).toBeNull();
  const { expires, ...asked } = suppress.mock.calls[0]![0];
  expect(asked).toEqual({ deviceId: "dev_02", vulnerability: id, port: undefined, reason: "false_positive", note: "repaired by hand" });
  expect(Math.round((expires!.getTime() - Date.now()) / 86_400_000)).toBe(90);
  // The button is gone, so the focus is on what was done.
  await waitFor(() => expect(document.activeElement?.textContent).toBe(`${id} is suppressed.`));

  await opened(id);
  await user.click(screen.getByRole("button", { name: `Stop suppressing ${id}` }));
  await screen.findByText(`${id} isn't suppressed any more.`);
  expect(screen.queryByRole("region", { name: /^Suppressed/ })).toBeNull();
});

test("it can be for one port", async () => {
  const user = userEvent.setup();
  const suppress = vi.fn(async () => {});
  renderSearch(at, { ...showing([cve("CVE-2999-1", { matches: [service(), service({ port: 80 })] })]), suppress });
  await opened("CVE-2999-1");
  await user.click(await screen.findByRole("button", { name: "Suppress CVE-2999-1" }));
  await user.selectOptions(screen.getByLabelText("Where"), "Only on port 80");
  await user.click(screen.getByRole("button", { name: "Suppress it" }));
  await waitFor(() => expect(suppress).toHaveBeenCalledWith({ deviceId: "dev_02", vulnerability: "CVE-2999-1", port: 80, reason: "accepted", note: "", expires: undefined }));
  await waitFor(() => expect(screen.queryByLabelText("Where")).toBeNull());
});

test("hundreds of them are only shown to whoever asks", async () => {
  const user = userEvent.setup();
  renderSearch(at, showing(Array.from({ length: 300 }, (_, i) => cve(`CVE-2999-${1000 + i}`))));
  const found = await list(/^Likely \(300\)/);
  expect(idsIn(found)).toHaveLength(10);
  await user.click(within(found).getByRole("button", { name: "Show 290 more" }));
  expect(idsIn(found)).toHaveLength(300);
});

test("without data, it says how to get some", async () => {
  const nothing: VulnerabilityData = { sources: [{ name: "nvd" }, { name: "kev", asOf: new Date() }], exploitedWithoutSoftware: 0, attributions: [] };
  renderSearch(at, { ...showing([]), vulnerabilityData: async () => nothing });
  await screen.findByRole("heading", { name: "There's nothing to compare it with yet" });
  expect(screen.getByText("setup.sh --vulnerabilities")).toBeDefined();
});

test("a device without any says what that means, and an old copy says that it is one", async () => {
  const old: VulnerabilityData = { sources: [{ name: "nvd", asOf: new Date(Date.now() - 9 * 86_400_000), old: true, problem: "no route", unread: 1200 }], exploitedWithoutSoftware: 0, attributions: ["Thanks."] };
  renderSearch(at, { ...showing([]), vulnerabilityData: async () => old });
  await screen.findByText(/None of its services gives a version that's known to be vulnerable\./);
  expect(screen.getByText(/^Known vulnerabilities, from the NVD/).textContent).toBe("Known vulnerabilities, from the NVD: this is from 9 days ago. The last update failed: no route");
  expect(screen.getByText(/of the NVD's records can't be read/).textContent).toContain("1,200 of the NVD's records can't be read.");
  // Nobody has loaded the other two, and that's no smaller matter.
  expect(screen.getByText(/^Exploited ones, from CISA's catalog/).textContent).toBe("Exploited ones, from CISA's catalog: nobody has loaded this yet");
  expect(screen.getByText(/, from EPSS/).textContent).toMatch(/: nobody has loaded this yet$/);
  expect(screen.getByText(/Thanks\./)).toBeDefined();
});

test("the page about a device says what can't be compared with it, as the home page does", async () => {
  const some: VulnerabilityData = { sources: ["nvd", "kev", "epss"].map((name) => ({ name, asOf: new Date() })), exploitedWithoutSoftware: 31, attributions: [] };
  renderSearch(at, { ...showing([]), vulnerabilityData: async () => some });
  await screen.findByText(/affected versions of 31 more exploited vulnerabilities\.$/);
  expect(document.querySelector(".sources__problem")).toBeNull();
  expect(document.querySelector(".sources")!.textContent).toContain("The NVD's records are from just now, CISA's list of exploited ones is from just now, and EPSS's odds for the others are from just now.");
});

test("nothing in there turns into HTML, or hides what's around it", async () => {
  const evil = "<img src=x>\u202e";
  renderSearch(at, showing(
    [cve("CVE-2999-10001", { description: evil, matches: [service({ product: evil, version: evil, evidence: evil, nvdVersions: [evil], vendorVersions: [evil], caveats: [evil], suppressedBy: "s" })] }), cve(evil)],
    [{ id: "s", vulnerability: "CVE-2999-10001", reason: "accepted", note: evil, by: { id: "u", name: evil }, since: new Date() }],
  ));
  await opened("CVE-2999-10001");
  expect(document.querySelector("main img")).toBeNull();
  expect(document.body.textContent).not.toContain("\u202e");
  expect([...document.querySelectorAll('a[href^="https:"]')].map((a) => a.getAttribute("href"))).toEqual(["https://nvd.nist.gov/vuln/detail/CVE-2999-10001"]); // none for what isn't a CVE ID
});

test("results say which devices have some", async () => {
  renderSearch(resultsFor("hostname:tank"));
  const flag = await screen.findByRole("link", { name: "Likely affected: CVE-2999-10001" });
  expect([flag.getAttribute("href"), flag.className]).toEqual(["/device/dev_02/vulnerabilities#CVE-2999-10001", "flag"]);
});

test("results say how bad the worst one is", async () => {
  const sample = createSampleApi();
  const found = await sample.search({ query: "hostname:tank", page: 1, pageSize: 20, facets: [] });
  const [tank] = found.hits;
  const worst = [undefined, { severity: "critical" }, { severity: "unknown" }, { severity: "low", exploited: true, id: "CVE-1 \u202e<b>" }] as const;
  const hits = worst.map((w, i): Hit => ({ ...tank!, id: `d${i}`, worstVulnerability: w && { id: "CVE-2999-10001", exploited: false, ...w } }));
  renderSearch(resultsFor("hostname:tank"), { search: async () => ({ ...found, hits: [...hits, { ...tank!, id: "d9", hasVuln: false, worstVulnerability: undefined }] }) });
  await screen.findByRole("link", { name: "Possible vulnerabilities" });
  const said = [...document.querySelectorAll('.result a[href*="/vulnerabilities"]')].map((a) => a.textContent);
  expect(said.slice(0, 3)).toEqual(["Possible vulnerabilities", "Critical vulnerabilities", "Known vulnerabilities"]);
  expect(said).toHaveLength(4); // the last device has none
  expect(said[3]).toMatch(/^Likely affected: CVE-1/);
  expect(said[3]).not.toContain("\u202e");
});

test("the home page names those with an exploited one", async () => {
  renderSearch("/");
  const section = await screen.findByRole("region", { name: "Needs a look" });
  const { hits } = await createSampleApi().search({ query: "vuln.kev:true vuln.confidence:likely", page: 1, pageSize: 5, facets: [] });
  const first = await within(section).findByText(/vulnerability that's exploited elsewhere/);
  for (const { name } of hits) expect(first.closest("li")!.textContent).toContain(name);
});

test("the home page says nothing about them while there's no data", async () => {
  const vulnerabilityData = vi.fn(async (): Promise<VulnerabilityData> => ({ sources: [], exploitedWithoutSoftware: 0, attributions: ["Thanks."] }));
  renderSearch("/", { vulnerabilityData });
  await screen.findByRole("heading", { name: "Saved searches" });
  await waitFor(() => expect(vulnerabilityData).toHaveBeenCalled());
  expect(screen.queryByText("Thanks.")).toBeNull();
});

test("inventory support counts link to the same three searches", async () => {
  const data: VulnerabilityData = {
    sources: ["nvd", "kev", "epss", "endoflife"].map((name) => ({ name, asOf: new Date() })),
    exploitedWithoutSoftware: 0,
    attributions: [],
    supportEnded: 1,
    supportEnding: 7,
    supportPaid: 4,
  };
  renderSearch(at, { ...showing([]), vulnerabilityData: async () => data });
  expect((await screen.findByRole("link", { name: "1 device" })).getAttribute("href")).toBe("/?q=support%3Aended");
  expect(screen.getByRole("link", { name: "7 devices" }).getAttribute("href")).toBe("/?q=support%3Aending");
  expect(screen.getByRole("link", { name: "4 devices" }).getAttribute("href")).toBe("/?q=support%3Apaid");
  expect(screen.getAllByText(/^In your inventory,/)).toHaveLength(3);
  expect(screen.getByText(/Support dates from endoflife.date are/)).toBeDefined();
});

const named = (id: string, more: Partial<VulnerabilityByName> = {}): VulnerabilityByName => ({ id, severity: "high", description: "A flaw.", openPorts: [443], ...more });
const byName = (more: Partial<SoftwareByName> = {}): SoftwareByName => {
  const vulnerabilities = more.vulnerabilities ?? [named("CVE-2999-1")];
  return { product: "nginx", version: "1.24.0", ports: [443], total: vulnerabilities.length, exploited: 0, vulnerabilities, ...more };
};
const maybe = (byName: SoftwareByName[], found: Vulnerability[] = []) => ({ ...showing(found), vulnerabilitiesByName: async () => byName });

test("what nobody can tell yet is folded, and counts nowhere", async () => {
  const user = userEvent.setup();
  renderSearch(at, maybe([
    byName({ ports: [80, 443], vulnerabilities: [named("CVE-2999-1", { says: "before build 7\u202e", exploited: { since: "2026-12-20", action: "a", ransomware: false } }), named("CVE-2999-2")], exploited: 1 }),
    byName({ product: "PostgreSQL", version: undefined, ports: [5432], vulnerabilities: Array.from({ length: 30 }, (_, i) => named(`CVE-2999-${100 + i}`)), total: 130 }),
  ], [cve("CVE-2999-9")]));
  const part = await list(/^Not known yet \(132\)/);
  expect(part.textContent).toContain("It isn't clear whether the versions on this device have these.");
  const [nginx, postgres] = software(part);
  const first = nginx!.querySelector(".software__head")!.textContent;
  expect(first).toContain("2 vulnerabilities have been reported in it without clear versions. On ports 80 and 443.");
  expect(first).toContain("One of them is known to be exploited elsewhere.");
  const second = postgres!;
  expect(second.textContent).toContain("It doesn't tell its version. 130 vulnerabilities in it became known in the last 90 days. On port 5432.");
  expect(second.querySelector(".software__head")!.textContent).not.toContain("exploited");
  for (const fold of part.querySelectorAll("details")) expect(fold.open).toBe(false);
  // Only the likely one counts.
  expect(screen.getByRole("link", { name: "Vulnerabilities 1" })).toBeDefined();

  await user.click(within(part).getByText("Show all 2"));
  expect(cells(await line("CVE-2999-1"))[4]).toMatch(/^December 20/);
  expect(facts(await opened("CVE-2999-1"))["Versions, says the vendor"]).toBe("before build 7\\u202e");
  expect(facts(await opened("CVE-2999-2"))).not.toHaveProperty("Versions, says the vendor");

  await user.click(within(second).getByText("Show all 130"));
  expect(idsIn(second)).toHaveLength(10);
  expect(second.textContent).not.toContain("And 100 more");
  await user.click(within(second).getByRole("button", { name: "Show 20 more" }));
  expect(idsIn(second).at(-1)).toBe("CVE-2999-129");
  expect([...second.querySelectorAll("tr")].at(-1)!.textContent).toBe("And 100 more");
});

test("a single one that nobody can tell is said as one", async () => {
  renderSearch(at, maybe([byName({ exploited: 1 }), byName({ product: "PostgreSQL", version: undefined })]));
  const text = (await list(/^Not known yet \(2\)/)).textContent;
  expect(text).toContain("One vulnerability has been reported in it without clear versions.");
  expect(text).toContain("It's known to be exploited elsewhere.");
  expect(text).toContain("One vulnerability in it became known in the last 90 days.");
  expect(text).toContain("Show it");
});

test("what nobody can tell about the device's own system has no port", async () => {
  const user = userEvent.setup();
  renderSearch(at, maybe([byName({ product: "ExtremeXOS", version: "30.7.1.1", ports: [], vulnerabilities: [named("CVE-2999-1", { openPorts: [] })] })]));
  const [own] = software(await list(/^Not known yet/)) as [HTMLElement];
  expect(own.querySelector(".software__head")!.textContent!.trim()).toBe("ExtremeXOS 30.7.1.1One vulnerability has been reported in it without clear versions.");
  await user.click(within(own).getByText("Show it"));
  await opened("CVE-2999-1");
  await user.click(within(own).getByRole("button", { name: /^Suppress/ }));
  expect(within(own).queryByLabelText("Where")).toBeNull();
  expect(within(own).getByLabelText("For how long")).toBeDefined();
});

test("if there's nothing that nobody can tell, the page doesn't mention it", async () => {
  renderSearch(at, showing([cve("CVE-2999-1")]));
  await list(/^Likely/);
  expect(screen.queryByRole("region", { name: /^Not known yet/ })).toBeNull();
});

test("one that nobody can tell is suppressed like any other", async () => {
  const user = userEvent.setup();
  const api = createSampleApi();
  const suppress = vi.spyOn(api, "suppress");
  renderSearch(at, api);
  const part = await list(/^Not known yet \(29\)/);
  await user.click(within(part).getByText("Show all 2"));
  await opened("CVE-2999-20002");
  await user.click(within(part).getByRole("button", { name: "Suppress CVE-2999-20002" }));
  await user.click(within(part).getByRole("button", { name: "Suppress it" }));
  expect(await screen.findByText("CVE-2999-20002 is suppressed.")).toBeDefined();
  // Nobody knows yet whether it's there, so it comes back after a while.
  const { port, expires } = suppress.mock.calls[0]![0];
  expect(port).toBeUndefined();
  expect(Math.round((expires!.getTime() - Date.now()) / 86_400_000)).toBe(90);
  await list(/^Not known yet \(28\)/);
  expect((await opened("CVE-2999-20002")).textContent).toContain("No version on the device is known to have it at the moment.");
});

test("who may only read can't suppress what nobody can tell", async () => {
  renderSearch(at, maybe([byName()]), fakeAuth({ signedIn: { role: "viewer" } }));
  const part = await list(/^Not known yet/);
  await userEvent.click(within(part).getByText("Show it"));
  await opened("CVE-2999-1");
  expect(within(part).queryByRole("button", { name: /^Suppress/ })).toBeNull();
});

test("only the tab itself asks what nobody can tell, and says so if that fails", async () => {
  const user = userEvent.setup();
  const ask = vi.fn(async (): Promise<SoftwareByName[]> => { throw new Error("broken"); });
  renderSearch("/device/dev_02", { ...showing([cve("CVE-2999-1")]), vulnerabilitiesByName: ask });
  await user.click(await screen.findByRole("link", { name: "Vulnerabilities 1" }));
  expect(await list(/^Likely \(1\)/)).toBeDefined();
  await waitFor(() => expect(screen.getByRole("button", { name: /again/i })).toBeDefined(), { timeout: 10_000 });
  ask.mockResolvedValue([byName()]);
  await user.click(screen.getByRole("button", { name: /again/i }));
  await list(/^Not known yet \(1\)/);
}, 15_000);

test("no other tab asks what nobody can tell", async () => {
  const ask = vi.fn(async (): Promise<SoftwareByName[]> => []);
  renderSearch("/device/dev_02/services", { ...showing([cve("CVE-2999-1")]), vulnerabilitiesByName: ask });
  await screen.findByRole("link", { name: "Vulnerabilities 1" });
  expect(ask).not.toHaveBeenCalled();
});

test("only offers the ports where nobody has suppressed it", async () => {
  const user = userEvent.setup();
  renderSearch(at, maybe([byName({ ports: [80, 443], vulnerabilities: [named("CVE-2999-1", { openPorts: [443] })] })]));
  const part = await list(/^Not known yet/);
  await user.click(within(part).getByText("Show it"));
  await opened("CVE-2999-1");
  await user.click(within(part).getByRole("button", { name: "Suppress CVE-2999-1" }));
  expect(within(part).getAllByRole("option").map((o) => o.textContent)).toContain("Only on port 443");
  expect(within(part).queryByRole("option", { name: "Only on port 80" })).toBeNull();
  expect(within(part).getByRole<HTMLSelectElement>("combobox", { name: "For how long" }).value).toBe("90");
});

test("a known exploit behind a proxy is marked separately from the device's own software", async () => {
  const worst = [
    { id: "CVE-2999-10001", severity: "critical", software: ["Example 1"], passedOn: true },
    { id: "CVE-2999-10002", severity: "high", software: ["Example 2"] },
  ];
  renderSearch("/device/dev_02/timeline", {
    timeline: async () => ({ entries: [{ at: new Date(), kind: "exploited", worst, total: 2 }] }),
  });
  await screen.findByText(/exploited elsewhere/);
  const text = document.querySelector(".timeline__what")?.textContent;
  expect(text).toContain("Example 1 (passed on by this proxy) and CVE-2999-10002 (high) in Example 2");
  expect(text).not.toContain("Is likely affected");
});
