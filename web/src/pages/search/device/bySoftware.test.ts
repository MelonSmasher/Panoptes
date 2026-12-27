import { expect, test } from "vitest";
import type { Update, Vulnerability, VulnerableService } from "../data/vulnerabilities";
import { bySoftware, titleOf, whatItEnds } from "./bySoftware";

const on = (port: number, more: Partial<VulnerableService> = {}): VulnerableService => ({
  ip: "192.0.2.10", port, transport: "tcp", product: "OpenSSH", version: "9.6p1", likely: true, caveats: [], platformUnknown: false, nvdVersions: [], vendorVersions: [], evidence: "", ...more,
});
const cve = (id: string, ...matches: VulnerableService[]): Vulnerability => ({ id, severity: "high", description: "", matches });
const update = (more: Partial<Update> = {}): Update => ({ product: "OpenSSH", version: "9.6p1", atLeast: "9.8", later: false, vulnerabilities: 1, exploited: 0, critical: 0, unrepaired: 0, ports: [22], ...more });
const said = (all: ReturnType<typeof bySoftware>) => all.map((s) => [s.product, s.ports, s.vulnerabilities.map((v) => v.id)]);

test("the same version on two ports is two things to update if the server says so", () => {
  const found = [cve("CVE-1", on(22), on(2222)), cve("CVE-2", on(2222))];
  expect(said(bySoftware(found, () => true, [update(), update({ ports: [2222] })]))).toEqual([["OpenSSH", [22], ["CVE-1"]], ["OpenSSH", [2222], ["CVE-1", "CVE-2"]]]);
  // Without an update, there's nothing that tells them apart.
  expect(said(bySoftware(found, () => true))).toEqual([["OpenSSH", [22, 2222], ["CVE-1", "CVE-2"]]]);
});

test("a service may write its name in another way than the update", () => {
  expect(said(bySoftware([cve("CVE-1", on(22, { product: "openssh" }))], () => true, [update()]))).toEqual([["OpenSSH", [22], ["CVE-1"]]]);
});

test("what no update is known for comes after the others, and what the device runs itself is apart", () => {
  const itself = on(0, { system: "snmp" });
  expect(said(bySoftware([cve("CVE-1", itself, on(8022)), cve("CVE-2", on(22))], () => true, [update()]))).toEqual([["OpenSSH", [22], ["CVE-2"]], ["OpenSSH", [], ["CVE-1"]], ["OpenSSH", [8022], ["CVE-1"]]]);
});

test("only the services that count are looked at", () => {
  expect(said(bySoftware([cve("CVE-1", on(22, { likely: false }), on(80, { product: "nginx" }))], (m) => m.likely))).toEqual([["nginx", [80], ["CVE-1"]]]);
});

test("says how many an update ends, and how bad they are", () => {
  const worst: Vulnerability = { ...cve("CVE-1"), severity: "critical", exploited: { since: "", action: "", ransomware: false } };
  const ends = (more: Partial<Update>, listed: Vulnerability[] = []) => whatItEnds(update(more), listed);
  expect(ends({ vulnerabilities: 1 })).toBe("Ends the only one.");
  expect(ends({ vulnerabilities: 66, critical: 1, exploited: 1 }, [worst])).toBe("Ends 66, one of them critical and exploited.");
  // The one that's exploited isn't the critical one.
  expect(ends({ vulnerabilities: 66, critical: 1, exploited: 1 })).toBe("Ends 66, one of them critical and one exploited.");
  expect(ends({ vulnerabilities: 1200, critical: 13 })).toBe("Ends 1,200, 13 of them critical.");
  expect(ends({ vulnerabilities: 2, critical: 2 })).toBe("Ends 2, all of them critical.");
  expect(ends({ vulnerabilities: 5, unrepaired: 2 })).toBe("Ends 3 of 5. No repair is known for the other 2.");
  expect(ends({ vulnerabilities: 1, exploited: 1, atLeast: undefined })).toBe("It has one, which is exploited.");
});

test("what a distribution repairs is its package, and never the makers' next version", () => {
  const title = (more: Partial<Update>) => titleOf({ product: "OpenSSH", version: "9.6p1", update: update(more) });
  const from = { name: "openssh", distribution: "Ubuntu" };
  expect(title({ from, atLeast: "1:9.6p1-3ubuntu13.9" })).toBe("Update OpenSSH 9.6p1 to openssh 1:9.6p1-3ubuntu13.9 from Ubuntu");
  expect(title({ from, atLeast: undefined })).toBe("Install Ubuntu's updates for openssh");
  expect(title({ atLeast: undefined })).toBe("No version that repairs OpenSSH 9.6p1 is known");
  expect(title({ atLeast: "10.1", later: true })).toBe("Update OpenSSH 9.6p1 to a version after 10.1");
});

test("what comes with the firmware is one thing to update, and one that attackers use stays by itself", () => {
  const web = { product: "nginx", version: "1.8.1" };
  const [ssh, old] = [on(22), on(443, web)];
  const both: Vulnerability = { ...cve("CVE-2", ssh, old), severity: "critical" };
  const found = [both, cve("CVE-1", ssh), cve("CVE-3", old), cve("CVE-4", on(80, { product: "Apache httpd", version: "2.4.54" }))];
  const firmware = "yes" as const;
  const updates = [
    update({ product: "Apache httpd", version: "2.4.54", ports: [80], firmware, exploited: 1 }),
    update({ firmware, vulnerabilities: 2, critical: 1 }),
    update({ ...web, ports: [443], firmware, vulnerabilities: 2, critical: 1 }),
  ];
  const all = bySoftware(found, () => true, updates);
  expect(all.map((s) => [titleOf(s), s.ports, s.vulnerabilities.map((v) => v.id)])).toEqual([
    ["Apache httpd 2.4.54 comes with its firmware", [80], ["CVE-4"]],
    ["OpenSSH 9.6p1 and nginx 1.8.1 come with its firmware", [22, 443], ["CVE-2", "CVE-1", "CVE-3"]],
  ]);
  // The one that both have counts once.
  const { update: one, vulnerabilities, parts } = all[1]!;
  expect(whatItEnds({ ...one!, atLeast: undefined }, vulnerabilities, parts!.length > 1)).toBe("They have 3, one of them critical.");
  // However many attackers use, each has its own.
  const three = updates.map((u) => ({ ...u, exploited: 1 }));
  expect(bySoftware(found, () => true, three).map(titleOf)).toEqual(["Apache httpd 2.4.54 comes with its firmware", "OpenSSH 9.6p1 comes with its firmware", "nginx 1.8.1 comes with its firmware"]);
  // One piece of software has nothing to be put together with.
  expect(bySoftware(found, () => true, updates.slice(0, 2)).map(titleOf)).toEqual(["Apache httpd 2.4.54 comes with its firmware", "OpenSSH 9.6p1 comes with its firmware", "nginx 1.8.1"]);
  const parted = (n: number) => titleOf({ product: "", version: "", parts: Array.from({ length: n }, (_, i) => `p${i + 1}`) });
  expect([parted(3), parted(5)]).toEqual(["p1, p2, and p3 come with its firmware", "p1, p2, and 3 more come with its firmware"]);
  // Two ports with the same version are one name.
  expect(bySoftware([cve("CVE-1", on(22), on(2222))], () => true, [update({ firmware }), update({ firmware, ports: [2222] })]).map(titleOf)).toEqual(["OpenSSH 9.6p1 comes with its firmware"]);
});

test("on storage, people can have installed it themselves", () => {
  const title = (more: Partial<Update>) => titleOf({ product: "nginx", version: "1.24.0", update: update({ firmware: "maybe", ...more }) });
  expect(title({ atLeast: "1.26.2" })).toBe("Update its firmware, or nginx 1.24.0 to 1.26.2");
  expect(title({ atLeast: "1.26.1", later: true })).toBe("Update its firmware, or nginx 1.24.0 to a version after 1.26.1");
  expect(title({ atLeast: undefined })).toBe("nginx 1.24.0 comes with its firmware, or has its own update");
  expect(title({ from: { name: "openssh", distribution: "Debian" }, atLeast: undefined })).toBe("Install Debian's updates for openssh");
});
