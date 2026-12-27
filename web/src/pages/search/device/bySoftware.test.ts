import { expect, test } from "vitest";
import type { Update, Vulnerability, VulnerableService } from "../data/vulnerabilities";
import { bySoftware, whatItEnds } from "./bySoftware";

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
