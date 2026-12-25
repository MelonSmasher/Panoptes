import { screen, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { createSampleApi } from "../data/sample";
import type { Device, ProbableMaker } from "../data/types";
import { renderSearch } from "../testing";
import { evidence } from "./Maker";

const tank = await createSampleApi().device("dev_02");
const theirs: ProbableMaker = { name: "Example Networks", sign: "title", said: "Example OS" };
const mac = (last: string, more: Partial<Device["macs"][number]>): Device["macs"][number] => ({ mac: `02:00:5e:00:53:${last}`, randomized: false, reports: [], ...more });
const show = (macs: Device["macs"]) => renderSearch("/device/dev_02", { device: async () => ({ ...tank, macs }) });
const madeBy = async () => (await screen.findByText("Made by", { selector: "dt" })).nextElementSibling as HTMLElement;

test("a maker that isn't certain is only probable, says why, and has a filter of its own", async () => {
  show([mac("01", { probably: theirs }), mac("02", { probably: theirs })]);
  const fact = await madeBy();
  expect(fact.textContent).toBe('Probably Example NetworksWhyIts MAC address is one of theirs with one bit changed, as with many routers and access points.It has a web page called "Example OS".');
  expect(within(fact).getByRole("link", { name: "Example Networks" }).getAttribute("href")).toContain("vendor.probably%3A%22Example+Networks%22");
  expect(screen.queryByText(/randomized by the device/)).toBeNull();
});

test("a company whose parts are in others' devices isn't the maker, and the page says so", async () => {
  show([mac("01", { vendor: "Example Radio Technology", partBy: "Example Radio" })]);
  expect((await madeBy()).textContent).toBe("Not knownIts network part is from Example Radio, whose parts are in devices of many brands.");
});

test("two such parts are named in one sentence", async () => {
  show([mac("01", { vendor: "Example Radio Technology", partBy: "Example Radio" }), mac("02", { vendor: "Example Radio Technology", partBy: "Example Radio" }), mac("03", { vendor: "Sample Boards", partBy: "Sample Boards" })]);
  expect((await madeBy()).textContent).toBe("Not knownIts network parts are from Example Radio and Sample Boards, and theirs are in devices of many brands.");
});

test("who made it goes before who made its network part", async () => {
  renderSearch("/device/dev_02", { device: async () => ({ ...tank, macs: [mac("01", { vendor: "Example Radio Technology", partBy: "Example Radio" })], facts: { maker: { value: "Tamarind", several: [], probably: false, from: "itself", reasons: [] } } }) });
  expect((await madeBy()).textContent).toBe("Tamarind");
});

test("who an address is registered to isn't who made the device", async () => {
  show([mac("01", { probably: theirs }), { ...mac("02", { vendor: "Tamarind Storage" }), mac: "00:00:5e:00:53:02" }]);
  expect((await screen.findByText("MAC", { selector: "dt" })).nextElementSibling!.textContent).toMatch(/Registered to Tamarind Storage$/);
  expect(screen.queryByText("Made by", { selector: "dt" })).toBeNull();
  expect(screen.getByText("MAC addresses").closest("section")!.textContent).toContain("Probably Example Networks");
});

test("without either, nothing is said", async () => {
  show([mac("01", { randomized: true })]);
  await screen.findByText("Type", { selector: "dt" });
  expect(screen.queryByText("Made by", { selector: "dt" })).toBeNull();
  expect(screen.queryByText(/Registered to/)).toBeNull();
});

test("each sign is a sentence, and one that's new is shown as it is", () => {
  const signs = ["vendor", "upnp.manufacturer", "upnp.model", "upnp.type", "lldp.description", "snmp.object_id", "snmp.description", "title", "cert", "gateway", "routes"];
  for (const sign of signs) expect(evidence({ name: "Example", sign, said: "X-1" }), sign).toMatch(/^(It|An|Another|Over) .+\.$/);
  expect(evidence({ name: "Example", sign: "smoke", said: "X-1" })).toBe('smoke is "X-1".');
  expect(evidence({ name: "Example", sign: "smoke", said: "" })).toBe("smoke.");
});
