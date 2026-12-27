import { expect, test } from "vitest";
import { createSampleApi } from "../data/sample";
import type { Service } from "../data/types";
import { alike } from "./alike";

const web = (await createSampleApi().device("dev_02")).services.find((s) => s.port === 443)!;
const at = (ip: string, more: Partial<Service> = {}): Service => ({ ...web, key: `${ip} ${more.port ?? 443}`, ip, screenshot: undefined, ...more });
const keys = (services: Service[], chosen?: (s: Service) => boolean) => alike(services, chosen).map(({ service, all }) => [service.key, all.length]);

test("the same answer at several addresses is one, whatever changes with each of them", () => {
  const hash = (value: string) => web.fields.map((f) => (f.filter === "hash" ? { ...f, value } : f));
  const leadsTo = (ip: string) => ({ page: { status: 301, title: "Moved", location: `https://${ip}/` } });
  expect(keys([at("192.0.2.1", { fields: hash("1") }), at("192.0.2.10", { fields: hash("2"), lastSeen: new Date(0), data: "another time" })])).toEqual([["192.0.2.1 443", 2]]);
  expect(keys([at("192.0.2.1", leadsTo("192.0.2.1")), at("192.0.2.10", leadsTo("192.0.2.10"))])).toEqual([["192.0.2.1 443", 2]]);
  // They lead to one place, which is the first one's own.
  expect(keys([at("192.0.2.1", leadsTo("192.0.2.1")), at("192.0.2.10", leadsTo("192.0.2.1"))])).toHaveLength(2);
});

test("whatever somebody would want to know keeps them apart", () => {
  const others: Partial<Service>[] = [{ port: 8443 }, { version: "0" }, { noLogin: !web.noLogin }, { certificate: undefined }, { page: { status: 200, title: "Another" } }, { fields: web.fields.slice(1) }];
  for (const other of others) expect([other, keys([at("192.0.2.1"), at("192.0.2.2", other)]).length]).toEqual([other, 2]);
  // Each announcement is one of its own.
  expect(keys([at("", { key: "a", source: "passive", ip: undefined }), at("", { key: "b", source: "passive", ip: undefined })])).toHaveLength(2);
});

test("the one that a link leads to stands for the others, or one with a picture", () => {
  const all = [at("192.0.2.1"), at("192.0.2.2", { screenshot: web.screenshot ?? { url: "/x", taken: new Date(), text: "" } }), at("192.0.2.3")];
  expect(keys(all)).toEqual([["192.0.2.2 443", 3]]);
  expect(keys(all, (s) => s.ip === "192.0.2.3")).toEqual([["192.0.2.3 443", 3]]);
});
