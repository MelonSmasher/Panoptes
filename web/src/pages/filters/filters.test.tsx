import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test } from "vitest";
import { page, renderApp } from "../../test/render";
import { SearchApiProvider } from "../search/data/context";
import { createSampleApi } from "../search/data/sample";
import { parseQuery } from "../search/data/sample/parse";
import type { Filter, SearchApi } from "../search/data/types";
import { termFor } from "../search/query/build";
import "../search/testing";
import FiltersPage, { exampleOf, listedValues, rules } from "./FiltersPage";

function renderFilters(overrides: Partial<SearchApi> = {}) {
  const api = { ...createSampleApi(), ...overrides };
  renderApp([page("/filters", () => <SearchApiProvider value={api}><FiltersPage /></SearchApiProvider>)], { at: "/filters" });
}

const group = (name: string) => screen.findByRole("region", { name });

test("has every filter, under what it's about", async () => {
  renderFilters();
  const all = await createSampleApi().filters();
  const names = async (title: string) => within(await group(title)).getAllByRole("listitem").map((li) => li.id);
  expect(await names("The device")).toEqual(all.filter((f) => f.subject === "device").map((f) => f.name));
  expect(await names("Its addresses")).toEqual(["ip", "net", "aspace"]);
  expect(await names("Its services")).toContain("mdns.service");
});

test("says what each filter looks for in one sentence", async () => {
  for (const { name, doc } of await createSampleApi().filters()) expect(`${name}: ${doc}`).not.toMatch(/\. |.{190}/);
});

test("switch ports and vulnerabilities have groups of their own", async () => {
  const [some] = await createSampleApi().filters();
  const filters: Filter[] = [
    { ...some!, name: "vlan", subject: "location" },
    { ...some!, name: "vuln.kev", subject: "vulnerability" },
  ];
  renderFilters({ filters: async () => filters });
  expect(within(await group("Where it's plugged in")).getByRole("heading", { name: /^vlan/ })).toBeTruthy();
  expect(within(await group("Its vulnerabilities")).getByRole("heading", { name: /^vuln\.kev/ })).toBeTruthy();
  expect(screen.queryByRole("region", { name: "The device" })).toBeNull();
});

test("says what a filter takes, and shows it in use", async () => {
  renderFilters();
  const row = within(await group("The device")).getByRole("heading", { name: /^first_seen/ }).closest("li")!;
  expect(row.textContent).toContain("Takes <, <=, > and >= too.");
  expect(within(row).getByRole("link").getAttribute("href")).toBe("/?q=first_seen%3A%3C7d");
  const status = within(await group("The device")).getByRole("heading", { name: "status" }).closest("li")!;
  expect(status.textContent).toContain("Takes here, as far as known; not seen lately; or known only by address.");
  expect(within(status).getByRole("link").getAttribute("href")).toBe("/?q=status%3A%22not+seen+lately%22");
});

test("lists types, protocols, systems, statuses and sources in the words people read", async () => {
  renderFilters();
  const device = await group("The device");
  const services = await group("Its services");

  const types = within(device).getByRole("heading", { name: /^device\.type/ }).closest("li")!;
  expect(types.textContent).toContain("access point");
  expect(types.textContent).toContain("camera");
  expect(types.textContent).toContain("power equipment");
  expect(types.textContent).not.toMatch(/\b(WAP|webcam|power-device|storage-misc|VoIP phone)\b/);

  const os = within(device).getByRole("heading", { name: "os" }).closest("li")!;
  expect(os.textContent).toContain("Cisco IOS");
  expect(os.textContent).toContain("Red Hat Enterprise Linux");
  expect(os.textContent).toContain("VMware ESXi");
  expect(os.textContent).not.toMatch(/\b(cisco-ios|red-hat|esxi)\b/);
  expect(within(os).getByRole("link").getAttribute("href")).toBe("/?q=os%3ALinux");

  const proxy = within(device).getByRole("heading", { name: "reverse_proxy" }).closest("li")!;
  expect(proxy.textContent).toContain("Takes yes, no, Caddy, HAProxy, Ingress NGINX, Kong, Nginx Proxy Manager, Traefik, or Varnish.");

  const protocol = within(services).getByRole("heading", { name: /^protocol/ }).closest("li")!;
  expect(protocol.textContent).toContain("Remote Desktop");
  expect(protocol.textContent).toContain("Web over TLS");
  expect(protocol.textContent).not.toMatch(/\b(rdp|http\+ssl|mssql|jetdirect)\b/);
  expect(protocol.textContent!.match(/\bMail\b(?! over TLS)/g)).toHaveLength(1);
  expect(protocol.textContent!.match(/\bMail over TLS\b/g)).toHaveLength(1);
  expect(within(protocol).getByRole("link").getAttribute("href")).toBe("/?q=protocol%3ASSH");

  const source = within(services).getByRole("heading", { name: "source" }).closest("li")!;
  expect(source.textContent).toContain("Takes announced or open.");
  expect(within(source).getByRole("link").getAttribute("href")).toBe("/?q=source%3Aannounced");
});

test("finds a filter by its name, its other names, or what it's about", async () => {
  const user = userEvent.setup();
  renderFilters();
  const find = await screen.findByLabelText("Find a filter");
  const found = () => screen.queryAllByRole("heading", { level: 3 }).map((h) => h.querySelector("code")?.textContent);
  await user.type(find, "port:");
  await waitFor(() => expect(found()).toContain("port"));
  await user.clear(find);
  await user.type(find, "domain hostname");
  await waitFor(() => expect(found()).toEqual(["hostname"]));
  await user.clear(find);
  await user.type(find, "zeppelin");
  await screen.findByRole("heading", { name: "No filter is about that" });
});

test("every example and every listed value is a query without mistakes", async () => {
  const all = await createSampleApi().filters();
  const examples = [...rules.map((r) => r.query), ...all.map(exampleOf)];
  for (const query of examples) expect([query, parseQuery(query).parsed.errors]).toEqual([query, []]);
  for (const filter of all) {
    for (const word of listedValues(filter)) {
      const query = termFor(filter.name, word);
      expect([query, parseQuery(query).parsed.errors]).toEqual([query, []]);
    }
  }
});
