import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { createSampleApi } from "../data/sample";
import type { Breakdown, FacetReport } from "../data/types";
import { renderSearch } from "../testing";

const parsed = { normalized: "", alternatives: [], errors: [], warnings: [] };
const showing = (breakdown: Breakdown, devices = 10) => ({ report: async (): Promise<FacetReport> => ({ parsed, devices, breakdown }) });

test("one filter is a ranking, with numbers that can be read and followed", async () => {
  renderSearch("/report?q=site%3AWarehouse&by=vendor");
  await screen.findByRole("heading", { level: 1, name: "12 devices by vendor" });
  const table = screen.getByRole("table", { name: "Devices by vendor" });
  const [first] = within(table).getAllByRole("row").slice(1);
  expect(first!.textContent).toBe("Meridian Telecom325%");
  expect(within(first!).getByRole("link").getAttribute("href")).toBe(
    `/?${new URLSearchParams({ q: 'site:Warehouse vendor:"Meridian Telecom"' })}`,
  );
});

test("starts with ports, and offers only filters that can be counted, each once", async () => {
  const user = userEvent.setup();
  const app = renderSearch("/report?q=");
  await screen.findByRole("heading", { name: "47 devices by open port" });
  const then = screen.getByLabelText<HTMLSelectElement>("Then by");
  await waitFor(() => expect(within(then).getByRole("option", { name: "vendor" })).toBeTruthy());
  expect(within(then).queryByRole("option", { name: "net" })).toBeNull();
  expect(within(then).queryByRole("option", { name: "port" })).toBeNull();
  await user.selectOptions(then, "site");
  await screen.findByRole("table", { name: "Devices by open port and site" });
  expect(app.location()).toBe("/report?q=&by=port&by=site&size=10");
  await user.selectOptions(screen.getByLabelText("By"), "vendor");
  await screen.findByRole("table", { name: "Devices by vendor and site" });
});

test("an empty first part says which filter it has no value for", async () => {
  // The server doesn't name a filter that it has nothing to say about.
  const rows = [
    { value: "2026-01-01", devices: 3, query: "", parts: { filter: "", more: false, rows: [] } },
    { value: "2026-02-01", devices: 3, query: "", parts: { filter: "site", more: false, rows: [{ value: "Lab", devices: 1, query: "", parts: { filter: "port", more: false, rows: [{ value: "22", devices: 1, query: "" }] } }] } },
  ];
  renderSearch("/report?q=&by=first_seen&by=site&by=port", showing({ filter: "first_seen", more: false, rows }));
  await screen.findByText("None of them has a value for site.");
});

test("a part that no query finds isn't a link, because an empty one finds everything", async () => {
  const row = { value: "2026-01-01", devices: 3, query: "" };
  const parts = { filter: "product", more: false, rows: [{ ...row, value: "nginx" }] };
  for (const [at, breakdown, name] of [
    ["by=vendor", { filter: "vendor", more: false, rows: [row] }, "Devices by vendor"],
    ["by=first_seen", { filter: "first_seen", more: false, rows: [row] }, "Devices by when they were first seen"],
    ["by=vendor&by=product", { filter: "vendor", more: false, rows: [{ ...row, parts }] }, "Devices by vendor and product"],
  ] as const) {
    renderSearch(`/report?q=status%3Aactive&${at}`, showing({ ...breakdown, rows: [...breakdown.rows] }));
    expect(await screen.findAllByLabelText(new RegExp(`^${name}`))).toBeTruthy();
    expect([...document.querySelectorAll("a")].filter((a) => a.getAttribute("href") === "/?q=")).toEqual([]);
    cleanup();
  }
});

test("two filters are a grid, and each field leads to its devices", async () => {
  renderSearch("/report?q=&by=site&by=port");
  const table = await screen.findByRole("table", { name: "Devices by site and open port" });
  const headers = within(table).getAllByRole("columnheader").map((h) => h.textContent);
  const lab = within(table).getByRole("rowheader", { name: "Lab" }).closest("tr")!;
  const cell = within(lab).getAllByRole("cell")[headers.indexOf("3389") - 1]!;
  expect(cell.textContent).toBe("3");
  expect(within(cell).getByRole("link").getAttribute("href")).toBe(`/?${new URLSearchParams({ q: "site:Lab port:3389" })}`);
  // Nothing isn't a number to look into.
  expect(within(within(lab).getAllByRole("cell")[headers.indexOf("9100") - 1]!).queryByRole("link")).toBeNull();
});

test("three filters are a grid for each value of the first", async () => {
  renderSearch("/report?q=&by=site&by=vendor&by=port&size=5");
  const warehouse = await screen.findByRole("region", { name: "site Warehouse" });
  expect(within(warehouse).getByRole("heading").textContent).toBe("Warehouse 12");
  expect(screen.getByText(/A device can have several of them, or none/)).toBeTruthy();
  expect(within(warehouse).getByRole("table", { name: "Devices by vendor and open port" })).toBeTruthy();
  expect(screen.queryAllByLabelText("Then by")).toHaveLength(2);
});

test("a time is a chart, whose numbers are in a table too", async () => {
  renderSearch("/report?q=&by=first_seen", {
    ...showing({
      filter: "first_seen",
      more: false,
      rows: [
        { value: "", until: "2026-03-01T00:00:00Z", devices: 2, query: "z" },
        { value: "2026-03-01T00:00:00Z", until: "2026-03-08T00:00:00Z", devices: 4, query: "a" },
        { value: "2026-03-08T00:00:00Z", until: "", devices: 1, query: "b" },
      ],
    }),
  });
  const chart = await screen.findByRole("figure", { name: "Devices by when they were first seen" });
  const column = within(chart).getByRole("link", { name: "Mar 1, 2026 to Mar 8, 2026: 4 devices" });
  expect(column.getAttribute("href")).toBe("/?q=a");
  expect(within(chart).getByRole("link", { name: "From Mar 8, 2026: 1 device" })).toBeTruthy();
  const rows = within(within(chart).getByRole("table")).getAllByRole("row").map((r) => r.textContent);
  // What has no start or no end stands for any length, so it's apart from the others, and always named.
  expect([...chart.querySelectorAll(".columns__open .columns__label")].map((l) => l.textContent)).toEqual(["Before Mar 1", "From Mar 8"]);
  expect(rows).toEqual(["WhenDevices", "Before Mar 1, 20262", "Mar 1, 2026 to Mar 8, 20264", "From Mar 8, 20261"]);
  expect(screen.queryByText(/A device can have several of them, or none/)).toBeNull();
});

test("the sample cuts time into stretches that cover every device once", async () => {
  const api = createSampleApi();
  const { devices, breakdown } = await api.report({ query: "status:active,stale,provisional", filters: ["first_seen"], size: 25 });
  expect(breakdown!.rows.length).toBeLessThanOrEqual(25);
  expect(breakdown!.rows.reduce((sum, r) => sum + r.devices, 0)).toBe(devices);
  const busiest = breakdown!.rows.toSorted((a, b) => b.devices - a.devices)[0]!;
  expect((await api.count({ query: busiest.query, facets: [] })).devices).toBe(busiest.devices);
});

test("the sample cuts every part in the same places, with an open stretch for what's far off", async () => {
  const { breakdown } = await createSampleApi().report({ query: "", filters: ["vendor", "ssl.cert.expires"], size: 10 });
  const [first, ...others] = breakdown!.rows.map((row) => row.parts!.rows.map(({ value, until }) => [value, until]));
  expect(others.length).toBeGreaterThan(3);
  for (const other of others) expect(other).toEqual(first);
  expect(first!.at(-1)![1]).toBe(""); // some certificates never expire
  expect(first!.slice(1).every(([value], i) => value === first![i]![1])).toBe(true);
});

test("what's in the address is checked", async () => {
  const report = vi.fn(createSampleApi().report);
  renderSearch("/report?q=&by=port&by=port&by=site&by=vendor&by=tag&size=1000", { report });
  await screen.findByRole("heading", { level: 1, name: "47 devices by open port, site, and vendor" });
  expect(report.mock.calls[0]![0]).toEqual({ query: "", filters: ["port", "site", "vendor"], size: 10 });
});

test("a query with mistakes, and a filter that nothing has a value for, say so", async () => {
  renderSearch("/report?q=country%3AUS&by=port");
  expect((await screen.findByRole("alert")).textContent).toContain("There's no country: filter here");
});

test("nothing to break down is no empty chart", async () => {
  renderSearch("/report?q=site%3AWarehouse&by=ssh.fingerprint", showing({ filter: "ssh.fingerprint", rows: [], more: false }));
  await screen.findByRole("heading", { name: "None of them has a value for ssh.fingerprint" });
});

test("hostile values are only text", async () => {
  const evil = "<img src=x onerror=alert(1)>\u202e";
  const row = { value: evil, devices: 1, query: "q" };
  const grid = { ...row, parts: { filter: "product", more: false, rows: [row] } };
  renderSearch("/report?q=&by=http.title&by=product&by=version", showing({ filter: "http.title", more: true, rows: [{ ...grid, parts: { filter: "product", more: false, rows: [grid] } }] }));
  await screen.findByText(/^There are more values/);
  expect(document.querySelector("main img")).toBeNull();
  expect(document.body.innerHTML).not.toContain("\u202e");
});
