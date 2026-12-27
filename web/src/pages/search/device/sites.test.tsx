import { cleanup, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test } from "vitest";
import { createSampleApi } from "../data/sample";
import type { WebSite } from "../data/types";
import { openService, renderSearch } from "../testing";

const day = 86_400_000;
const site = (name: string, more: Partial<WebSite> = {}): WebSite => ({ name: `${name}.example.com`, secure: true, status: 200, title: name.toUpperCase(), certificateExpires: new Date(Date.now() + 90 * day), certificateForAnother: false, alsoAt: [], ...more });

async function show(sites: WebSite[], port = 443) {
  const device = await createSampleApi().device("dev_02");
  const services = device.services.filter((s) => s.port === 443).map((s) => ({ ...s, port, sites }));
  renderSearch("/device/dev_02/services", { device: async () => ({ ...device, services }) });
  const line = (await screen.findByRole("button", { name: `${port}/tcp` })).closest("tr")!.textContent;
  await openService(`Port ${port}, http`);
  const list = (await screen.findByRole("heading", { name: "Sites" })).parentElement!;
  const rows = () => within(list).getAllByRole("listitem").map((li) => [li.querySelector("a")!.textContent, ...[...li.querySelectorAll("p")].map((p) => p.textContent)]);
  return { line, list, rows };
}

test("a web server has its sites below its port, what's wrong first", async () => {
  const { line, list, rows } = await show([
    site("a"), site("b", { status: 401, title: undefined }), site("c", { status: 302, title: undefined, leadsTo: "https://sso.example.com/login" }), site("i", { status: 302, title: "302 Found", leadsTo: "/login" }), site("j", { status: 302, leadsTo: "mailto:it@example.com" }),
    site("d", { status: 502, title: undefined }), site("e", { status: 500 }), site("f", { certificateExpires: new Date(Date.now() - 3 * day) }), site("g", { certificateForAnother: true }),
    site("h", { alsoAt: [{ ip: "192.0.2.11" }, { ip: "192.0.2.12", device: { id: "dev_9", name: "second" } }] }),
  ]);
  expect(rows()).toEqual([
    ["d.example.com", "The proxy answers, the site behind it doesn't"], ["e.example.com", "Answers with error 500", "E"], ["f.example.com", "Its certificate expired 3 days ago", "F"], ["g.example.com", "Its certificate is for another name", "G"],
    ["a.example.com", "A"], ["b.example.com", "Asks for a login"], ["c.example.com", "Leads to sso.example.com"], ["h.example.com", "H", "At 192.0.2.10, 192.0.2.11 and 192.0.2.12, second"], ["i.example.com", "Leads to /login"], ["j.example.com", "Leads to mailto:it@example.com"],
  ]);
  expect(list.querySelectorAll(".entry__alarm")).toHaveLength(4);
  // That some have a problem is there before anybody opens it.
  expect(line).toContain("4 of 10 sites with a problem");
  expect(screen.getByRole("link", { name: "a.example.com" }).getAttribute("href")).toBe("https://a.example.com/");
  expect(screen.getByRole("link", { name: "second" }).getAttribute("href")).toBe("/device/dev_9");
});

test("names without a site are below the sites, and nobody counts them", async () => {
  const none = (name: string) => site(name, { status: 502, title: undefined, noSite: true });
  const { line, list, rows } = await show([none("y"), site("a"), none("x"), site("b")]);
  expect(rows()).toEqual([["a.example.com", "A"], ["b.example.com", "B"]]);
  expect(list.lastElementChild!.textContent).toBe("The proxy has no site for these, or their server doesn't answer: y.example.com, x.example.com");
  expect(list.querySelector(".entry__alarm")).toBeNull();
  expect(line).toContain("2 sites");
  cleanup();
  const only = await show([none("x")]);
  expect(only.list.textContent).toBe("SitesThe proxy has no site for this one, or its server doesn't answer: x.example.com");
  expect(only.line).not.toContain("site");
});

test("with many sites, the rest is behind a button", async () => {
  const { line, rows } = await show(Array.from({ length: 32 }, (_, i) => site(`n${String(i).padStart(2, "0")}`, { secure: false, certificateExpires: undefined })), 8080);
  expect(rows()).toHaveLength(12);
  expect(line).toContain("32 sites");
  expect(screen.getByRole("link", { name: "n00.example.com" }).getAttribute("href")).toBe("http://n00.example.com:8080/");
  await userEvent.click(screen.getByRole("button", { name: "Show the other 20" }));
  expect(rows()).toHaveLength(32);
});

test("a web server with one site only says so once something is wrong with it", async () => {
  expect((await show([site("a")])).line).not.toContain("site");
  cleanup();
  expect((await show([site("a", { status: 503 })])).line).toContain("1 site with a problem");
});
