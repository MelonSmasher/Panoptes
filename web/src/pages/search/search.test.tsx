import { Code, ConnectError } from "@connectrpc/connect";
import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, test, vi } from "vitest";
import { createSampleApi } from "./data/sample";
import type { SearchApi } from "./data/types";
import { findEditor, renderSearch, resultsFor, strayImages, type } from "./testing";

/** The number of devices comes first, and then what was asked for. */
const count = (n: number) => screen.findByRole("heading", { level: 1, name: new RegExp(`^${n} ${n === 1 ? "device" : "devices"}( |$)`) });
const cards = () => screen.getAllByRole("article");

describe("the home page", () => {
  test("says how many devices there are, and has searches to start with", async () => {
    renderSearch("/");
    await screen.findByRole("heading", { level: 1, name: "Panoptes knows 51 devices" });
    const some = within(screen.getByRole("list", { name: "Searches to start with" }));
    const { devices } = await createSampleApi().count({ query: "new:true", facets: [] });
    expect(devices).toBeGreaterThan(0);
    expect((await some.findByRole("link", { name: `New in 24 hours, ${devices}` })).getAttribute("href")).toBe("/?q=new%3Atrue");
    expect(some.getByRole("link", { name: "port:22" }).getAttribute("href")).toBe("/?q=port%3A22");
    expect(some.getByRole("link", { name: "All filters" }).getAttribute("href")).toBe("/filters");
  });

  test("every search to start with finds something in the sample, and is one that the server takes", async () => {
    renderSearch("/");
    const some = await screen.findByRole("list", { name: "Searches to start with" });
    const queries = within(some).getAllByRole("link").flatMap((a) => new URL(a.getAttribute("href")!, "http://x").searchParams.get("q") ?? []);
    expect(queries).toHaveLength(6);
    for (const query of queries) {
      const { devices } = await createSampleApi().count({ query, facets: [] });
      expect([query, devices > 0]).toEqual([query, true]);
    }
  });

  test("on the first day everything has just been found, and that's not called new", async () => {
    const sample = createSampleApi();
    // How many devices there are, how many of them are from the last 24 hours, and how many the server calls new.
    const count = (all: number, young: number, fresh: number): SearchApi["count"] => async (request, signal) => {
      const devices = request.query === "new:true" ? fresh : request.query.startsWith("first_seen:<24h") ? young : all;
      return { ...(await sample.count(request, signal)), devices };
    };
    const first = async (...n: [number, number, number]) => {
      renderSearch("/", { ...sample, count: count(...n) });
      const link = await screen.findByRole("link", { name: /new since|New in 24 hours, / });
      const said = [link.textContent, link.getAttribute("href")];
      cleanup();
      return said;
    };
    expect(await first(1041, 1041, 0)).toEqual(["1,041 found, nothing new since", "/?q="]);
    expect(await first(1041, 1041, 3)).toEqual(["New in 24 hours, 3", "/?q=new%3Atrue"]);
    expect(await first(1041, 40, 0)).toEqual(["New in 24 hours, 0", "/?q=new%3Atrue"]);
  });

  test("leads to the first device instead, as long as there's none", async () => {
    renderSearch("/", createSampleApi(Date.now(), true));
    await screen.findByRole("heading", { level: 1, name: "Nothing to search yet" });
    expect(screen.getByLabelText("Name")).toBeTruthy();
    expect(screen.queryByRole("search")).toBeNull();
    expect(screen.queryByText("Saved searches")).toBeNull();
    expect(screen.queryByText("Needs a look")).toBeNull();
  });
});

describe("the query bar", () => {
  test("slash moves to it, unless something is being typed", async () => {
    renderSearch("/device/dev_02");
    const view = await findEditor();
    const tag = await screen.findByLabelText("New tag");

    tag.focus();
    expect(fireEvent.keyDown(tag, { key: "/" })).toBe(true);
    expect(document.activeElement).toBe(tag);

    tag.blur();
    expect(fireEvent.keyDown(document.body, { key: "/" })).toBe(false);
    expect((view.root as ShadowRoot).activeElement).toBe(view.contentDOM);

    // In the bar itself, a slash is just a slash.
    expect(fireEvent.keyDown(view.contentDOM, { key: "/" })).toBe(true);
  });

  test("enter runs the search", async () => {
    const app = renderSearch("/");
    const view = await findEditor();
    type(view, "vendor:tamarind");
    fireEvent.keyDown(view.contentDOM, { key: "Enter", keyCode: 13 });
    await count(1);
    expect(app.location()).toBe("/?q=vendor%3Atamarind");
    expect((await findEditor()).state.doc.toString()).toBe("vendor:tamarind");
  });

  test("colors a filter by what it's about", async () => {
    renderSearch(resultsFor("vendor:x net:192.0.2.0/24 port:22 nope:1"));
    const view = await findEditor();
    await waitFor(() => expect(view.dom.querySelector(".q-name.q-on-device")?.textContent).toBe("vendor:"));
    expect(view.dom.querySelector(".q-name.q-on-binding")?.textContent).toBe("net:");
    expect(view.dom.querySelector(".q-name.q-on-service")?.textContent).toBe("port:");
    expect(view.dom.querySelector(".q-name.q-on-unknown")?.textContent).toBe("nope:");
  });

  test("underlines mistakes, and counts them", async () => {
    renderSearch(resultsFor("country:US port:22"));
    const view = await findEditor();
    await waitFor(() => expect(view.dom.querySelector(".q-error")?.textContent).toBe("country"));
    expect(screen.getByRole("button", { name: "1 mistake" })).toBeTruthy();
    expect(within(screen.getByRole("alert")).getByRole("link", { name: "See every filter" }).getAttribute("href")).toBe("/filters");
    expect(screen.getByRole("heading", { level: 1, name: "Search results" })).toBeTruthy();
  });

  test.each(["port:22", "country:US", ""])("the explanation of %j leads to every filter", async (query) => {
    const user = userEvent.setup();
    renderSearch(resultsFor(query));
    await user.click(await screen.findByRole("button", { name: /^(Explain|1 mistake)$/ }));
    const panel = screen.getByRole("region", { name: "What this query means" });
    expect((await within(panel).findByRole("link", { name: "See every filter" })).getAttribute("href")).toBe("/filters");
  });

  test("explains what the query means, until Escape", async () => {
    const user = userEvent.setup();
    renderSearch(resultsFor("port:445 -port:23 vendor:tamarind"));
    await user.click(await screen.findByRole("button", { name: "Explain" }));

    const panel = screen.getByRole("region", { name: "What this query means" });
    await waitFor(() => expect(panel.textContent).toContain("a service matches port:445"));
    expect(panel.textContent).toContain("no service matches port:23");
    expect(panel.textContent).toContain("the device matches last_seen:<30d (added unless you say otherwise)");

    await user.keyboard("{Escape}");
    expect(screen.queryByRole("region", { name: "What this query means" })).toBeNull();
  });

  test("explains what a switch port or a service's vulnerabilities have to match", async () => {
    const user = userEvent.setup();
    const sample = createSampleApi();
    const term = (text: string) => ({ text, filter: text.split(":")[0]!, implied: false });
    const parse = async (query: string) => ({
      ...(await sample.parse(query)),
      alternatives: [
        {
          device: [],
          present: [
            { subject: "location" as const, terms: [term("switch:sw-1"), term("vlan:20")] },
            { subject: "service" as const, terms: [term("port:443")], present: [{ subject: "vulnerability" as const, terms: [term("vuln.kev:true")] }], absent: [] },
            { subject: "service" as const, terms: [], present: [], absent: [{ subject: "vulnerability" as const, terms: [term("vuln.cvss:>9")] }] },
          ],
          absent: [{ subject: "location" as const, terms: [term("vlan:30")] }],
        },
      ],
    });
    renderSearch(resultsFor("port:443"), { ...sample, parse });
    await user.click(await screen.findByRole("button", { name: "Explain" }));
    const panel = screen.getByRole("region", { name: "What this query means" });
    await waitFor(() => expect(within(panel).getAllByRole("listitem").length).toBeGreaterThan(1));
    expect(within(panel).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "the same switch port matches all of switch:sw-1 vlan:20",
      "a service matches port:443 and has a vulnerability that matches vuln.kev:true",
      "a service has no vulnerability that matches vuln.cvss:>9",
      "no switch port matches vlan:30",
    ]);
  });
});

describe("results", () => {
  test("show the device, and what it said that matched", async () => {
    renderSearch(resultsFor("brightleaf port:631"));
    await count(3);
    const card = cards().find((c) => within(c).queryByRole("link", { name: "prn-front-desk" }))!;
    const link = within(card).getByRole("link", { name: "prn-front-desk" });
    expect(link.getAttribute("href")).toMatch(/^\/device\/dev_/);
    expect(within(card).getByText("192.0.2.21")).toBeTruthy();
    expect(card.querySelector("mark")?.textContent).toBe("Brightleaf");
    // It's here now, which is nothing to point out.
    expect(within(card).queryByText(/^Not seen|^Last seen/)).toBeNull();
  });

  test("show what answers on each port, and the certificates that have expired", async () => {
    renderSearch(resultsFor("ssl.cert.expired:true"));
    await count(1);
    const [card] = cards();
    const ports = within(card!).getAllByRole("row").map((r) => [...r.children].map((cell) => cell.textContent));
    // The one that was searched for comes first, and those with nothing to say come in one row at the end.
    expect(ports[0]).toEqual(["443", "nginx 1.24.0", "Northgate Gateway – Sign in. Certificate: expired 41 days ago"]);
    expect(within(card!).getByRole("link", { name: "443, which matched, likely affected by a vulnerability that's exploited elsewhere" }).className).toBe("plate plate--hit plate--bad");
  });

  test("find software, titles and names on certificates", async () => {
    const api = createSampleApi();
    const found = async (query: string) => (await api.count({ query, facets: [] })).devices;
    expect(await found("product:grafana")).toBe(1);
    expect(await found('title:"sign in" port:443')).toBe(2);
    expect(await found("ssl.cert.subject.cn:example.com")).toBe(1);
    expect(await found("ssl.cert.pubkey.bits:<2048")).toBe(0);
    expect(await found("product:redis port:22")).toBe(0); // on two services, not one
  });

  test("clicking a value narrows the search", async () => {
    const user = userEvent.setup();
    const app = renderSearch(resultsFor("port:631"));
    const facets = await screen.findByRole("complementary", { name: "Narrow the search" });
    await user.click(within(facets).getByRole("link", { name: /^Warehouse/ }));
    await count(1);
    expect(app.location()).toBe("/?q=port%3A631+site%3AWarehouse");
    // It's in the query now, so there's nothing left to click.
    expect(within(facets).queryByRole("link", { name: /^Warehouse/ })).toBeNull();
  });

  test("what a search leaves out stays left out after a click", async () => {
    const sample = createSampleApi();
    const search: SearchApi["search"] = async (...request) => {
      const found = await sample.search(...request);
      return { ...found, parsed: { ...found.parsed, toNarrow: "-(product:nginx)" } };
    };
    renderSearch("/?q=-product%3Anginx", { search });
    const facets = await screen.findByRole("complementary", { name: "Narrow the search" });
    const [first] = within(facets).getAllByRole("link");
    expect(new URL(first!.getAttribute("href")!, "http://x").searchParams.get("q")).toMatch(/^-\(product:nginx\) \S+:/);
    expect(screen.getByRole("link", { name: "Images" }).getAttribute("href")).toBe("/images?q=-%28product%3Anginx%29");
  });

  test("a facet shows five values, and the rest when asked", async () => {
    const user = userEvent.setup();
    renderSearch(resultsFor(""));
    const vendors = await screen.findByRole("region", { name: "Vendors" });
    expect(within(vendors).getAllByRole("listitem")).toHaveLength(5);
    await user.click(within(vendors).getByRole("button", { name: /More/ }));
    await waitFor(() => expect(within(vendors).getAllByRole("listitem").length).toBeGreaterThan(5));
    await user.click(within(vendors).getByRole("button", { name: /Fewer/ }));
    expect(within(vendors).getAllByRole("listitem")).toHaveLength(5);
  });

  test("come in pages", async () => {
    const user = userEvent.setup();
    const app = renderSearch(resultsFor("visitor:true,false"));
    await screen.findByText("Page 1 of 2");
    expect(screen.queryByRole("link", { name: "Previous" })).toBeNull();
    await user.click(screen.getByRole("link", { name: "Next" }));
    await screen.findByText("Page 2 of 2");
    expect(app.location()).toBe("/?q=visitor%3Atrue%2Cfalse&page=2");
  });

  test("a page past the end leads back", async () => {
    renderSearch(resultsFor("", 99));
    expect((await screen.findByRole("link", { name: "Back to the first page" })).getAttribute("href")).toBe("/?q=");
  });

  test("say that older devices were left out, and include them", async () => {
    const user = userEvent.setup();
    const app = renderSearch(resultsFor("hostname:old-laptop-1"));
    await screen.findByRole("heading", { name: "No device matches" });
    await user.click(screen.getByRole("link", { name: "Search older devices too" }));
    await count(1);
    expect(app.location()).toBe("/?q=hostname%3Aold-laptop-1+status%3Aactive%2Cstale%2Cprovisional");
    expect(screen.queryByText(/Seen in the last/)).toBeNull();
  });

  test("a query with mistakes says how to fix each one", async () => {
    renderSearch(resultsFor("country:US port:>1,2"));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("There's no country: filter here, unlike in Shodan.");
    expect(alert.textContent).toContain("LAN equivalents are site:, vlan: and vendor:");
    expect(alert.textContent).toContain("port: can't mix values and comparisons in one list.");
  });

  test("an address that one device holds opens its page", async () => {
    const app = renderSearch(resultsFor("198.51.100.41"));
    await screen.findByRole("heading", { level: 1, name: "cam-dock-1" });
    expect(app.location()).toMatch(/^\/device\/dev_/);
  });

  test("a failed search can be tried again", async () => {
    const user = userEvent.setup();
    const search = vi.fn(createSampleApi().search);
    search.mockRejectedValueOnce(new ConnectError("the index is down", Code.Internal));
    renderSearch(resultsFor("port:631"), { search });
    expect((await screen.findByRole("alert")).textContent).toMatch(/the index is down/i);
    await user.click(screen.getByRole("button", { name: "Try again" }));
    await count(3);
  });

  test("hostile names and banners are only ever text", async () => {
    renderSearch(resultsFor("evil"));
    await count(1);
    const [card] = cards();
    expect(card!.querySelector("script, iframe")).toBeNull();
    expect(strayImages()).toEqual([]);
    expect(card!.textContent).toContain("<img src=x onerror=alert(1)>\\u200b");
    expect(card!.textContent).toContain('evil\\u200b"/><script> 1\\u202e0.9');
    expect(card!.textContent).toContain("<img src=x onerror=alert(2)> \\u202egnitteS\\u202c");
    expect(within(card!).getByRole("heading").textContent).toBe("Free Wi-Fi \\u202egnp.tesni\\u202c");
    expect(document.body.textContent).not.toMatch(/[\u202a-\u202e\u2066-\u2069\u200b]/);
  });
});
