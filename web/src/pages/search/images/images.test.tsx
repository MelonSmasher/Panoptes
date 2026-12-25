import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { createSampleApi } from "../data/sample";
import { Thumbnail } from "../parts/Screenshot";
import { findEditor, renderSearch, resultsFor, strayImages, type } from "../testing";

const images = (query: string) => `/images?${new URLSearchParams({ q: query })}`;
const heading = (n: number) => screen.findByRole("heading", { level: 1, name: `${n} ${n === 1 ? "device" : "devices"} with images` });
const enlarge = () => screen.getAllByRole("button", { name: /^Enlarge/ });

test("shows the screenshots of what a search finds, and nothing else of it", async () => {
  renderSearch(images("site:warehouse"));
  await heading(5);
  expect(enlarge().map((b) => b.getAttribute("aria-label"))).toContain("Enlarge the screenshot of port 80 of cam-dock-1");
  // A search about services only has the pictures of those.
  expect(screen.queryByRole("link", { name: "prn-labels" })).toBeNull();
  for (const img of document.querySelectorAll<HTMLImageElement>(".images img")) {
    expect([img.alt, img.getAttribute("loading")]).toEqual(["", "lazy"]);
  }
  expect(screen.getByRole("link", { name: "Back to the devices" }).getAttribute("href")).toBe("/?q=site%3Awarehouse");
});

test("a picture is small until somebody asks for it, and then says what's in it and from when", async () => {
  renderSearch(images("hostname:tank"));
  await heading(1);
  expect(screen.queryByText(/Tamarind Station\ntank/)).toBeNull();
  fireEvent.click(enlarge()[0]!);
  const dialog = screen.getByRole("dialog", { name: "Port 443 of tank" });
  expect(within(dialog).getByRole("img", { name: "The web page on port 443 of tank" })).toBeTruthy();
  expect(dialog.textContent).toMatch(/How the web page looked on [A-Z]\w+ \d+/);
  expect(dialog.textContent).toContain("Tamarind Station");
  expect(within(dialog).getByRole("link", { name: "See the device's services" }).getAttribute("href")).toMatch(/^\/device\/dev_02\/services#svc_/);
  fireEvent.click(within(dialog).getByRole("button", { name: "Close" }));
  expect(screen.queryByRole("dialog")).toBeNull();
});

test("a device with more pictures than a result has leads to all of them", async () => {
  const sample = createSampleApi();
  renderSearch(images("hostname:tank"), {
    async search(request) {
      const found = await sample.search(request);
      const [hit] = found.hits;
      const one = hit!.services.find((s) => s.service.screenshot)!;
      const services = [1, 2, 3, 4].map((n) => ({ ...one, matched: true, service: { ...one.service, key: `s${n}`, port: 8000 + n } }));
      return { ...found, hits: [{ ...hit!, services, serviceCount: 13 }] };
    },
  });
  await heading(1);
  expect(enlarge()).toHaveLength(4);
  expect(screen.getByRole("link", { name: "All web pages of tank" }).getAttribute("href")).toBe("/device/dev_02");
});

test("the filters and the query bar stay with the images", async () => {
  const { location } = renderSearch(images(""));
  const facet = await screen.findByRole("link", { name: /^Osprey Vision/ });
  expect(facet.getAttribute("href")).toBe("/images?q=vendor%3A%22Osprey+Vision%22");
  fireEvent.click(facet);
  await heading(2);
  const editor = await findEditor();
  type(editor, "login");
  fireEvent.submit(screen.getByRole("search"));
  await waitFor(() => expect(location()).toBe("/images?q=login"));
});

test("the long list of a filter counts devices with images too", async () => {
  const count = vi.fn(createSampleApi().count);
  renderSearch(images(""), { count });
  await screen.findByRole("heading", { level: 1, name: /with images$/ });
  const more = screen.getAllByRole("button", { name: /^More…/ })[0]!;
  fireEvent.click(more);
  await waitFor(() => expect(count).toHaveBeenCalled());
  expect(count.mock.calls.at(-1)![0].query).toBe("has_screenshot:true");
});

test("says how to get some if there are none, and leads to the devices", async () => {
  renderSearch(images("vendor:corvid"));
  await screen.findByRole("heading", { name: "No screenshots here" });
  expect(screen.getByRole("link", { name: "See the devices instead" }).getAttribute("href")).toBe("/?q=vendor%3Acorvid");
});

test("a query with mistakes says so", async () => {
  renderSearch(images("country:US"));
  await screen.findByRole("heading", { name: "This query needs fixing" });
});

test("what a page wrote into its picture is only text", async () => {
  renderSearch(images("evil"));
  await heading(1);
  fireEvent.click(enlarge()[0]!);
  const dialog = screen.getByRole("dialog");
  expect(dialog.textContent).toContain("Type your Panoptes password to unlock it");
  expect(dialog.textContent).toContain("\\u202e<img src=x onerror=alert(4)>\\u202c");
  expect(dialog.querySelectorAll("img")).toHaveLength(1);
  expect(document.querySelector("main script, main input[type=password]")).toBeNull();
  expect(strayImages()).toEqual([]);
  expect(document.body.textContent).not.toMatch(/[\u202a-\u202e\u2066-\u2069\u200b]/);
});

test("a picture that's gone says so", async () => {
  renderSearch(images("hostname:tank"));
  await heading(1);
  fireEvent.error(document.querySelector(".images img")!);
  expect(screen.getByText("The screenshot isn't there any more. The next scan takes another.")).toBeTruthy();
  expect(screen.queryByRole("button", { name: /^Enlarge/ })).toBeNull();
});

test("the next picture is shown, even if the one before it was gone", () => {
  const screenshot = (url: string) => <Thumbnail screenshot={{ url, taken: new Date(), text: "" }} port={80} device="tank" />;
  const { container, rerender } = render(screenshot("/first"));
  fireEvent.error(container.querySelector("img")!);
  expect(screen.queryByRole("button")).toBeNull();
  rerender(screenshot("/second"));
  expect(screen.getByRole("button", { name: "Enlarge the screenshot of port 80 of tank" })).toBeTruthy();
  expect(container.querySelector("img")!.getAttribute("src")).toBe("/second");
});

test("results have the picture next to what a service said, and lead to all of them", async () => {
  renderSearch(resultsFor('"paper trays"'));
  await screen.findByRole("heading", { level: 1, name: /^2 devices/ });
  const [card] = screen.getAllByRole("article");
  expect(within(card!).getByRole("button", { name: /^Enlarge the screenshot of port 80 of prn-/ })).toBeTruthy();
  expect(within(card!).getByText(/^Reads/).textContent).toContain("Paper trays Tray 1");
  expect(screen.getByRole("link", { name: "Images" }).getAttribute("href")).toBe("/images?q=%22paper+trays%22");
});

test("an installation without screenshots has no link to them", async () => {
  const filters = (await createSampleApi().filters()).filter((f) => f.name !== "has_screenshot");
  renderSearch(resultsFor("vendor:osprey"), { filters: async () => filters });
  await screen.findByRole("link", { name: "Break it down" });
  expect(screen.queryByRole("link", { name: "Images" })).toBeNull();
});

test("the device page has them on its first tab, and with each service", async () => {
  renderSearch("/device/dev_02");
  const answers = await screen.findByRole("region", { name: "What answers" });
  // Next to what the port said.
  const picture = within(answers).getByRole("button", { name: "Enlarge the screenshot of port 443 of tank" });
  expect(picture.closest("article")!.textContent).toMatch(/^443nginx/);
  expect(enlarge()).toHaveLength(1);
  fireEvent.click(screen.getByRole("link", { name: /^Services/ }));
  const service = await screen.findByRole("region", { name: "Port 443, http" });
  expect(within(service).getByRole("button", { name: "Enlarge the screenshot of port 443 of tank" })).toBeTruthy();
  expect(service.textContent).toContain("Tamarind Station");
});
