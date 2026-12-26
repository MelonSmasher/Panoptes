// Checks every page for what keeps people out who use a keyboard or a screen reader. Colors and
// sizes need a real browser, so they aren't checked here.

import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import axe from "axe-core";
import { createMemoryRouter } from "react-router";
import { beforeAll, expect, test, vi } from "vitest";
import { App, createQueryClient } from "../App";
import "../pages/search/testing"; // for what jsdom lacks
import { createServices } from "../services";
import { registeredPages } from "../shell/pages";
import { routes } from "../shell/router";
import { pages } from "./pages";

// The app decides whether to show made-up devices when it's loaded.
vi.hoisted(() => vi.stubEnv("VITE_SAMPLE", "true"));

beforeAll(() => {
  document.documentElement.lang = "en"; // as in index.html
  HTMLCanvasElement.prototype.getContext = () => null; // jsdom has none, and says so each time
});

const off = { enabled: false };

/** The app's client, which tries as often as ever, but doesn't wait for a second or two in between. With nearly every page here, that adds up. */
function impatient() {
  const queries = createQueryClient();
  const defaults = queries.getDefaultOptions();
  queries.setDefaultOptions({ ...defaults, queries: { ...defaults.queries, retryDelay: 0 } });
  return queries;
}

/** Opens the app at an address, and waits until it has everything. */
async function open(at: string, heading: string | RegExp, as = "sam") {
  sessionStorage.setItem("panoptes.sample-session", as);
  const router = createMemoryRouter(routes(registeredPages()), { initialEntries: [at] });
  render(<App services={createServices()} router={router} queries={impatient()} />);
  await screen.findAllByRole("heading", { name: heading }, { timeout: 10_000 });
  await waitFor(() => expect(document.querySelector("[aria-busy='true']")).toBeNull());
}

async function problems(): Promise<string[]> {
  const { violations } = await axe.run(document, {
    runOnly: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"],
    rules: { "color-contrast": off, "link-in-text-block": off, "target-size": off },
  });
  return violations.flatMap((v) => v.nodes.map((node) => `${v.id}: ${node.html}`));
}

/** What nobody can know, so no page may say it. Somebody would act on it at night. */
const claims = [
  // A version has a vulnerability that's used against others. Nobody has looked whether it was used here.
  /being exploited|Exploited: CVE|(Has|Have) (a )?vulnerabilit/,
  // It wasn't seen. Whether it's gone, only the device itself knows, or a switch about a cable.
  /\bGone\b(?! since)|\bIs gone\b|as gone, because/,
  // Not at sites where nobody looks.
  /look again from time to time/,
  // It's the last 24 hours, and at eight in the morning that's something else.
  /New today|new today/,
  // A switch only sees the port that leads to an access point. The device can be plugged into that one.
  /\b(is|are) on Wi-Fi\b/,
  // Without a cable, there can be a way that nobody reports, and one that's known may not take over.
  /\b(will|would) (go|be) (offline|down)\b|\b(aren't|isn't|not) affected\b|\bredundant\b|\bstays? online\b/,
];

test.each(pages)("%s works without a mouse or a screen, and claims nothing that nobody knows", { timeout: 20_000 }, async (at, heading) => {
  await open(at, heading);
  await waitFor(() => expect(screen.queryByText(/^Loading|^Looking…/)).toBeNull(), { timeout: 10_000 });
  expect(await problems()).toEqual([]);
  expect(claims.filter((claim) => claim.test(document.body.textContent!))).toEqual([]);
});

test("so does a screenshot, once it's large", { timeout: 20_000 }, async () => {
  await open("/images?q=hostname:tank", /with images$/);
  fireEvent.click(screen.getByRole("button", { name: /^Enlarge/ }));
  screen.getByRole("dialog", { name: "Port 443 of tank" });
  expect(await problems()).toEqual([]);
});

// What would be isn't what is, so it's said for as long as it's shown. On the map, and on the pages of a switch and its ports.
test.each([
  ["/map/site_office", undefined, "sw-office"],
  ["/map/site_office", /^sw-lab/, "the cable to sw-lab"],
  ["/device/dev_sw_office/network", undefined, "sw-office"],
  ["/device/dev_sw_office/network", /^Gi1\/0\/2, up/, "port Gi1/0/2"],
])("%s says who'd be cut off, %s", { timeout: 60_000 }, async (at, chosen, what) => {
  // The machine can be busy. None of this is about how long it takes.
  const patient = { timeout: 15_000 };
  await open(at, /./);
  if (chosen) fireEvent.click(await screen.findByRole("button", { name: chosen }, patient));
  fireEvent.click(await screen.findByRole("button", { name: "What if I pull this?" }, patient));
  const said = await screen.findByRole("region", { name: `If you pull ${what}` }, patient);
  await waitFor(() => expect(said.textContent).toMatch(/^(At least|\d+ devices?|No device|sw-lab may be cut off)/), patient);
  expect(document.activeElement).toBe(said);
  screen.getByText(`If you pull ${what}`);
  expect(await problems()).toEqual([]);
  expect(claims.filter((claim) => claim.test(document.body.textContent!))).toEqual([]);
  fireEvent.click(screen.getByRole("button", { name: "Put it back" }));
  expect(screen.queryByText(`If you pull ${what}`)).toBeNull();
  expect(document.activeElement).toBe(screen.getByRole("button", { name: "What if I pull this?" }));
});

// Lists that are too long, names of 67 characters, and many sites.
test.each(["/", "/?q=", "/device/dev_57/services", "/map/site_office", "/monitor/events", "/settings/eyes", "/settings/ranges", "/settings/people"])("%s does too with far more on it", { timeout: 30_000 }, async (at) => {
  await open(at, /./, "full");
  await waitFor(() => expect(screen.queryByText(/^Loading|^Looking…/)).toBeNull(), { timeout: 10_000 });
  expect(await problems()).toEqual([]);
});

// Nothing answers. Each page has to say so, and not that there's nothing.
test.each([...new Set(pages.map(([at]) => at.replace(/[?&](by|compare|search)=[^&]*/g, "")))].filter((at) => at !== "/settings/account"))("%s says what's wrong if nothing answers", { timeout: 30_000 }, async (at) => {
  await open(at, /./, "broken");
  await screen.findAllByRole("alert", {}, { timeout: 15_000 });
  expect(screen.getAllByRole("alert").map((a) => a.textContent).join(" ")).toMatch(/isn't running|doesn't answer/);
  expect(await problems()).toEqual([]);
});
