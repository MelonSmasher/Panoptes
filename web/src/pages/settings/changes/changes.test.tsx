import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, test, vi } from "vitest";
import { fakeAuth } from "../../../test/render";
import { createSampleSettings } from "../data/sample";
import type { ChangeEntry } from "../data/types";
import { renderSettings } from "../testing";
import { detailWords, furtherDetails, kindName, kindOf, sentenceOf, shortName } from "./words";

/** What the log says, a line for each entry. */
async function rows() {
  await waitFor(() => expect(document.querySelector(".log__who")).toBeTruthy());
  return screen.getAllByRole("listitem").flatMap((li) => {
    const who = li.querySelector(".log__who");
    return who ? [`${who.textContent}: ${[...li.querySelectorAll(".log__what > p, .log__what summary")].map((p) => p.textContent!.trim()).join(" | ")}`] : [];
  });
}

const entry = (more: Partial<ChangeEntry>): ChangeEntry => ({ id: "c", at: new Date(), by: "user", user: { id: "u", name: "sam" }, from: "", action: "site.created", objectId: "s", objectName: "Annex", details: [], ...more });
const showing = (...entries: Partial<ChangeEntry>[]) => ({ changes: vi.fn(async () => ({ entries: entries.map((e, i) => entry({ id: `c${i}`, ...e })), actions: ["site.created", "user.created"] })) });

test("says who did what, to what, and from where", async () => {
  renderSettings("/settings/changes");
  await screen.findByRole("heading", { level: 1, name: "Log of changes" });
  const all = await rows();
  expect(all.slice(0, 10)).toEqual([
    "sam: Signed in",
    "ash: Changed the range 203.0.113.0/24 | Minutes between sweeps from 30 to 15, ports: 2 added and 1 removed",
    "robin: Changed what's said about tank | Tags: 1 added, notes changed",
    "robin: Gave several devices the tag voip | 15 devices",
    "Somebody: Couldn't sign in 212 more times within the hour, with names that nobody has. 40 tries to sign in weren't even checked, because there were too many",
    "Somebody: Couldn't sign in as ash",
    "robin: Suppressed a vulnerability of gw-office | Vulnerability CVE-2999-10003, reason false positive, until 2027-01-31",
    "ash: Made a token for an eye | Site Warehouse",
    "ash: Downloaded what a search found | Format csv, one row for each device, 64 devices",
    // The name is said already, and more than a few details are folded away.
    "ash: Added the switch sw-warehouse | 7 details",
  ]);
  expect(all).toContain("sam: Gave robin another role | Role from Viewer to Editor");
  expect(screen.getByText("198.51.100.77")).toBeTruthy();
  // What devices and people call things can be hostile.
  expect(document.querySelector("main b")).toBeNull();
  expect(document.body.textContent).not.toContain("\u202e");
});

test("older ones come when they're asked for, back to a command on the server", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/changes");
  await user.click(await screen.findByRole("button", { name: "Show earlier changes" }));
  await waitFor(async () => expect((await rows()).slice(-2)).toEqual(["On the server: Made sam the owner | Owner from lee to sam", "sam: Set up this installation"]));
  expect(screen.queryByRole("button", { name: "Show earlier changes" })).toBeNull();
});

describe("the filters", () => {
  test("are in the address, and go down to one action", async () => {
    const user = userEvent.setup();
    const changes = vi.fn(createSampleSettings().changes);
    const app = renderSettings("/settings/changes", { api: { changes } });
    await rows();
    expect(screen.queryByLabelText("What was done")).toBeNull();
    await user.selectOptions(screen.getByLabelText("About"), "People, and signing in");
    await user.selectOptions(await screen.findByLabelText("What was done"), "Another role");
    await user.selectOptions(screen.getByLabelText("Who"), "sam");
    await waitFor(async () => expect(await rows()).toEqual(["sam: Gave robin another role | Role from Viewer to Editor"]));
    expect(changes.mock.calls.at(-1)![0]).toMatchObject({ kind: "user", action: "user.role_changed", user: "user_sam" });
    expect(app.location()).toBe("/settings/changes?kind=user&action=user.role_changed&by=user_sam");
    // Another kind has other actions.
    await user.selectOptions(screen.getByLabelText("About"), "Sites");
    await screen.findByRole("heading", { name: "Nothing in the log matches these filters" });
    expect(app.location()).toBe("/settings/changes?kind=site&by=user_sam");
    await user.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(app.location()).toBe("/settings/changes");
  });

  test("can be one thing, whatever was done to it", async () => {
    const user = userEvent.setup();
    const app = renderSettings("/settings/changes");
    await user.click(await screen.findByRole("button", { name: "sw-warehouse" }));
    await waitFor(async () => expect(await rows()).toHaveLength(1));
    expect(app.location()).toBe("/settings/changes?kind=switch&object=switch_warehouse&name=sw-warehouse");
    expect(screen.getByText(/^Only about/).textContent).toBe("Only about sw-warehouse.");
    await user.click(screen.getByRole("button", { name: "Show all of them" }));
    expect(app.location()).toBe("/settings/changes?kind=switch");
  });
});

test("something that's gone, or that a newer server does, still has a line", async () => {
  renderSettings("/settings/changes", {
    api: showing({ user: undefined }, { action: "garden.watered", objectId: "" }, { action: "site.common_ports_changed", objectId: "", objectName: "" }, { by: "nobody", action: "user.sign_in_failed", objectId: "", objectName: "" }, { by: "nobody", action: "worker.site_by_itself", objectId: "w", objectName: "w" }, { by: "nobody", action: "gear.goes_out_by_itself", objectId: "", objectName: "network gear" }),
  });
  expect(await rows()).toEqual([
    "Somebody who's gone: Added the site Annex",
    "sam: Garden watered: Annex",
    "sam: Changed the common ports of every site",
    "Somebody: Couldn't sign in, with a name that nobody has",
    "Panoptes: Has w scan only where its firewall guard lets it",
    "Panoptes: Takes network gear out of service by itself from now on, after 2 weeks without a sign",
  ]);
  // Without an ID there's nothing to narrow it down to.
  expect(screen.getAllByRole("button", { name: "Annex" })).toHaveLength(1);
});

test("every action and every kind has words of its own", async () => {
  const { actions } = await createSampleSettings().changes({});
  expect(actions.length).toBeGreaterThan(50);
  for (const action of actions) {
    const said = sentenceOf(entry({ action }));
    expect([action, said]).not.toEqual([action, expect.stringMatching(/_|: \{\}/)]);
    expect(shortName(action)).toMatch(/^[A-Z][^_]+$/);
    expect(kindName(kindOf(action))).toMatch(/^[A-Z][^_]+$/);
    // A kind without words is only capitalized, such as "Range offer" for range_offer.
    expect(kindName(kindOf(action)).toLowerCase()).not.toBe(kindOf(action).replaceAll("_", " "));
  }
});

test.each([
  [{ kind: "became", before: "", after: "Office" }, "site Office, which it didn't have"],
  [{ kind: "became", before: "Office", after: "" }, "site Office is gone"],
  [{ kind: "count", added: 0, removed: 1200 }, "site: 1,200 removed"],
  [{ kind: "different" }, "site changed"],
] as const)("a detail: %o", (detail, words) => expect(detailWords({ name: "site", ...detail })).toBe(words));

test.each([
  ["", "virtual machine on VMware", "said to be a virtual machine on VMware"],
  ["virtual machine on VMware", "no virtual machine", "said to be no virtual machine, and before that a virtual machine on VMware"],
  ["virtual machine", "", "no longer said to be a virtual machine"],
])("whether it's a virtual machine, from %o to %o", (before, after, words) => expect(detailWords({ name: "virtual", kind: "became", before, after })).toBe(words));

test("says how often somebody couldn't confirm who they are", () => {
  const failed = entry({ action: "user.confirmation_failed", objectName: "sam" });
  expect(sentenceOf(failed)).toBe("Couldn't confirm being {}");
  const often = { ...failed, details: [{ name: "more", kind: "is", value: "3" }, { name: "client", kind: "is", value: "192.0.2.7" }] } satisfies typeof failed;
  expect(sentenceOf(often)).toBe("Couldn't confirm being {} 3 more times within the hour");
  // The sentence has the number already, so it isn't said again below it.
  expect(furtherDetails(often).map((d) => d.name)).toEqual(["client"]);
});

test("it's only for administrators", async () => {
  renderSettings("/settings/changes", { auth: fakeAuth({ signedIn: { role: "member" } }) });
  await screen.findByRole("heading", { name: "Only administrators can see this" });
});

test("what happens to a script's key is said in words", () => {
  const said = (action: string) => sentenceOf(entry({ action, objectId: "k", objectName: "Report" }));
  expect(["script_key.created", "script_key.revoked", "script_key.woken"].map(said).map((s) => JSON.stringify(s))).toEqual(
    ["Made the script key", "Revoked the script key", "Woke the script key"].map((s) => expect.stringContaining(s) as unknown as string),
  );
  expect(kindName(kindOf("script_key.created"))).toBe("Script keys");
});

test("an empty log explains what goes into it", async () => {
  renderSettings("/settings/changes", { api: { changes: async () => ({ entries: [], actions: [] }) } });
  await screen.findByText(/The first entry appears once/);
});

test("whether it's a reverse proxy is in the log in words, too", () => {
  const words = (before: string, after: string) => detailWords({ name: "reverse_proxy", kind: "became", before, after });
  expect(words("", "reverse proxy with Traefik")).toBe("said to be a reverse proxy with Traefik");
  expect(words("reverse proxy with Traefik", "no reverse proxy")).toBe("said to be no reverse proxy, and before that a reverse proxy with Traefik");
});
