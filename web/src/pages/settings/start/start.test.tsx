import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { fakeAuth, page, renderApp } from "../../../test/render";
import { SearchApiProvider } from "../../search/data/context";
import { createSampleApi } from "../../search/data/sample";
import { createSampleSettings } from "../data/sample";
import { SettingsApiProvider } from "../data/source";
import type { Eye, SettingsApi } from "../data/types";
import { NothingYet } from "./NothingYet";

function renderStart(api: SettingsApi, auth?: ReturnType<typeof fakeAuth>) {
  const search = createSampleApi();
  renderApp(
    [
      page("/", () => (
        <SearchApiProvider value={search}>
          <SettingsApiProvider value={api}>
            <NothingYet />
          </SettingsApiProvider>
        </SearchApiProvider>
      )),
    ],
    { auth },
  );
}

const step = async (name: RegExp) => (await screen.findByRole("heading", { level: 2, name })).closest("li")!;

test("leads from nothing to a range that's being scanned, one step at a time", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings({ empty: true, enrollAfter: 1e9 });
  let eyes: Eye[] = [];
  const createRange = vi.fn(sample.createRange);
  const api: SettingsApi = { ...sample, eyes: async () => eyes, eye: async () => eyes[0]!, createRange };
  renderStart(api);

  expect((await step(/^Name the place/)).getAttribute("aria-current")).toBe("step");
  expect(screen.queryByLabelText("What to call the eye")).toBeNull();
  await user.type(screen.getByLabelText("Name"), "Office{Enter}");

  await user.type(await screen.findByLabelText("What to call the eye"), "eye-office{Enter}");
  await screen.findByRole("group", { name: "The command that enrolls the eye" });
  expect((await step(/^Name the place \(Done\)/)).textContent).toContain("Office");

  const [site] = (await sample.network()).sites;
  const [likeIt] = (await createSampleSettings().eyes()).filter((e) => e.state === "online");
  const eye: Eye = { ...likeIt!, id: "eye_1", site: site!, routedSpace: site!.space };
  eyes = [{ ...eye, state: "waiting" }];
  // Once it has enrolled, what's left is to start it.
  await screen.findByText(/hasn't been heard from yet/, {}, { timeout: 5000 });
  expect(screen.queryByRole("group", { name: "The command that enrolls the eye" })).toBeNull();
}, 15_000);

test("asks for a range once an eye runs, and then only waits", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings({ empty: true, enrollAfter: 0 });
  const site = await sample.createSite({ name: "Office", spaceId: "" });
  await sample.createToken({ siteId: site.id });
  renderStart(sample);
  // Somebody who follows this page hasn't read what the guide says about old printers.
  const first = await screen.findByRole("link", { name: "Exclude it first" });
  expect(first.getAttribute("href")).toBe("/settings/exclusions");
  expect(first.compareDocumentPosition(screen.getByLabelText("Network")) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  await user.type(await screen.findByLabelText("Network"), "192.0.2.0/24");
  await user.type(screen.getByLabelText("The host's interface on it"), "vlan10{Enter}");
  await screen.findByRole("heading", { level: 1, name: "Looking around" });
  expect((await step(/^Choose what it looks at \(Done\)/)).textContent).toContain("192.0.2.0/24");
  expect(screen.queryByText("This may be in the way")).toBeNull();
  // Nobody waits for the fourth, and its form isn't here, where the first device would take it away.
  const fourth = await step(/^Read your switches \(Next\)/);
  expect(within(fourth).getByRole("link", { name: "Add a network" }).getAttribute("href")).toBe("/settings/switches/find");
  expect(within(fourth).queryByRole("textbox")).toBeNull();
});

test("the fourth step is later as long as there's nothing to look at, and done once a switch is read", async () => {
  renderStart(createSampleSettings({ empty: true }));
  expect((await step(/^Read your switches/)).textContent).toBe("4Read your switches (Later)");
  cleanup();
  renderStart(createSampleSettings());
  await waitFor(async () => expect((await step(/^Read your switches \(Done\)/)).textContent).toContain("sw-office, sw-warehouse, and sw-west"));
});

test("asks which ports are tried, with nothing chosen beforehand, before anything is found", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings({ empty: true, everyPort: true, enrollAfter: 0 });
  const site = await sample.createSite({ name: "Office", spaceId: "" });
  await sample.createToken({ siteId: site.id });
  const setEveryPort = vi.fn(sample.setEveryPort);
  renderStart({ ...sample, setEveryPort });
  await screen.findByText(/These steps lead to the first one/);
  expect((await step(/^Decide which ports are scanned \(Next\)/)).getAttribute("aria-current")).toBe("step");
  const choices = screen.getAllByRole<HTMLInputElement>("radio");
  expect(choices.map((c) => c.checked)).toEqual([false, false]);
  expect(screen.getByRole<HTMLButtonElement>("button", { name: "Save the answer" }).disabled).toBe(true);
  expect(screen.queryByLabelText("Network")).toBeNull();
  await user.click(screen.getByLabelText("The usual ones"));
  await user.click(screen.getByRole("button", { name: "Save the answer" }));
  await screen.findByLabelText("Network");
  expect(setEveryPort).toHaveBeenCalledWith(false); // a no is an answer
  expect((await step(/^Decide which ports are scanned \(Done\)/)).textContent).toContain("The usual ones");
});

test("asks nothing about ports in a version that has no choice", async () => {
  renderStart(createSampleSettings({ empty: true }));
  await screen.findByText(/These steps lead to the first one/);
  expect(screen.queryByRole("heading", { name: /which ports/ })).toBeNull();
});

test("says what's in the way if nothing is found", async () => {
  renderStart(createSampleSettings());
  await screen.findByRole("heading", { level: 1, name: "Looking around" });
  const trouble = within(screen.getByRole("heading", { name: "This may be in the way" }).parentElement!);
  const problems = trouble.getAllByRole("listitem").map((li) => li.textContent);
  expect(problems).toContainEqual(expect.stringMatching(/^eye-lab: It hasn't been heard from/));
  expect(problems).toContain("203.0.113.0/25: the anchor 203.0.113.1 didn't answer");
});

test("a revoked eye doesn't count", async () => {
  const sample = createSampleSettings();
  const eyes = (await sample.eyes()).filter((eye) => eye.state === "revoked");
  renderStart({ ...sample, eyes: async () => eyes });
  await waitFor(async () => expect((await step(/^Put an eye there/)).getAttribute("aria-current")).toBe("step"));
});

test("members are told to wait, and nothing is asked for on their behalf", async () => {
  const network = vi.fn();
  renderStart({ ...createSampleSettings(), network }, fakeAuth({ signedIn: { role: "member" } }));
  await screen.findByRole("heading", { name: "No devices yet" });
  expect(network).not.toHaveBeenCalled();
});
