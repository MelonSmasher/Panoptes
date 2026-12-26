import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { fakeAuth, page, renderApp } from "../../../test/render";
import { SearchApiProvider } from "../../search/data/context";
import { createSampleApi } from "../../search/data/sample";
import { createSampleSettings } from "../data/sample";
import { SettingsApiProvider } from "../data/source";
import type { Eye, SettingsApi, Worker } from "../data/types";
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
  await screen.findByText(/hasn't started yet/, {}, { timeout: 5000 });
  expect(screen.queryByRole("group", { name: "The command that enrolls the eye" })).toBeNull();
}, 15_000);

test("asks for a range once an eye runs, and then only waits", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings({ empty: true, enrollAfter: 0 });
  const site = await sample.createSite({ name: "Office", spaceId: "" });
  await sample.createToken({ siteId: site.id });
  const createRange = vi.fn(sample.createRange);
  renderStart({ ...sample, createRange });
  // A worker is the one thing that nobody has to have. Without one, there's nobody to scan the ports.
  expect((await step(/^Add a worker \(Next\)/)).textContent).toContain("A worker connects to the ports of your devices, to see what runs on them.");
  await user.click(screen.getByRole("button", { name: "Leave it out" }));
  expect((await step(/^Add a worker \(Done\)/)).textContent).toContain("Left out. Add one");
  expect((await screen.findByLabelText<HTMLInputElement>("Port-scan the devices here")).checked).toBe(false);
  // Somebody who follows this page hasn't read what the guide says about old printers.
  const first = await screen.findByRole("link", { name: "Exclude it first" });
  expect(first.getAttribute("href")).toBe("/settings/exclusions");
  expect(first.compareDocumentPosition(screen.getByLabelText("Network")) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  await user.type(await screen.findByLabelText("Network"), "192.0.2.0/24");
  await user.type(screen.getByLabelText("The host's interface on it"), "vlan10{Enter}");
  await screen.findByRole("heading", { level: 1, name: "Looking around" });
  expect((await step(/^Choose what it looks at \(Done\)/)).textContent).toContain("192.0.2.0/24");
  expect(createRange).toHaveBeenCalledWith(expect.objectContaining({ portScan: false }));
  expect(screen.queryByText("This may be in the way")).toBeNull();
  // Nobody waits for the last, and its form isn't here, where the first device would take it away.
  const last = await step(/^Read your switches \(Next\)/);
  expect(within(last).getByRole("link", { name: "Add a network" }).getAttribute("href")).toBe("/settings/switches/find");
  expect(within(last).queryByRole("textbox")).toBeNull();
});

test("the last step is later as long as there's nothing to look at, and done once a switch is read", async () => {
  renderStart(createSampleSettings({ empty: true }));
  expect((await step(/^Read your switches/)).textContent).toBe("5Read your switches (Later)");
  cleanup();
  renderStart(createSampleSettings());
  await waitFor(async () => expect((await step(/^Read your switches \(Done\)/)).textContent).toContain("sw-office, sw-warehouse, and sw-west"));
});

test("leads to a worker before anything is found, and then the ports are scanned", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings({ empty: true, enrollAfter: 0 });
  const site = await sample.createSite({ name: "Office", spaceId: "" });
  await sample.createToken({ siteId: site.id });
  const createWorker = vi.fn(async (settings: Parameters<SettingsApi["createWorker"]>[0]) => ({ ...(await still.createWorker(settings)), secret: "panoptes1_w" }));
  const still = createSampleSettings({ empty: true, enrollAfter: 1e9 });
  let workers: Worker[] = [];
  renderStart({ ...sample, createWorker, workers: async () => workers });
  await user.type(await screen.findByLabelText("What to call the worker"), "worker-office{Enter}");
  const command = async (name: string) => (await screen.findByRole("group", { name })).querySelector("code")!.textContent;
  expect(await command("The command that enrolls the worker")).toContain("echo panoptes1_w |");
  expect(createWorker).toHaveBeenCalledWith({ name: "worker-office", spaceIds: [site.space.id], siteIds: [] });
  // It's still the step to do once it has enrolled, because it doesn't scan before it runs.
  const [office] = await createSampleSettings().workers();
  workers = [{ ...office!, id: (await createWorker.mock.results[0]!.value).worker.id, name: "worker-office", state: "waiting", enrolled: new Date() }];
  await screen.findByText(/has enrolled\. Waiting for it to start/, {}, { timeout: 5000 });
  expect(await command("The command that starts the worker")).toContain("setup.sh --worker");
  expect((await step(/^Add a worker/)).getAttribute("aria-current")).toBe("step");
  workers = [{ ...workers[0]!, state: "online" }];
  const ticked = await screen.findByLabelText<HTMLInputElement>("Port-scan the devices here", {}, { timeout: 5000 });
  expect(ticked.checked).toBe(true);
  expect(within(await step(/^Add a worker \(Done\)/)).getByRole("link", { name: "worker-office" }).getAttribute("href")).toBe("/settings/workers");
}, 20_000);

test("a worker that somebody has begun with is gone on with", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings({ empty: true, enrollAfter: 0 });
  const site = await sample.createSite({ name: "Office", spaceId: "" });
  await sample.createToken({ siteId: site.id });
  const [office] = await createSampleSettings().workers();
  let worker: Worker = { ...office!, state: "not_enrolled", enrolled: undefined };
  const createWorkerToken = vi.fn(async () => ({ worker, secret: "panoptes1_again", serverUrl: "", expires: new Date(Date.now() + 60_000) }));
  const api = { ...sample, createWorkerToken, workers: async () => [worker] };
  renderStart(api);
  // It has its name already, and only the token is gone.
  await screen.findByText(/hasn't enrolled yet/);
  expect(screen.queryByLabelText("What to call the worker")).toBeNull();
  await user.click(screen.getByRole("button", { name: "Show me the commands" }));
  await screen.findByText(/panoptes1_again/);
  expect(createWorkerToken).toHaveBeenCalledWith(office!.id);
  cleanup();
  worker = { ...worker, state: "waiting", enrolled: new Date() };
  renderStart(api);
  await screen.findByText(/has enrolled, and hasn't started yet/);
  await user.click(screen.getByLabelText("On another host"));
  expect(screen.getByRole("group", { name: "The command that starts the worker" }).textContent).toContain("enrichment.yaml --profile worker up -d");
});

test("a worker that never started isn't called left out once there's a range", async () => {
  const sample = createSampleSettings();
  const office = (await sample.workers()).find((w) => w.name === "worker-office");
  renderStart({ ...sample, workers: async () => [{ ...office!, state: "waiting" }] });
  expect((await step(/^Add a worker \(Done\)/)).textContent).toContain("worker-office hasn't started yet");
});

test("asks which ports are tried, with nothing chosen beforehand, before anything is found", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings({ empty: true, everyPort: true, enrollAfter: 0 });
  const site = await sample.createSite({ name: "Office", spaceId: "" });
  await sample.createToken({ siteId: site.id });
  await sample.createWorker({ name: "worker-office", spaceIds: [site.space.id], siteIds: [] });
  const setEveryPort = vi.fn(sample.setEveryPort);
  renderStart({ ...sample, setEveryPort });
  await screen.findByText(/^Panoptes finds devices through eyes/);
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

test("asks nothing about ports if there's no worker to scan them", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings({ empty: true, everyPort: true, enrollAfter: 0 });
  const site = await sample.createSite({ name: "Office", spaceId: "" });
  await sample.createToken({ siteId: site.id });
  renderStart(sample);
  await user.click(await screen.findByRole("button", { name: "Leave it out" }));
  await screen.findByLabelText("Network");
  expect(screen.queryByRole("heading", { name: /which ports/ })).toBeNull();
});

test("asks nothing about ports in a version that has no choice", async () => {
  renderStart(createSampleSettings({ empty: true }));
  await screen.findByText(/^Panoptes finds devices through eyes/);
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
