import { Code, ConnectError } from "@connectrpc/connect";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, test, vi } from "vitest";
import { createSampleSettings } from "../data/sample";
import type { Worker } from "../data/types";
import { renderSettings } from "../testing";

const row = async (name: string) => (await screen.findByRole("heading", { name })).closest("li")!;
const actions = (of: HTMLElement) => within(of).getAllByRole("button").map((b) => b.childNodes[0]!.textContent);
const command = async (name: string) => (await screen.findByRole("group", { name })).querySelector("code")!.textContent;
/** One where nobody runs the commands. */
const still = () => createSampleSettings({ enrollAfter: 1e9 });

describe("the list", () => {
  test("says how each worker is doing, and what it's for", async () => {
    renderSettings("/settings/workers");
    expect((await row("worker-office")).textContent).toContain("Online, and scanning 2 devices");
    expect((await row("worker-office")).textContent).toContain("For the devices in main");
    expect((await row("worker-lab")).textContent).toContain("Offline, so it scans nothing");
    expect(actions(await row("worker-trial"))).toEqual(["Let it back in"]);
  });

  test("says where nobody looks", async () => {
    renderSettings("/settings/workers");
    const link = await screen.findByRole("link", { name: "guest" });
    expect(link.closest("p")!.textContent).toBe("No worker is for guest, so nobody scans the devices there.");
  });

  test("says what's missing without any worker", async () => {
    renderSettings("/settings/workers", { api: createSampleSettings({ empty: true }) });
    await screen.findByRole("heading", { name: "Nobody looks at what runs on your devices" });
  });

  test("a worker that never enrolled only has something to revoke as long as its token works", async () => {
    const worker: Worker = { id: "w", name: "w", spaces: [], state: "not_enrolled", version: "", scanning: 0 };
    const waiting: Worker = { ...worker, id: "v", name: "v", tokenExpires: new Date(Date.now() + 60_000) };
    renderSettings("/settings/workers", { api: { workers: async () => [worker, waiting] } });
    expect(actions(await row("w"))).toEqual(["Edit", "Make a token"]);
    expect((await row("w")).textContent).toContain("its token doesn't work any more");
    expect((await row("w")).textContent).toContain("so it does nothing");
    expect(actions(await row("v"))).toEqual(["Edit", "Make a token", "Revoke"]);
  });

  test("says when nothing on its host holds a worker back", async () => {
    const [worker] = await still().workers();
    const unguarded = "hostguard's rules aren't in place: the table is gone";
    renderSettings("/settings/workers", { api: { workers: async () => [{ ...worker!, id: "a", name: "a", unguarded }, { ...worker!, id: "b", name: "b" }] } });
    const says = within(await row("a")).getByText(/^It may reach every network/);
    expect(says.textContent).toBe(`It may reach every network that its host does, because ${unguarded}`);
    expect(says.className).toBe("entry__alarm");
    expect((await row("b")).textContent).not.toContain("It may reach");
  });

  test("says who's shut out for flooding the message bus, and what to do", async () => {
    const [worker] = await still().workers();
    renderSettings("/settings/workers", { api: { workers: async () => [{ ...worker!, name: "w", suspended: new Date(Date.now() + 600_000) }] } });
    expect((await row("w")).textContent).toMatch(/Shut out until .*, because it flooded the message bus\. If somebody else may be using its host, revoke it/);
  });

  test("says who's shut out for another name", async () => {
    const [worker] = await still().workers();
    renderSettings("/settings/workers", { api: { workers: async () => [{ ...worker!, name: "w", suspended: new Date(Date.now() + 600_000), otherName: true }] } });
    expect((await row("w")).textContent).toMatch(/Shut out until .*, because it logged in to the message bus under another name\. An honest worker never does that, so revoke it, unless you know who did it/);
  });

  test("says which one is too old, unless it's revoked", async () => {
    const [worker] = await still().workers();
    const old: Worker = { ...worker!, id: "a", name: "a", state: "online", tooOld: true };
    renderSettings("/settings/workers", {
      api: { workers: async () => [old, { ...old, id: "b", name: "b", state: "revoked", revoked: new Date() }, { ...old, id: "c", name: "c", tooOld: false }] },
    });
    expect((await row("a")).textContent).toContain("so what it finds gets lost. Upgrade it");
    for (const name of ["b", "c"]) {
      expect((await row(name)).textContent).not.toContain("too old");
    }
  });

  test("text that workers report is only text", async () => {
    const [worker] = await still().workers();
    renderSettings("/settings/workers", { api: { workers: async () => [{ ...worker!, name: "<b>w</b>", version: "<img src=x>\u202e", unguarded: "<img src=x>\u202e" }] } });
    await screen.findByRole("heading", { name: "<b>w</b>" });
    expect(document.querySelector("main img, main b")).toBeNull();
    expect(document.body.textContent).not.toContain("\u202e");
  });
});

describe("adding one", () => {
  test("shows the exact commands, and notices when the worker arrives", async () => {
    const user = userEvent.setup();
    const sample = still();
    const createWorker = vi.fn(sample.createWorker);
    let arrived: Partial<Worker> = {};
    const workers = async () => (await sample.workers()).map((w) => (w.name === "worker-guest" ? { ...w, ...arrived } : w));
    renderSettings("/settings/workers/add", { api: { ...sample, createWorker, workers } });
    await user.type(await screen.findByLabelText("Name"), "worker-guest");
    await user.click(screen.getByLabelText("guest"));
    await user.click(screen.getByRole("button", { name: "Add the worker" }));

    const enroll = await command("The command that enrolls the worker");
    expect(screen.getByRole("link", { name: "Exclude it" }).getAttribute("href")).toBe("/settings/exclusions");
    expect(screen.getByText(/^Any Linux host with Docker/).textContent).toContain("It needs the directory eye-host and the image panoptes-worker: steps 6 and 9 of the installation guide make them");
    expect(enroll).toContain("--server https://panoptes.example:8444");
    expect(enroll).toMatch(/--token panoptes1_\S+$/);
    expect(screen.queryByRole("group", { name: "The command that stops the worker" })).toBeNull();
    expect(createWorker).toHaveBeenCalledWith({ name: "worker-guest", spaceIds: ["aspace_guest"] });
    expect(screen.getByText("Waiting for the worker to enroll…")).toBeTruthy();

    arrived = { state: "waiting", enrolled: new Date(), tokenExpires: undefined };
    await screen.findByText(/has enrolled\. Waiting for it to start/, {}, { timeout: 5000 });
    arrived = { ...arrived, state: "online" };
    await user.click(await screen.findByRole("button", { name: "Done" }, { timeout: 5000 }));
    expect(screen.queryByText("Waiting for the worker to enroll…")).toBeNull();
  }, 15_000);

  test("a name that's taken is said in the form", async () => {
    const user = userEvent.setup();
    renderSettings("/settings/workers/add");
    await user.type(await screen.findByLabelText("Name"), "worker-office{Enter}");
    expect((await screen.findByRole("alert")).textContent).toContain("There's already a worker called worker-office");
  });

  test("needs a site first", async () => {
    renderSettings("/settings/workers/add", { api: createSampleSettings({ empty: true }) });
    expect((await screen.findByRole("link", { name: "Add a site" })).getAttribute("href")).toBe("/settings/sites/add");
  });

  test("a token that nobody used in time can be replaced", async () => {
    const user = userEvent.setup();
    const sample = still();
    const [office] = await sample.workers();
    const created = { worker: office!, secret: "panoptes1_first", serverUrl: "", expires: new Date(Date.now() - 1000) };
    const createWorkerToken = vi.fn(async () => created);
    renderSettings("/settings/workers", { api: { ...sample, createWorkerToken } });
    await user.click(await screen.findByRole("button", { name: "Give it new keys worker-office" }));
    await user.click(screen.getByRole("button", { name: "Make a token" }));
    await screen.findByText("The token has expired, and no worker used it.");
    createWorkerToken.mockRejectedValueOnce(new ConnectError("there's no such worker", Code.NotFound));
    await user.click(screen.getByRole("button", { name: "Make another token" }));
    expect((await screen.findByRole("alert")).textContent).toContain("There's no such worker");
    createWorkerToken.mockResolvedValueOnce({ ...created, secret: "panoptes1_second", expires: new Date(Date.now() + 60_000) });
    await user.click(screen.getByRole("button", { name: "Make another token" }));
    await waitFor(async () => expect(await command("The command that enrolls the worker")).toContain("panoptes1_second"));
  });
});

test("new keys take the place of the old ones, which the running worker has to let go of", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/workers", { api: still() });
  await user.click(await screen.findByRole("button", { name: "Give it new keys worker-office" }));
  await user.click(screen.getByRole("button", { name: "Make a token" }));
  expect(await command("The command that stops the worker")).toMatch(/ stop$/);
  expect(await command("The command that enrolls the worker")).toMatch(/--replace$/);
  // It's online with its old keys, which isn't what this waits for.
  expect(screen.getByText("Waiting for the worker to enroll…")).toBeTruthy();
});

test("editing one changes its name and what it's for", async () => {
  const user = userEvent.setup();
  const sample = still();
  const updateWorker = vi.fn(sample.updateWorker);
  renderSettings("/settings/workers", { api: { ...sample, updateWorker } });
  await user.click(await screen.findByRole("button", { name: "Edit worker-office" }));
  await user.click(await screen.findByLabelText("guest"));
  await user.click(screen.getByRole("button", { name: "Save the worker" }));
  await screen.findByText("Saved worker-office. It knows within a minute.");
  const [, settings] = updateWorker.mock.calls[0]!;
  expect(settings.name).toBe("worker-office");
  expect(settings.spaceIds.toSorted()).toEqual(["aspace_guest", "aspace_main"]);
  await waitFor(() => expect(screen.queryByText(/No worker is for/)).toBeNull());
});

test("revoking one shuts it out", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/workers");
  await user.click(await screen.findByRole("button", { name: "Revoke worker-lab" }));
  await user.click(screen.getByRole("button", { name: "Revoke the worker" }));
  await screen.findByText("worker-lab is shut out.");
  await screen.findByText("Revoked workers (2)");
});
