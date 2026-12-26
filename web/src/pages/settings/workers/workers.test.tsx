import { Code, ConnectError } from "@connectrpc/connect";
import { focusManager } from "@tanstack/react-query";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, test, vi } from "vitest";
import { createSampleSettings } from "../data/sample";
import type { SiteScans, Worker, WorkerSettings } from "../data/types";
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
    const worker: Worker = { id: "w", name: "w", spaces: [], sites: [], state: "not_enrolled", version: "", scanning: 0 };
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
    expect((await row("w")).textContent).toMatch(/Shut out until .*, because it flooded the message bus\. Revoke it if somebody else may be using its host/);
  });

  test("says who's shut out for another name", async () => {
    const [worker] = await still().workers();
    renderSettings("/settings/workers", { api: { workers: async () => [{ ...worker!, name: "w", suspended: new Date(Date.now() + 600_000), otherName: true }] } });
    expect((await row("w")).textContent).toMatch(/Shut out until .*, because it logged in to the message bus under another name\. Revoke it, unless you know who did it/);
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
    expect(screen.getByRole("link", { name: "Exclude devices that a connection can stop" }).getAttribute("href")).toBe("/settings/exclusions");
    // Next to the central services, nothing has to be fetched.
    expect(enroll).toMatch(/^echo panoptes1_\S+ \| docker compose -f deploy\/compose\/compose\.yaml /);
    expect(screen.getByText(/^In the directory/).textContent).toBe("In the directory panoptes there:");
    expect(screen.queryByRole("group", { name: "The commands that get the files" })).toBeNull();
    await user.click(screen.getByLabelText("On another host"));
    expect(await command("The commands that get the files")).toContain("docker cp eye-host:/eye-host ~/");
    expect(await command("The command that enrolls the worker")).toBe(enroll.replace("deploy/compose/compose.yaml", "enrichment.yaml"));
    expect(screen.queryByText(/^In the directory/)).toBeNull();
    expect(enroll).toContain("--server https://panoptes.example:8444");
    expect(enroll).toMatch(/--token -$/);
    expect(screen.queryByRole("group", { name: "The command that stops the worker" })).toBeNull();
    expect(createWorker).toHaveBeenCalledWith({ name: "worker-guest", spaceIds: ["aspace_guest"], siteIds: [] });
    expect(screen.getByText("Waiting for the worker to enroll…")).toBeTruthy();

    arrived = { state: "waiting", enrolled: new Date(), tokenExpires: undefined };
    await screen.findByText(/has enrolled\. Waiting for it to start/, {}, { timeout: 5000 });
    expect(await command("The command that starts the worker")).toBe("docker compose -f enrichment.yaml --profile worker up -d");
    expect(screen.queryByRole("group", { name: "The command that enrolls the worker" })).toBeNull();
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
  expect(await command("The command that stops the worker")).toMatch(/ stop worker$/);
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
  await screen.findByText("Saved worker-office.");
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

describe("the sites", () => {
  const site = (id: string, of: Partial<SiteScans>): SiteScans => ({ site: { id, name: id }, devices: 10, scanned: 0, waiting: 0, underway: 0, byWorker: [], inCharge: [{ id: "a", name: "worker-a" }], own: true, standIn: true, nobodyIn: [], ...of });
  const place = async (name: string) => within(await screen.findByRole("region", { name: "Scans by site" })).getByRole("heading", { name }).closest("li")!;

  test("say how far the scans are, and by which worker", async () => {
    renderSettings("/settings/workers");
    expect((await place("Office")).textContent).toMatch(/By worker-office\. 2 being scanned\. 3 waiting, the longest for 12 minutes166 of 171/);
    expect((await place("Lab")).textContent).toMatch(/The site's own worker was last heard 3 hours ago, so worker-office scans here until it's back/);
    expect((await row("worker-warehouse")).textContent).toContain("For the devices in main, only at Warehouse");
    expect((await row("worker-office")).textContent).toContain("Scanned 166 devices at Office in the last 24 hours. 9 devices at Lab and 3 at Office wait for it");
  });

  test("aren't there with one site and nothing chosen", async () => {
    const worker = (await still().workers())[0]!;
    renderSettings("/settings/workers", { api: { workers: async () => [{ ...worker, sites: [] }], scansBySite: async () => [site("Harbor", { own: false, byWorker: [{ worker, devices: 7 }] }), { ...site("", { own: false, byWorker: [{ worker, devices: 2 }] }), site: undefined }] } });
    expect((await row("worker-lab")).textContent).toContain("Scanned 9 devices in the last 24 hours");
    expect(screen.queryByRole("region", { name: "Scans by site" })).toBeNull();
  });

  test("say who takes over, and where nobody does", async () => {
    const lab = (await still().workers()).find((w) => w.name === "worker-lab")!.spaces;
    const heard = (minutes: number) => new Date(Date.now() - minutes * 60_000);
    renderSettings("/settings/workers", {
      api: {
        scansBySite: async () => [
          site("Harbor", { scanned: 9, byWorker: [{ worker: { id: "a", name: "worker-a" }, devices: 7 }, { worker: { id: "b", name: "worker-b" }, devices: 2 }], ownSilentSince: heard(20) }),
          site("Mill", { own: false, inCharge: [{ id: "b", name: "worker-b" }], ownSilentSince: heard(120) }),
          site("Depot", { own: false, inCharge: [] }),
          site("Empty", { devices: 0 }),
          site("Quay", { own: false, ownSilentSince: undefined, scanned: 3, byWorker: [{ worker: { id: "b", name: "worker-b" }, devices: 3 }] }),
          site("Annex", { nobodyIn: lab }),
          site("Wharf", { ownSilentSince: heard(120) }),
          site("Island", { inCharge: [], own: false, nobodyIn: [{ id: "far", name: "Far" }] }),
          site("Pier", { ownSilentSince: heard(20), standIn: false }),
          { ...site("", { scanned: 1, own: false, inCharge: [] }), site: undefined },
        ],
      },
    });
    expect((await place("Harbor")).textContent).toMatch(/7 by worker-a and 2 by worker-b.*worker-a was last heard 20 minutes ago\. After an hour, workers without sites take over/);
    expect((await place("Mill")).textContent).toMatch(/None scanned in the last 24 hours.*The site's own worker was last heard 2 hours ago, so worker-b scans here until it's back/);
    expect((await place("Depot")).textContent).toContain("Nobody scans this site, because every worker is only for others");
    expect((await place("Empty")).textContent).toContain("No device to scan here yet. worker-a scans here now");
    expect((await place("Quay")).textContent).toContain("By worker-b. worker-a scans here now");
    expect((await place("Annex")).textContent).toContain("Nobody scans its devices in lab, because no worker for that address space is for this site");
    // To choose the site for a worker would take that away from the others, and wouldn't help here.
    expect((await place("Island")).textContent).toContain("Nobody scans this site, because no worker is for the address space Far. Choose it for one under “Edit”");
    expect((await place("Wharf")).textContent).toContain("worker-a was last heard 2 hours ago");
    expect((await place("Pier")).textContent).toContain("worker-a was last heard 20 minutes ago, and there's no worker without sites to take over");
    expect((await place("At no site")).textContent).toMatch(/Nobody scans (them|the others): their networks are in no range/);
  });

  test("a worker that waits for the firewall guard says so, and so does its site", async () => {
    const [worker] = await still().workers();
    renderSettings("/settings/workers", {
      api: { workers: async () => [{ ...worker!, id: "a", name: "worker-a", state: "online", waitsForGuard: "hostguard isn't installed on its host" }], scansBySite: async () => [site("Harbor", { waiting: 10, waitingSince: new Date() })] },
    });
    expect(within(await row("worker-a")).getByText(/^It waits until/).textContent).toBe("It waits until the firewall guard on its host limits where it may go: hostguard isn't installed on its host");
    expect((await row("worker-a")).textContent).toContain("Online, but it scans nothing");
    expect((await place("Harbor")).textContent).toContain("Nobody scans here now: worker-a waits for the firewall guard on its host");
  });

  test("say so if whoever scans there is offline", async () => {
    const worker = (await still().workers())[0]!;
    renderSettings("/settings/workers", { api: { workers: async () => [{ ...worker, id: "a", name: "worker-a", state: "offline", sites: [] }], scansBySite: async () => [site("Harbor", { own: false }), site("Mill", { own: false })] } });
    expect((await place("Harbor")).textContent).toContain("Nobody scans here now: worker-a is offline");
  });

  test("don't say that somebody scans who has never been heard", async () => {
    const worker = (await still().workers())[0]!;
    renderSettings("/settings/workers", { api: { workers: async () => [{ ...worker, id: "a", name: "worker-a", state: "waiting", lastHeard: undefined }], scansBySite: async () => [site("Harbor", {}), site("Mill", {})] } });
    expect((await place("Harbor")).textContent).toContain("Nobody scans here now: worker-a has enrolled and hasn't been heard from yet");
    expect((await place("Harbor")).textContent).not.toContain("scans here now.");
  });

  test("name only those who take over, and not whoever is missing", async () => {
    const worker = (await still().workers())[0]!;
    const [a, b] = [{ id: "a", name: "worker-a" }, { id: "b", name: "worker-b" }];
    renderSettings("/settings/workers", {
      api: {
        workers: async () => [{ ...worker, ...a, state: "offline" }, { ...worker, ...b, state: "online", sites: [] }],
        scansBySite: async () => [site("Harbor", { own: false, inCharge: [a, b], ownSilentSince: new Date(Date.now() - 7_200_000) }), site("Mill", { inCharge: [a, b], standIn: false, ownSilentSince: new Date(Date.now() - 1_200_000) })],
      },
    });
    expect((await place("Harbor")).textContent).toContain("The site's own worker was last heard 2 hours ago, so worker-b scans here until it's back");
    expect((await place("Mill")).textContent).toContain("worker-a was last heard 20 minutes ago, and there's no worker without sites to take over");
  });

  test("don't count a worker that nobody has let in yet", async () => {
    const worker = (await still().workers())[0]!;
    const far = [{ id: "far", name: "Far" }];
    renderSettings("/settings/workers", {
      api: {
        workers: async () => [{ ...worker, id: "a", name: "worker-a", state: "online" }, { ...worker, id: "n", name: "worker-new", spaces: far, state: "not_enrolled", sites: [] }],
        scansBySite: async () => [site("Harbor", {}), site("Island", { inCharge: [], own: false, nobodyIn: far })],
      },
    });
    expect((await place("Island")).textContent).toContain("no worker is for the address space Far");
  });

  test("name only the workers that are missing or that really scan", async () => {
    const worker = (await still().workers())[0]!;
    const [a, b, c] = ["a", "b", "c"].map((id) => ({ id, name: `worker-${id}` })) as [{ id: string; name: string }, { id: string; name: string }, { id: string; name: string }];
    const mine = { ...worker, sites: [{ id: "Harbor", name: "Harbor" }] };
    renderSettings("/settings/workers", {
      api: {
        workers: async () => [{ ...mine, ...a, state: "online" }, { ...mine, ...b, state: "offline" }, { ...mine, ...c, state: "online", waitsForGuard: "gone" }],
        scansBySite: async () => [site("Harbor", { inCharge: [a, b], ownSilentSince: new Date(Date.now() - 1_200_000) }), site("Mill", { inCharge: [a, c] })],
      },
    });
    expect((await place("Harbor")).textContent).toMatch(/hours(?!.*worker-a).*worker-b was last heard/);
    expect((await place("Mill")).textContent).toContain("worker-a scans here now");
  });

  test("have one command for the firewall guard, with the networks of a worker's sites", async () => {
    const user = userEvent.setup();
    renderSettings("/settings/workers", { api: still() });
    expect(within(await row("worker-office")).queryByRole("button", { name: /^Firewall guard/ })).toBeNull(); // it's for everything
    await user.click(within(await row("worker-warehouse")).getByRole("button", { name: /^Firewall guard/ }));
    const text = await command("The command that lets it in there");
    const { ranges } = await still().network();
    const networks = [...new Set(ranges.filter((r) => r.site.name === "Warehouse" && r.space.name === "main").map((r) => r.settings.cidr))];
    expect(text).toBe(["sudo panoptes-hostguard allow --only", ...networks.map((n) => `--network ${n}`), "--agent panoptes.example:8444", "--nats panoptes.example:4222"].join(" \\\n  "));
  });

  test("can be chosen for a worker, and left out again", async () => {
    const api = still();
    const user = userEvent.setup();
    renderSettings("/settings/workers", { api });
    await user.click(within(await row("worker-office")).getByRole("button", { name: /^Edit/ }));
    const sites = await screen.findByRole("group", { name: "Only at these sites" });
    await user.click(within(sites).getByRole("checkbox", { name: "Office" }));
    await user.click(screen.getByRole("button", { name: "Save the worker" }));
    await waitFor(async () => expect((await api.workers()).find((w) => w.name === "worker-office")!.sites.map((s) => s.name)).toEqual(["Office"]));
    await waitFor(async () => expect((await row("worker-office")).textContent).toContain("only at Office"));
  });

  test("don't count for a worker that's too old for them", async () => {
    const [worker] = await still().workers();
    renderSettings("/settings/workers", { api: { workers: async () => [{ ...worker!, name: "w", ignoresSites: true, sites: [{ id: "s", name: "Office" }] }] } });
    expect(within(await row("w")).getByText(/^Its version doesn't know about sites yet/).className).toBe("entry__alarm");
  });

  test("stay as they are if somebody only changes the name, also when they've moved since", async () => {
    const api = still();
    const real = api.workers.bind(api);
    const [office, mill] = [{ id: "site_office", name: "Office" }, { id: "site_mill", name: "Mill" }];
    let sites = [office];
    const updateWorker = vi.fn(async (id: string, _settings: WorkerSettings) => (await real()).find((w) => w.id === id)!);
    const user = userEvent.setup();
    renderSettings("/settings/workers", { api: { workers: async () => (await real()).map((w) => (w.name === "worker-office" ? { ...w, siteByItself: true, sites } : w)), updateWorker } });
    await user.click(within(await row("worker-office")).getByRole("button", { name: /^Edit/ }));
    const box = within(await screen.findByRole("group", { name: "Only at these sites" })).getByRole<HTMLInputElement>("checkbox", { name: "Office" });
    expect(box.checked).toBe(true);
    sites = [mill, office];
    act(() => focusManager.setFocused(false));
    act(() => focusManager.setFocused(true));
    await waitFor(async () => expect((await row("worker-office")).textContent).toContain("only at Mill and Office"), { timeout: 15_000 });
    const name = screen.getByRole("textbox", { name: "Name" });
    await user.clear(name);
    await user.type(name, "worker-first");
    // Whoever thinks again hasn't chosen anything either.
    await user.click(box);
    await user.click(box);
    await user.click(screen.getByRole("button", { name: "Save the worker" }));
    await waitFor(() => expect(updateWorker).toHaveBeenCalled());
    expect(updateWorker.mock.calls[0]![1]).toMatchObject({ name: "worker-first" });
    expect(updateWorker.mock.calls[0]![1].siteIds).toBeUndefined();
  }, 30_000);

  test("say in one sentence how much of them it gets into", async () => {
    const [worker] = await still().workers();
    const [mill, harbor] = [{ id: "s", name: "Mill" }, { id: "h", name: "Harbor" }];
    const by = { ...worker!, siteByItself: true, followsGuard: true, sites: [harbor, mill] };
    const some = { site: mill, reached: 1, networks: 1200 };
    renderSettings("/settings/workers", {
      api: { workers: async () => [{ ...by, name: "one", partly: [some] }, { ...by, id: "2", name: "both", partly: [some, { site: harbor, reached: 2, networks: 3 }] }] },
    });
    const says = async (name: string) => within(await row(name)).queryAllByText(/^It (only )?gets into|^Panoptes chose/).map((p) => p.textContent);
    expect(await says("one")).toEqual(["It gets into 1 of 1,200 networks at Mill"]);
    expect(await says("both")).toEqual(["It gets into 1 of 1,200 networks at Mill and 2 of 3 at Harbor"]);
  });

  test("are those in the form if somebody saves theirs over another choice", async () => {
    const api = still();
    const real = api.workers.bind(api);
    const [office, mill] = [{ id: "site_office", name: "Office" }, { id: "site_mill", name: "Mill" }];
    let now = { revision: "r1", sites: [office] };
    const updateWorker = vi.fn(async (_id: string, _settings: WorkerSettings, revision?: string) => {
      if (revision !== now.revision) throw new ConnectError("somebody has changed this since you opened it", Code.Aborted);
      return (await real())[0]!;
    });
    const user = userEvent.setup();
    renderSettings("/settings/workers", { api: { workers: async () => (await real()).map((w) => (w.name === "worker-office" ? { ...w, ...now } : w)), updateWorker } });
    await user.click(within(await row("worker-office")).getByRole("button", { name: /^Edit/ }));
    const box = within(await screen.findByRole("group", { name: "Only at these sites" })).getByRole<HTMLInputElement>("checkbox", { name: "Office" });
    now = { revision: "r2", sites: [mill] };
    await user.click(screen.getByRole("button", { name: "Save the worker" }));
    await user.click(await screen.findByRole("button", { name: "Save mine anyway" }));
    await waitFor(() => expect(updateWorker).toHaveBeenCalledTimes(2));
    expect(box.checked).toBe(true);
    expect(updateWorker.mock.calls.map(([, settings, revision]) => [settings.siteIds, revision])).toEqual([[undefined, "r1"], [["site_office"], "r2"]]);
  });

  test("say why nobody had to choose them", async () => {
    const [worker] = await still().workers();
    const [mill, harbor] = [{ id: "s", name: "Mill" }, { id: "h", name: "Harbor" }];
    const by = { ...worker!, siteByItself: true, followsGuard: true, sites: [mill] };
    renderSettings("/settings/workers", {
      api: {
        workers: async () => [
          { ...by, name: "one" },
          { ...by, id: "2", name: "both", sites: [harbor, mill] },
          // Nobody can tell where one of its networks is.
          { ...by, id: "3", name: "unsure", followsGuard: undefined },
          { ...by, id: "4", name: "unsure of both", followsGuard: undefined, sites: [harbor, mill] },
          { ...by, id: "5", name: "chosen", siteByItself: undefined, followsGuard: undefined },
        ],
      },
    });
    const says = async (name: string) => within(await row(name)).queryByText(/^It only gets into networks|^Panoptes chose/)?.textContent;
    expect(await says("one")).toBe("It only gets into networks at Mill, so it scans that site");
    expect(await says("both")).toBe("It only gets into networks at Harbor and Mill, so it scans those sites");
    expect(await says("unsure")).toBe("Panoptes chose its site");
    expect(await says("unsure of both")).toBe("Panoptes chose its sites");
    expect(await says("chosen")).toBeUndefined();
  });
});
