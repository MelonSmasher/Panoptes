import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { DirectoryComputersSource, type ComputerSource } from "../../../api/directoryComputers";
import { page, renderApp } from "../../../test/render";
import { renderSettings } from "../testing";
import { DirectoryComputers } from "./DirectoryComputers";

vi.hoisted(() => vi.stubEnv("VITE_SAMPLE", "true"));

test("shows directory sources, searchable computer list with editions and states, and save-tests-and-turns-on flow", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/directory-computers");

  // Configured source and list render without Device in Panoptes, Read, Test, or Confirm drop.
  await screen.findByRole("heading", { name: "Office AD" });
  expect(screen.queryByRole("button", { name: "Test" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Confirm drop" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Turn on" })).toBeNull();

  const table = await screen.findByRole("table", { name: "Computers in the directory" });
  expect(table.textContent).toContain("WS-BIRCH");
  expect(table.textContent).toContain("Windows 11 24H2");
  expect(table.textContent).toContain("Windows Server 2025");
  expect(table.textContent).toContain("Windows 10 Enterprise LTSC");
  expect(table.textContent).toContain("10.0 (27744)");
  expect(table.textContent).toContain("As of joining the domain");
  expect(table.textContent).toContain("Disabled");
  expect(table.textContent).toContain("Gone");
  expect(within(table).queryByText("Device in Panoptes")).toBeNull();
  expect(within(table).queryByText("Read")).toBeNull();

  // A name leads to its device if Panoptes knows which one that is, and is plain text otherwise.
  expect(within(table).getByRole("link", { name: "WS-BIRCH" }).getAttribute("href")).toBe("/device/dev_15");
  expect(within(table).queryByRole("link", { name: "SRV-AD-01" })).toBeNull();
  // By its name alone, it's only probably that one, and an address in DNS isn't more than that.
  const kiosk = within(table).getByRole("link", { name: "WS-MAPLE" }).closest("tr")!;
  expect(kiosk.textContent).toContain("Probably this device");
  const laptop = within(table).getByText("CONF-LAPTOP-19").closest("tr")!;
  expect(laptop.textContent).toContain("DNS says it's at 192.0.2.77");
  expect(within(laptop).getByRole("link").textContent).toBe("192.0.2.77");

  // Debounced search filters by edition/release.
  const search = within(screen.getByRole("main")).getByLabelText("Search");
  await user.type(search, "LTSC");
  await waitFor(() => {
    expect(within(table).getByText("WS-MAPLE")).toBeTruthy();
    expect(within(table).queryByText("WS-BIRCH")).toBeNull();
  });
  await user.clear(search);
  await within(table).findByText("WS-BIRCH");

  // Filter by system "Other".
  await user.selectOptions(screen.getByLabelText("System"), "other");
  await waitFor(() => {
    expect(within(table).getByText("APP-LINUX-03")).toBeTruthy();
    expect(within(table).queryByText("WS-BIRCH")).toBeNull();
  });
  await user.selectOptions(screen.getByLabelText("System"), "all");
  await within(table).findByText("WS-BIRCH");

  // Filter by state "Disabled".
  await user.selectOptions(screen.getByLabelText("State"), "disabled");
  await waitFor(() => {
    expect(within(table).getByText("RETIRED-PC-09")).toBeTruthy();
    expect(within(table).queryByText("WS-BIRCH")).toBeNull();
  });
  await user.selectOptions(screen.getByLabelText("State"), "all");
  await within(table).findByText("WS-BIRCH");

  // Add a new directory: Signing-in AD is already chosen with its name and login, and empty base means whole domain.
  // Save tests immediately and turns it on right away (no Test or Turn on step needed).
  await user.click(screen.getByRole("button", { name: "Add a directory" }));
  expect((screen.getByLabelText("Name") as HTMLInputElement).value).toBe("Example AD");
  expect((screen.getByLabelText("Server from Signing in") as HTMLSelectElement).value).toBe("signin-ad-1");
  expect((screen.getByLabelText("Reuse its login as well") as HTMLInputElement).checked).toBe(true);
  expect((screen.getByLabelText("Where computers are") as HTMLInputElement).value).toBe("");
  // One account for both is the usual way: nothing else is asked for, and nothing advises against it.
  for (const label of ["Servers", "Login", "Its password"]) expect(screen.queryByLabelText(label)).toBeNull();
  expect(screen.queryByText(/of its own is recommended/)).toBeNull();
  // Whoever wants another login keeps the servers.
  await user.click(screen.getByLabelText("Reuse its login as well"));
  expect((screen.getByLabelText("Servers") as HTMLTextAreaElement).value).toBe("dc1.example.com\ndc2.example.com");
  await user.click(screen.getByLabelText("Reuse its login as well"));
  await user.click(screen.getByRole("button", { name: "Save directory" }));

  await screen.findByText("Saved Example AD. Reading computers now.");
  const added = (await screen.findByRole("heading", { name: "Example AD" })).closest("li")!;
  // It says that it's reading, and that it's done, without anybody loading the page again.
  expect(within(added).getByText(/Reading now/)).toBeTruthy();
  expect(within(added).queryByRole("button", { name: /^Read now/ })).toBeNull();
  await within(added).findByRole("button", { name: /^Read now/ }, { timeout: 5000 });
  expect(within(added).queryByText(/Reading now/)).toBeNull();
  expect(within(added).queryByRole("button", { name: "Turn on" })).toBeNull();

  // Turn off -> "Turn on" appears -> Turn on resumes it.
  await user.click(within(added).getByRole("button", { name: /^Turn off/ }));
  await user.click(screen.getByRole("button", { name: "Turn off" }));
  await within(added).findByRole("button", { name: /^Turn on/ });
  await user.click(within(added).getByRole("button", { name: /^Turn on/ }));
  await screen.findByText("Reading computers from Example AD is on.");

  await user.click(within(added).getByRole("button", { name: /^Delete/ }));
  await user.click(screen.getByRole("button", { name: "Delete directory" }));
  await screen.findByText("Deleted Example AD and its computer list.");

  // Failed Save keeps the form open and shows what went wrong; manual Login uses UPN placeholder.
  await user.click(screen.getByRole("button", { name: "Add a directory" }));
  await user.selectOptions(screen.getByLabelText("Server from Signing in"), "");
  expect((screen.getByLabelText("Login") as HTMLInputElement).placeholder).toBe("panoptes@example.com");
  await user.type(screen.getByLabelText("Name"), "Bad AD");
  await user.type(screen.getByLabelText("Servers"), "fail.example.com");
  await user.type(screen.getByLabelText("Login"), "panoptes@example.com");
  await user.type(screen.getByLabelText("Its password"), "secret");
  await user.click(screen.getByRole("button", { name: "Save directory" }));
  // The form says what went wrong, and so does the entry, for whoever closes the form and comes back.
  expect(await screen.findAllByText(/Nothing answers there within two seconds/)).toHaveLength(2);
  // A password that has failed isn't sent once more, least of all somewhere else. Another base alone takes the one that's saved.
  const password = () => screen.getByLabelText("Its password") as HTMLInputElement;
  expect(password().value).toBe("");
  expect(password().required).toBe(false);
  await user.type(screen.getByLabelText("Where computers are"), "OU=Workstations,DC=example,DC=com");
  expect(password().required).toBe(false);
  await user.clear(screen.getByLabelText("Servers"));
  await user.type(screen.getByLabelText("Servers"), "dc9.example.com");
  expect(password().required).toBe(true);
  for (const change of [
    () => user.type(screen.getByLabelText("Servers"), "{enter}dc8.example.com"),
    () => user.selectOptions(screen.getByLabelText("Encryption"), "starttls"),
    () => user.type(screen.getByLabelText("Login"), "x"),
    () => user.type(screen.getByLabelText("Certificate of the authority"), "x"),
  ]) {
    await user.type(password(), "another");
    await change();
    expect(password().value).toBe("");
  }
});

test("editing a source whose reused Signing-in directory was removed shows standalone login fields right away", async () => {
  const user = userEvent.setup();
  const broken: ComputerSource = {
    id: "src-removed-signin",
    revision: 1n,
    settings: {
      name: "Orphaned AD",
      signInDirectoryId: "gone-signin-id",
      reuseLogin: true,
      servers: [],
      startTls: false,
      ca: "",
      serviceAccount: "",
      base: "OU=Workstations,DC=example,DC=com",
    },
    on: true,
    reading: false,
    lastError: "",
    lastTruncated: false,
    secretLost: false,
    signInRemoved: true,
    enabledComputers: 5,
    disabledComputers: 0,
    goneComputers: 0,
    dropHeldCount: 0,
    dropHeldTotal: 0,
    dropHeldReads: 0,
    lastGoodCount: 5,
    signInName: "Old Sign-in",
    turnedOff: false,
  };
  const updateSource = vi.fn().mockResolvedValue({ source: broken, steps: [], passed: true });
  const Provided = () => (
    <DirectoryComputersSource.Provider
      value={{
        listSources: async () => ({ sources: [broken], signInDirectories: [] }),
        createSource: vi.fn(),
        updateSource,
        deleteSource: vi.fn(),
        turnOnSource: vi.fn(),
        turnOffSource: vi.fn(),
        readNow: vi.fn(),
        ofDevice: async () => null,
        listComputers: async () => ({ computers: [], total: 0, enabledTotal: 0, disabledTotal: 0, goneTotal: 0, windowsTotal: 0, otherTotal: 0 }),
      }}
    >
      <DirectoryComputers />
    </DirectoryComputersSource.Provider>
  );
  renderApp([page("/settings/directory-computers", Provided, { label: "Settings", to: "/settings/directory-computers", order: 1 })], {
    at: "/settings/directory-computers",
  });

  await screen.findByRole("heading", { name: "Orphaned AD" });
  await user.click(screen.getByRole("button", { name: /^Edit/ }));
  // Standalone fields must appear immediately even with zero signInDirectories.
  await user.type(screen.getByLabelText("Servers"), "dc1.example.com");
  await user.type(screen.getByLabelText("Login"), "panoptes@example.com");
  await user.type(screen.getByLabelText("Its password"), "new-secret");
  await user.click(screen.getByRole("button", { name: "Save changes" }));

  await waitFor(() => expect(updateSource).toHaveBeenCalledTimes(1));
  const [, , sentSettings, sentSecret] = updateSource.mock.calls[0]!;
  expect(sentSettings.reuseLogin).toBe(false);
  expect(sentSettings.signInDirectoryId).toBe("");
  expect(sentSettings.servers).toEqual(["dc1.example.com"]);
  expect(sentSettings.serviceAccount).toBe("panoptes@example.com");
  expect(sentSecret).toBe("new-secret");
});

test("says what's wrong with a directory once, with what Panoptes does about it", async () => {
  const base = {
    revision: 1n, reading: false, lastTruncated: false, secretLost: false, signInRemoved: false, disabledComputers: 0, goneComputers: 0,
    dropHeldCount: 0, dropHeldTotal: 0, dropHeldReads: 0, turnedOff: false, lastGoodCount: 0,
  };
  const shared = { signInDirectoryId: "ad", reuseLogin: true, servers: [], startTls: false, ca: "", serviceAccount: "", base: "" };
  const ago = (hours: number) => new Date(Date.now() - hours * 3_600_000);
  const refused: ComputerSource = {
    ...base, id: "a", settings: { ...shared, name: "Refused AD" }, on: true, lastRead: ago(1), lastGood: ago(72), lastGoodCount: 12, failingSince: ago(48), enabledComputers: 12, signInName: "Example AD",
    lastError: "The directory refused the login: the password has expired. Once the right password is under Signing in, Panoptes reads again by itself. Until then, it tries once a day, so that the account isn't locked.",
  };
  const noted: ComputerSource = { ...base, id: "b", settings: { ...shared, name: "Partly read AD" }, on: true, lastRead: ago(2), lastGood: ago(2), lastGoodCount: 37, enabledComputers: 37, unknownComputers: 3, signInName: "Example AD", lastError: "3 entries aren't in the list." };
  const never: ComputerSource = { ...base, id: "c", settings: { ...shared, name: "Never worked AD" }, on: false, enabledComputers: 0, signInName: "Example AD", lastError: "Nothing answers there within two seconds." };
  const fewer: ComputerSource = { ...base, id: "e", settings: { ...shared, name: "Fewer AD" }, on: true, lastRead: ago(1), lastGood: ago(1), lastGoodCount: 6, enabledComputers: 24, signInName: "Example AD", lastError: "", dropHeldAt: ago(1), dropHeldCount: 18, dropHeldTotal: 24, dropHeldReads: 1 };
  const off: ComputerSource = { ...base, id: "d", settings: { ...shared, name: "Off AD" }, on: false, turnedOff: true, lastRead: ago(1), lastGood: ago(1), lastGoodCount: 5, enabledComputers: 5, signInName: "Example AD", lastError: "Old news." };
  const Provided = () => (
    <DirectoryComputersSource.Provider
      value={{
        listSources: async () => ({ sources: [refused, noted, never, off, fewer], signInDirectories: [] }),
        createSource: vi.fn(), updateSource: vi.fn(), deleteSource: vi.fn(), turnOnSource: vi.fn(), turnOffSource: vi.fn(), readNow: vi.fn(),
        ofDevice: async () => null,
        listComputers: async () => ({ computers: [], total: 0, enabledTotal: 0, disabledTotal: 0, goneTotal: 0, windowsTotal: 0, otherTotal: 0 }),
      }}
    >
      <DirectoryComputers />
    </DirectoryComputersSource.Provider>
  );
  renderApp([page("/settings/directory-computers", Provided, { label: "Settings", to: "/settings/directory-computers", order: 1 })], { at: "/settings/directory-computers" });

  const entry = async (name: string) => (await screen.findByRole("heading", { name })).closest("li")!.textContent!;
  const first = await entry("Refused AD");
  expect(first).toContain("the password has expired. Once the right password is under Signing in, Panoptes reads again by itself. Until then, it tries once a day, so that the account isn't locked. It's been like this for 2 days.");
  // The last read that worked counts, and not the last try.
  expect(first).toContain("Read 12 computers 3 days ago");
  const second = await entry("Partly read AD");
  expect(second).toContain("Read 37 computers 2 hours ago. The list has 40 (37 enabled, 0 disabled, 3 without a state).");
  expect(second).not.toContain("It's been like this");
  expect(await entry("Never worked AD")).toContain("Nothing answers there within two seconds. Press Edit and fix it.");
  expect(await entry("Off AD")).not.toContain("Old news.");
  const fifth = await entry("Fewer AD");
  expect(fifth).toContain("The last read, 1 hour ago, found only 6 of the 24 computers. If the others are still missing in two days, they count as gone.");
  expect(fifth).toContain("The list still has 24 computers (24 enabled, 0 disabled).");
  expect(fifth).not.toContain("Read 24 computers");
});

test("a directory that's off under Signing in is filled in all the same", async () => {
  const user = userEvent.setup();
  const createSource = vi.fn().mockImplementation(async (settings: ComputerSource["settings"]) => ({
    source: { id: "new", revision: 1n, settings, on: true, secretLost: false },
    steps: [{ name: "Connect and sign in", outcome: "failed", text: "Nothing answers there." }],
    passed: false,
  }));
  const off = { id: "ad", name: "Office AD", servers: ["dc1.example.com"], startTls: false, ca: "", serviceAccount: "CN=Panoptes,DC=example,DC=com", on: false };
  const Provided = () => (
    <DirectoryComputersSource.Provider
      value={{
        listSources: async () => ({ sources: [], signInDirectories: [off] }),
        createSource, updateSource: vi.fn(), deleteSource: vi.fn(), turnOnSource: vi.fn(), turnOffSource: vi.fn(), readNow: vi.fn(), ofDevice: vi.fn(), listComputers: vi.fn(),
      }}
    >
      <DirectoryComputers />
    </DirectoryComputersSource.Provider>
  );
  renderApp([page("/settings/directory-computers", Provided, { label: "Settings", to: "/settings/directory-computers", order: 1 })], { at: "/settings/directory-computers" });

  await screen.findByText(/to read with the login from Signing in/);
  await user.click(screen.getByRole("button", { name: "Add a directory" }));
  expect((screen.getByLabelText("Reuse its login as well") as HTMLInputElement).checked).toBe(true);
  await user.click(screen.getByRole("button", { name: "Save directory" }));
  await waitFor(() => expect(createSource).toHaveBeenCalledTimes(1));
  expect(createSource.mock.calls[0]![0]).toMatchObject({ name: "Office AD", signInDirectoryId: "ad", reuseLogin: true, base: "" });
  // Without an answer, the form stays. Whoever wants another login then still has the servers.
  await screen.findByText("Nothing answers there.");
  await user.click(screen.getByLabelText("Reuse its login as well"));
  expect((screen.getByLabelText("Servers") as HTMLTextAreaElement).value).toBe("dc1.example.com");
});

test("the filters of the list are in the page's address, and what's typed isn't", async () => {
  const user = userEvent.setup();
  const at = "/settings/directory-computers";
  const open = (search = "") => renderApp([page(at, DirectoryComputers, { label: "Settings", to: at, order: 1 })], { at: at + search });
  const app = open();
  const rows = async () => within(await screen.findByRole("table", { name: "Computers in the directory" }));
  await (await rows()).findByText("WS-BIRCH");
  await user.selectOptions(screen.getByLabelText("State"), "disabled");
  await user.selectOptions(screen.getByLabelText("System"), "windows");
  await user.type(screen.getByLabelText("Search"), "RETIRED");
  await waitFor(async () => expect((await rows()).queryByText("WS-BIRCH")).toBeNull());
  expect(app.location()).toBe(`${at}?state=disabled&system=windows`);
  await user.selectOptions(screen.getByLabelText("System"), "all");
  expect(app.location()).toBe(`${at}?state=disabled`);
  cleanup();

  // As after a reload.
  open("?state=disabled&system=windows");
  expect(await (await rows()).findByText("RETIRED-PC-09")).toBeTruthy();
  expect((await rows()).queryByText("WS-BIRCH")).toBeNull();
  expect(["State", "System"].map((label) => screen.getByLabelText<HTMLSelectElement>(label).value)).toEqual(["disabled", "windows"]);
  cleanup();

  // Whatever nobody can choose counts as all of them.
  open("?state=nonsense&system=nonsense&directory=nonsense");
  expect(await (await rows()).findByText("WS-BIRCH")).toBeTruthy();
  expect(screen.getByLabelText<HTMLSelectElement>("State").value).toBe("all");
});
