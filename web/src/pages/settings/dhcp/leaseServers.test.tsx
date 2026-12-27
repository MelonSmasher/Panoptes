import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { createSampleLeases, LeasesSource } from "../../../api/dhcpLeases";
import { fakeAuth, page, renderApp } from "../../../test/render";
import { createSampleSettings } from "../data/sample";
import { SettingsApiProvider } from "../data/source";
import SettingsPage from "../SettingsPage";

function show(leases: Partial<ReturnType<typeof createSampleLeases>> = {}, role: "admin" | "member" = "admin") {
  const source = { ...createSampleLeases(), ...leases };
  const Provided = () => (
    <LeasesSource value={source}>
      <SettingsApiProvider value={createSampleSettings()}>
        <SettingsPage />
      </SettingsApiProvider>
    </LeasesSource>
  );
  renderApp([page("/settings/*", Provided, { label: "Settings", to: "/settings", order: 9 })], { at: "/settings/dhcp", auth: fakeAuth({ signedIn: { role, version: { name: "v1.4.0", since: new Date() } } }) });
}
const block = () => screen.findByRole("region", { name: "Names from leases" });
const server = async (name: string) => (await within(await block()).findByRole("heading", { name })).closest("li")!;

test("a server that sends its leases has its counts, and what couldn't be used", async () => {
  show();
  const east = await server("DHCP East");
  expect(east.textContent).toContain("1,840 leases, 1,212 of them for devices that Panoptes knows");
  expect(east.textContent).toContain("Last heard 12 minutes ago, in the address space main, added by ash");
  await userEvent.click(within(east).getByText("213 leases not used"));
  expect(within(east).getByText("210 in networks for visitors")).toBeTruthy();
});

test("it leads to the device that a server is, if that's known", async () => {
  const [east] = await createSampleLeases().servers();
  show({ servers: async () => [{ ...east!, machine: { id: "dev 9", name: "dc-1", probably: false } }, { ...east!, id: "b", name: "DHCP West", machine: { id: "dev_10", name: "srv-9", probably: true } }, { ...east!, id: "c", name: "DHCP North", machine: undefined }] });
  expect((await server("DHCP East")).textContent).toContain("Runs on dc-1");
  expect(within(await server("DHCP East")).getByRole("link", { name: "dc-1" }).getAttribute("href")).toBe("/device/dev%209");
  expect((await server("DHCP West")).textContent).toContain("Probably runs on srv-9");
  expect((await server("DHCP North")).textContent).not.toMatch(/runs on/i);
});

test("it says which networks a server couldn't read", async () => {
  const [east] = await createSampleLeases().servers();
  show({ servers: async () => [{ ...east!, unread: ["198.51.100.0/25"] }] });
  expect((await server("DHCP East")).textContent).toContain("The server couldn't read 198.51.100.0/25.");
});

test("adding one shows the key once, with what to run", async () => {
  const user = userEvent.setup();
  const add = vi.fn(async () => "example-only");
  show({ add });
  await user.click(await screen.findByRole("button", { name: "Add a server that sends leases" }));
  await user.type(await screen.findByLabelText("Server name"), "DHCP West");
  await user.selectOptions(screen.getByLabelText("Address space of its networks"), "lab");
  await user.click(screen.getByRole("button", { name: "Create the key" }));
  await screen.findByText("example-only");
  const steps = within(screen.getByRole("heading", { name: "Paste the key" }).closest("ol")!);
  expect(steps.getByRole("link", { name: "Download" }).getAttribute("href")).toBe("/api/v1/setup/panoptes-leases-v1.4.0.zip");
  const command = steps.getByRole("group", { name: "The command that installs the scripts" }).querySelector("code")!.textContent;
  expect(command).toContain("panoptes-leases-v1.4.0.zip");
  expect(command).toContain("Install-PanoptesDhcpLeases.ps1");
  expect(command).not.toContain("example-only");
  expect(add).toHaveBeenCalledWith("DHCP West", expect.objectContaining({ name: "lab" }));
  await user.click(screen.getByRole("button", { name: "I've copied the key" }));
  expect(screen.queryByText("example-only")).toBeNull();
});

test("deleting one says what goes with it", async () => {
  const user = userEvent.setup();
  const remove = vi.fn(async () => {});
  show({ remove });
  await user.click(within(await server("DHCP East")).getByRole("button", { name: /^Delete/ }));
  expect((await server("DHCP East")).textContent).toContain("Its key stops working and its leases are deleted.");
  await user.click(screen.getByRole("button", { name: "Delete the server" }));
  await screen.findByText("Deleted DHCP East.");
  expect(remove).toHaveBeenCalledWith("lease_1");
});

test("an editor sees them, and can't add or delete any", async () => {
  show({}, "member");
  const east = await server("DHCP East");
  expect(within(east).queryByRole("button")).toBeNull();
  expect(screen.queryByText("Update the scripts")).toBeNull();
  expect(within(await block()).queryByRole("button", { name: /^Add/ })).toBeNull();
});

test("the installer is available again without issuing a key", async () => {
  show();
  await userEvent.click(await screen.findByText("Update the scripts"));
  expect(screen.getByRole("link", { name: "Download" }).getAttribute("download")).toBe("panoptes-leases-v1.4.0.zip");
  expect(screen.queryByRole("group", { name: "The key" })).toBeNull();
});

test("says how full each network is, the fullest first, and which one is nearly full", async () => {
  show();
  const rows = within(await screen.findByRole("region", { name: "How full each network is" })).getAllByRole("listitem");
  expect(rows).toHaveLength(3);
  expect(rows[0]!.textContent).toMatch(/^192\.0\.2\.0\/24 ?93%Nearly full for 2 days93 of 100 addresses taken, 6 reservedDHCP East and DHCP West30 days, up to \d+% on /);
  expect(within(rows[0]!).getByRole("link", { name: "192.0.2.0/24" }).getAttribute("href")).toBe("/range/range_office");
  expect(rows[1]!.textContent).not.toContain("Nearly full");
  expect(within(rows[2]!).queryByRole("link")).toBeNull();
});

test("lists ten networks until somebody wants all, and says when a server went silent", async () => {
  const [first] = (await createSampleLeases().networks({ days: 1 })).networks;
  const many = Array.from({ length: 12 }, (_, i) => ({ ...first!, network: `10.0.${i}.0/24`, days: [], read: new Date(Date.now() - 3 * 86_400_000) }));
  show({ networks: async () => ({ networks: many, total: 14, given: [] }) });
  const part = within(await screen.findByRole("region", { name: "How full each network is" }));
  expect(part.getAllByRole("listitem")).toHaveLength(10);
  expect(part.getAllByRole("listitem")[0]!.textContent).toContain("heard 3 days ago");
  await userEvent.click(part.getByRole("button", { name: "Show all 12" }));
  expect(part.getAllByRole("listitem")).toHaveLength(12);
  expect(part.getByText("And 2 more that are emptier.")).toBeTruthy();
});

test("says nothing of networks before a server does", async () => {
  show({ networks: async () => ({ networks: [], total: 0, given: [] }) });
  await block();
  expect(screen.queryByRole("region", { name: "How full each network is" })).toBeNull();
});
