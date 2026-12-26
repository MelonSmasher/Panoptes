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
  renderApp([page("/settings/*", Provided, { label: "Settings", to: "/settings", order: 9 })], { at: "/settings/dhcp", auth: fakeAuth({ signedIn: { role } }) });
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

test("it says which networks a server couldn't read", async () => {
  const [east] = await createSampleLeases().servers();
  show({ servers: async () => [{ ...east!, unread: ["198.51.100.0/25"] }] });
  expect((await server("DHCP East")).textContent).toContain("The server couldn't read 198.51.100.0/25. The previous leases stay.");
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
  expect(screen.getByText(/^\.\\Send-DhcpLeases\.ps1 -Endpoint .*\/api\/v1\/dhcp-leases$/)).toBeTruthy();
  expect(add).toHaveBeenCalledWith("DHCP West", expect.objectContaining({ name: "lab" }));
  await user.click(screen.getByRole("button", { name: "I've copied the key" }));
  expect(screen.queryByText("example-only")).toBeNull();
});

test("deleting one says what goes with it", async () => {
  const user = userEvent.setup();
  const remove = vi.fn(async () => {});
  show({ remove });
  await user.click(within(await server("DHCP East")).getByRole("button", { name: /^Delete/ }));
  expect((await server("DHCP East")).textContent).toContain("the names that only DHCP East gave move to the history");
  await user.click(screen.getByRole("button", { name: "Delete the server" }));
  await screen.findByText("Deleted DHCP East. Within a minute, its leases go, and the names that only it gave move to the history.");
  expect(remove).toHaveBeenCalledWith("lease_1");
});

test("an editor sees them, and can't add or delete any", async () => {
  show({}, "member");
  const east = await server("DHCP East");
  expect(within(east).queryByRole("button")).toBeNull();
  expect(within(await block()).queryByRole("button", { name: /^Add/ })).toBeNull();
});
