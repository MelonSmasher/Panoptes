import { Code, ConnectError } from "@connectrpc/connect";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { createSampleSettings } from "../data/sample";
import { renderSettings } from "../testing";

const entry = async (name: string) => (await screen.findByRole("heading", { name })).closest("li")!;

function setUp() {
  const sample = createSampleSettings();
  const setCommonPorts = vi.fn(sample.setCommonPorts);
  return { api: { ...sample, setCommonPorts }, setCommonPorts };
}

test("shows the list for every site, and those of sites with their own", async () => {
  renderSettings("/settings/ports");
  expect((await entry("Every other site")).textContent).toContain("The list that Panoptes comes with");
  expect((await entry("Lab")).textContent).toContain("22, 80, 443, 3000, 5025, 8000-8003, 9090");
  // What's built in can't be reset.
  expect(within(await entry("Every other site")).queryByRole("button", { name: /Reset/ })).toBeNull();
});

test("a new list starts with what's common everywhere", async () => {
  const user = userEvent.setup();
  const { api, setCommonPorts } = setUp();
  const { commonPorts, sites } = await api.network();
  renderSettings("/settings/ports", { api });
  await user.click(await screen.findByRole("button", { name: "Add a list for a site" }));
  await user.selectOptions(await screen.findByLabelText("Site"), "Office");
  expect(screen.queryByRole("option", { name: "Lab" })).toBeNull();
  await user.type(screen.getByLabelText("TCP"), " 65535");
  await user.click(screen.getByRole("button", { name: "Add the list" }));
  await screen.findByText("Added a list for Office.");
  const { tcp, udp } = commonPorts[0]!;
  expect(setCommonPorts).toHaveBeenCalledWith(sites.find((s) => s.name === "Office")!.id, { tcp: [...tcp, 65535], udp }, "none");
});

test("a mistake is pointed out before anything is saved", async () => {
  const user = userEvent.setup();
  const { api, setCommonPorts } = setUp();
  renderSettings("/settings/ports", { api });
  await user.click(await screen.findByRole("button", { name: "Edit Lab" }));
  await user.clear(screen.getByLabelText("UDP"));
  await user.type(screen.getByLabelText("UDP"), "53 dns");
  await user.click(screen.getByRole("button", { name: "Save the list" }));
  expect((await screen.findByRole("alert")).textContent).toContain(`"dns" isn't a port`);
  expect(setCommonPorts).not.toHaveBeenCalled();
});

test("the list for every site can be changed, and put back", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/ports");
  await user.click(await screen.findByRole("button", { name: "Edit Every other site" }));
  await user.clear(screen.getByLabelText("TCP"));
  await user.type(screen.getByLabelText("TCP"), "22");
  await user.click(screen.getByRole("button", { name: "Save the list" }));
  await user.click(await screen.findByRole("button", { name: "Reset Every other site" }));
  await user.click(screen.getByRole("button", { name: "Reset the list" }));
  expect((await entry("Every other site")).textContent).toContain("The list that Panoptes comes with");
});

test("a site without its own list goes by the one for every site", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/ports");
  await user.click(await screen.findByRole("button", { name: "Delete Lab" }));
  await user.click(screen.getByRole("button", { name: "Delete the list" }));
  await screen.findByText("Lab goes by the list for every site again.");
  expect(await entry("Every site")).toBeTruthy();
  expect(screen.queryByRole("heading", { name: "Lab" })).toBeNull();
});

const refusal = () => new ConnectError("somebody has changed this since you opened it", Code.Aborted);

test("a list that somebody has deleted meanwhile is empty now, and can still be saved", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const setCommonPorts = vi.fn((..._: Parameters<typeof sample.setCommonPorts>) => Promise.reject(refusal()));
  let gone = false;
  const network = async () => {
    const now = await sample.network();
    return gone ? { ...now, commonPorts: now.commonPorts.filter(({ site }) => site?.name !== "Lab") } : now;
  };
  renderSettings("/settings/ports", { api: { ...sample, network, setCommonPorts } });
  await user.click(await screen.findByRole("button", { name: "Edit Lab" }));
  const tcp = screen.getByLabelText<HTMLInputElement>("TCP");
  await user.clear(tcp);
  await user.type(tcp, "22, 2222");
  gone = true;
  await user.click(screen.getByRole("button", { name: "Save the list" }));
  await screen.findByRole("button", { name: "Save mine anyway" });
  // Only the conflict notice is shown, not a contradictory "gone" banner above it.
  expect(screen.getAllByRole("alert")).toHaveLength(1);
  expect(screen.queryByText(/^This is gone now/)).toBeNull();
  await user.click(screen.getByRole("button", { name: "Save mine anyway" }));
  expect(tcp.isConnected).toBe(true);
  expect(tcp.value).toBe("22, 2222");
  expect(setCommonPorts.mock.calls.at(-1)![2]).toBe("none");
});

test("if somebody else has added lists for two sites, switching back still warns before saving", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const sites = (await sample.network()).sites;
  const office = sites.find((s) => s.name === "Office")!;
  const otherSite = sites.find((s) => s.name !== "Office" && s.name !== "Lab")!;
  let theirs = false;
  const setCommonPorts = vi.fn(async (...[siteId, ports, revision]: Parameters<typeof sample.setCommonPorts>) => {
    if (theirs && siteId === office.id && revision !== "r1") throw refusal();
    if (theirs && siteId === otherSite.id && revision !== "r2") throw refusal();
    await sample.setCommonPorts(siteId, ports);
  });
  const network = async () => {
    const now = await sample.network();
    if (!theirs) return now;
    const extra = [
      { site: office, tcp: [8443], udp: [], builtIn: false, revision: "r1" },
      { site: otherSite, tcp: [9443], udp: [], builtIn: false, revision: "r2" },
    ].filter((e) => !now.commonPorts.some(({ site }) => site?.id === e.site.id));
    return { ...now, commonPorts: [...now.commonPorts, ...extra] };
  };
  renderSettings("/settings/ports", { api: { ...sample, network, setCommonPorts } });
  await user.click(await screen.findByRole("button", { name: "Add a list for a site" }));
  await user.selectOptions(await screen.findByLabelText("Site"), office.id);
  const tcp = screen.getByLabelText<HTMLInputElement>("TCP");
  await user.clear(tcp);
  await user.type(tcp, "2222");
  theirs = true;
  await user.click(screen.getByRole("button", { name: "Add the list" }));
  expect((await screen.findByRole("alert")).textContent).toContain("TCP8443");
  // Conflict on a second site does not erase the conflict on the first.
  await user.selectOptions(screen.getByLabelText("Site"), otherSite.id);
  expect(screen.queryByRole("alert")).toBeNull();
  await user.click(screen.getByRole("button", { name: "Add the list" }));
  expect((await screen.findByRole("alert")).textContent).toContain("TCP9443");
  await user.selectOptions(screen.getByLabelText("Site"), office.id);
  expect(screen.getByRole("alert").textContent).toContain("TCP8443");
  await user.click(screen.getByRole("button", { name: "Save mine anyway" }));
  await screen.findByText("Added a list for Office.");
  expect(setCommonPorts.mock.calls.at(-1)).toEqual([office.id, { tcp: [2222], udp: expect.anything() }, "r1"]);
});

test("a list that somebody else has changed isn't taken away by whoever saw another one", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  let revision = "r1";
  const network = async () => {
    const all = await sample.network();
    return { ...all, commonPorts: all.commonPorts.map((list) => ({ ...list, revision })) };
  };
  const resetCommonPorts = vi.fn(sample.resetCommonPorts);
  const page = renderSettings("/settings/ports", { api: { ...sample, network, resetCommonPorts } });
  await user.click(await screen.findByRole("button", { name: "Delete Lab" }));
  revision = "r2";
  await page.refresh();
  await user.click(screen.getByRole("button", { name: "Delete the list" }));
  await waitFor(() => expect(resetCommonPorts).toHaveBeenCalledWith("site_lab", "r1"));
});
