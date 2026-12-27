// The overview of a device on which nothing answers, as on nearly every laptop and phone.
import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { fakeAuth } from "../../../test/render";
import { createSampleApi } from "../data/sample";
import type { Service } from "../data/types";
import { renderSearch } from "../testing";

// Whose it is and when it was here are the sample's, too.
vi.hoisted(() => vi.stubEnv("VITE_SAMPLE", "true"));

const tank = await createSampleApi().device("dev_02");
const silent = (port: number): Service => ({ ...tank.services[0]!, key: `s${port}`, port, protocol: "", source: "active", data: "", fields: [], product: undefined, version: undefined, page: undefined, certificate: undefined, screenshot: undefined, noLogin: false });
const page = async () => (await screen.findByRole("heading", { name: "What it is" })).closest<HTMLElement>(".overview")!;
const columns = (overview: HTMLElement) => [...overview.children].map((c) => c.className);

test("a quiet device has where it is, what it is, whose it is and when it was here next to each other, and the notes after that", async () => {
  renderSearch("/device/dev_15");
  const overview = await page();
  await within(overview).findByRole("heading", { name: "On the network" });
  expect(columns(overview)).toEqual(["overview__where", "overview__what", "overview__whose", "overview__times", "overview__ours"]);
  expect(overview.className).toBe("overview overview--quiet");
  expect(within(overview).getAllByRole("heading", { level: 2 }).map((h) => h.textContent)).toEqual(["Plugged in at", "What it is", "Whose it is", "In Active Directory", "On the network", "Notes on it", "One device, or two?"]);
});

test("a quiet device has its notes in the place of whose it is if nobody knows that, or may know", async () => {
  const laptop = await createSampleApi().device("dev_15");
  renderSearch("/device/dev_x", { device: async () => ({ ...laptop, id: "dev_x", locations: [] }) });
  const overview = await page();
  await waitFor(() => expect(overview.className).toBe("overview overview--quiet overview--nowhere overview--nobodys"));
  expect(columns(overview)).toEqual(["overview__what", "overview__whose", "overview__ours"]);
  expect(within(overview).getByRole("button", { name: "Say whose it is" })).toBeTruthy();
  cleanup();
  renderSearch("/device/dev_15", {}, fakeAuth({ signedIn: { role: "member" } }));
  expect((await page()).className).toBe("overview overview--quiet overview--nobodys");
});

test("a quiet device shows a few times that it was here, and the rest to whoever asks", async () => {
  renderSearch("/device/dev_14", { device: async () => ({ ...(await createSampleApi().device("dev_14")), services: [] }) });
  const times = () => within(screen.getByRole("table", { name: "On the network" })).getAllByRole("row").slice(1);
  await screen.findByRole("table", { name: "On the network" });
  expect(times()).toHaveLength(5);
  await userEvent.click(screen.getByRole("button", { name: "Show more" }));
  await waitFor(() => expect(times()).toHaveLength(20));
});

test("a quiet device keeps what somebody has typed about it once something answers", async () => {
  const user = userEvent.setup();
  let services: Service[] = [];
  const { refresh } = renderSearch("/device/dev_02", { device: async () => ({ ...tank, services }) });
  await page();
  await user.type(await screen.findByLabelText("New tag"), "rack");
  services = [silent(2000)];
  await refresh();
  await screen.findByRole("region", { name: "What answers" });
  expect(screen.getByLabelText<HTMLInputElement>("New tag").value).toBe("rack");
});
