import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import axe from "axe-core";
import { expect, test, vi } from "vitest";
import type { Refusal, RefusalFilter } from "../../../api/networkSignIns";
import { fakeAuth } from "../../../test/render";
import { renderMonitor } from "../testing";

const at = (minutes: number) => new Date(Date.now() - minutes * 60_000);
const one = (id: string, about: Partial<Refusal>): Refusal => ({
  id, kind: "person", account: "EXAMPLE\\sam", accountId: "S-7", mac: "02:00:5e:00:53:01", vendor: "", reason: "wrong password", code: 0, port: "Wi-Fi", at: "ap-lobby", wifi: "Staff", portNumber: 0, policy: "", first: at(5), last: at(1), times: 1, ...about,
});
const evil = "\u202Eevil\u0007";
const all: Refusal[] = [
  one("1", { device: { id: "dev_1", name: "phone-sam" }, times: 212 }),
  one("2", { kind: "unknown", account: "", accountId: "", vendor: "Example Phones", times: 2 }),
  one("3", { reason: "password expired", port: "", at: "", wifi: "", policy: "Staff on Wi-Fi" }),
  one("4", { reason: "account locked", port: "Ethernet", wifi: "", at: "sw-attic", portNumber: 12 }),
  one("5", { reason: "other", code: 23, account: evil, at: evil, wifi: evil, policy: evil }),
  one("6", { reason: "other", fullName: "Sam Rivers" }),
];
const computer = one("7", { kind: "computer", account: "PC-042", accountId: "", reason: "not allowed" });

const asked: RefusalFilter[] = [];
let answer = { refusals: all, next: "", onlyCounted: 0 };
let servers = [{ id: "one" }];
const api = {
  servers: async () => servers,
  refused: async (filter: RefusalFilter, cursor: string) => {
    asked.push(filter);
    if (cursor) return { refusals: [one("8", { account: "EXAMPLE\\older" })], next: "", onlyCounted: 0 };
    return filter.computers ? { ...answer, refusals: [...answer.refusals, computer] } : answer;
  },
};
vi.mock("../../../api/networkSignIns", async (real) => ({ ...(await real<object>()), useSignIns: () => api }));

function show(search = "", role: "admin" | "member" = "admin") {
  asked.length = 0;
  renderMonitor(`/monitor/refused${search}`, { auth: fakeAuth({ signedIn: { role } }) });
}
const rows = async () => (await screen.findAllByRole("listitem")).filter((li) => li.querySelector(".log__who")).map((li) => li.textContent!.replace(/^\d+:\d+.[AP]M/u, ""));

test("says who was refused, why, on what and where", async () => {
  answer = { refusals: all, next: "", onlyCounted: 0 };
  show();
  const list = await waitFor(async () => { const r = await rows(); expect(r).toHaveLength(6); return r; });
  expect(list[0]).toBe("EXAMPLE\\samWrong password, on phone-sam, at ap-lobby, Wi-Fi Staff212 times");
  // The server doesn't say which of the two it was.
  expect(list[1]).toBe("An unknown nameWrong name or password, on 02:00:5e:00:53:01, Example Phones, at ap-lobby, Wi-Fi StaffTwice");
  expect(list[2]).toContain("Password expired, on 02:00:5e:00:53:01, at other places, policy Staff on Wi-Fi");
  expect(list[3]).toContain("Account locked, on 02:00:5e:00:53:01, at sw-attic, port 12");
  expect(list[4]).toContain("Another reason, number 23 on the sign-in server");
  expect(list[4]).not.toContain("\u202E");
  expect(list[5]).toContain("The sign-in server gave no reason");
  expect(list[5]).toMatch(/^Sam Rivers \(EXAMPLE\\sam\)/);
  expect(screen.getAllByRole("link", { name: "EXAMPLE\\sam" })[0]!.getAttribute("href")).toBe("/person?name=EXAMPLE%5Csam");
  expect(screen.getByRole("link", { name: "phone-sam" }).getAttribute("href")).toBe("/device/dev_1");
  expect(document.querySelector(".log__urgent")).toBeNull();
  expect((await axe.run(document.body, { rules: { "color-contrast": { enabled: false } } })).violations).toEqual([]);
});

test("filters by reason and place, and leaves computers out unless somebody wants them", async () => {
  show();
  fireEvent.click(await screen.findByRole("button", { name: "Filters" }));
  await rows();
  expect(asked.at(-1)).toEqual({ computers: false });
  fireEvent.change(screen.getByLabelText("Why"), { target: { value: "password expired" } });
  await waitFor(() => expect(asked.at(-1)).toMatchObject({ reason: "password expired" }));
  fireEvent.change(screen.getByLabelText("Where"), { target: { value: "lob" } });
  await waitFor(() => expect(asked.at(-1)).toMatchObject({ reason: "password expired", place: "lob" }));
  fireEvent.click(screen.getByLabelText("Include computers at their login screen"));
  expect(await screen.findByText("PC-042")).toBeTruthy();
  expect(asked.at(-1)).toMatchObject({ computers: true });
});

test("finds one person or device, without opening the filters", async () => {
  answer = { refusals: all, next: "", onlyCounted: 0 };
  show();
  fireEvent.change(await screen.findByLabelText("Person, device or MAC address"), { target: { value: " sam " } });
  await waitFor(() => expect(asked.at(-1)).toEqual({ who: "sam", computers: false }));
  expect(screen.getByRole("button", { name: "Filters" }).getAttribute("aria-expanded")).toBe("false");
  expect(screen.queryByLabelText("Why")).toBeNull();
});

test("goes on with earlier ones, and says how many were only counted", async () => {
  answer = { refusals: all, next: "more", onlyCounted: 41312 };
  show("?mac=02:00:5e:00:53:01");
  expect(await screen.findByText("And 41,312 more that were too many to list.")).toBeTruthy();
  expect(asked[0]).toMatchObject({ mac: "02:00:5e:00:53:01" });
  await act(async () => fireEvent.click(screen.getByRole("button", { name: "Show earlier ones" })));
  expect(await screen.findByRole("link", { name: "EXAMPLE\\older" })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Show everybody" }));
  await waitFor(() => expect(asked.at(-1)!.mac).toBeUndefined());
});

test("says that nobody was refused", async () => {
  answer = { refusals: [], next: "", onlyCounted: 0 };
  show();
  expect(await screen.findByRole("heading", { name: "Nobody was refused in the last 90 days" })).toBeTruthy();
});

test("doesn't say so if no server reports", async () => {
  answer = { refusals: [], next: "", onlyCounted: 0 };
  servers = [];
  show();
  expect(await screen.findByRole("heading", { name: "No sign-in server reports here yet" })).toBeTruthy();
  expect(screen.getByRole("link", { name: "Add a server" }).getAttribute("href")).toBe("/settings/sign-in-servers");
  servers = [{ id: "one" }];
});

test("is only for administrators", async () => {
  show("", "member");
  await screen.findByRole("heading", { name: "Today" }); // the events, instead
  expect(screen.queryByText("Refused sign-ins")).toBeNull();
  expect(within(document.body).queryByRole("link", { name: "Refused sign-ins" })).toBeNull();
  expect(asked).toEqual([]);
});
