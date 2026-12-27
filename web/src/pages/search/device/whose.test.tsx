import { Code, ConnectError } from "@connectrpc/connect";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, test, vi } from "vitest";
import type { Refusal, RefusalPage, SignIn } from "../../../api/networkSignIns";
import type { Whose } from "../../../api/whose";
import { fakeAuth } from "../../../test/render";
import { renderSearch, strayImages } from "../testing";

const ago = (days: number) => new Date(Date.now() - days * 86_400_000);
const none: Whose = { ownership: "unknown", person: "", use: "", personDays: 0, days: 0, computer: "", computers: 0, computersUnanswered: false, leftOut: [] };
const api = vi.hoisted(() => ({ device: vi.fn(), set: vi.fn(async (..._: unknown[]): Promise<{ changed: number; leftAlone?: number }> => ({ changed: 1 })), people: vi.fn(async () => [{ name: "EXAMPLE\\alma", fullName: "Alma Reyes" }, { name: "EXAMPLE\\sam" }]) }));
const signIns = vi.hoisted(() => ({ device: vi.fn(), refused: vi.fn(async (): Promise<RefusalPage> => ({ refusals: [], next: "", onlyCounted: 0 })) }));
vi.mock("../../../api/whose", async (real) => ({ ...(await real<object>()), useWhose: () => api }));
vi.mock("../../../api/networkSignIns", async (real) => ({ ...(await real<object>()), useSignIns: () => signIns }));

function show(whose: Partial<Whose>, people: SignIn[] = [], role: "admin" | "member" = "admin", reportsMissing = false, gap?: { since: Date; until: Date }) {
  api.device.mockResolvedValue({ ...none, ...whose });
  signIns.device.mockResolvedValue({ entries: people, reportsMissing, gap });
  return renderSearch("/device/dev_02", {}, fakeAuth({ signedIn: { role } }));
}
const block = () => screen.findByRole("region", { name: "Whose it is" });

beforeEach(() => vi.clearAllMocks());

test.each<[string, Partial<Whose>, string, string]>([
  ["a laptop", { ownership: "company", person: "EXAMPLE\\sam", use: "main", personDays: 18, days: 20, computer: "EXAMPLE\\PC-042$", lastDay: ago(0) }, "The company's, mainly used by EXAMPLE\\sam.",
    "Main userEXAMPLE\\sam, today, on 1 of the last 90 daysWhyThe computer PC-042 from the company's domain signed in."],
  ["a phone", { ownership: "personal", person: "EXAMPLE\\sam", use: "early", personDays: 1, days: 1, lastDay: ago(0) }, "Personal, EXAMPLE\\sam's.", "Everybody signed in through a policy that's only for personal devices.EXAMPLE\\sam was the first to sign in on it."],
  ["one policy for everything", { person: "EXAMPLE\\sam", use: "main", personDays: 6, days: 6, lastDay: ago(0) }, "Mainly used by EXAMPLE\\sam.", "Main userEXAMPLE\\sam, today, on 1 of the last 90 days"],
  ["a room", { ownership: "company", use: "shared", days: 20, computer: "PC-1$", lastDay: ago(0) }, "The company's, and several people use it.", "Nobody signed in much more often than the others."],
  ["too early", { use: "early", days: 3, lastDay: ago(0) }, "Nobody knows yet whose it is.", "It's too early to say who mainly uses it, with 3 of 5 days that have a sign-in."],
  ["a dock", { ownership: "company", use: "adapter", computers: 2 }, "The company's, an adapter that 2 computers use.", "The company's computers signed in on it with their own accounts."],
  ["set up again", { ownership: "company", use: "adapter", computers: 2, maybeSetUpAgain: true }, "The company's, set up again, or an adapter that 2 computers use.", "A second computer signed in on it within the last two weeks."],
  ["after a long break", { ownership: "company", person: "EXAMPLE\\sam", use: "main", personDays: 0, days: 1, computer: "PC-1$", lastDay: ago(0) }, "The company's, mainly used by EXAMPLE\\sam.", "EXAMPLE\\sam used it before a long break."],
  ["nobody has answered", { computer: "EXAMPLE\\PC-042$", computersUnanswered: true }, "Nobody knows yet whose it is.", "The computer PC-042 signed in with its own account. Say whether that makes it the company's"],
  ["after a server was deleted", { use: "early", days: 2, lastDay: ago(0), countsFrom: ago(3) }, "Nobody knows yet whose it is.", " don't count."],
  ["some that weren't stored", { person: "EXAMPLE\\sam", use: "main", personDays: 7, days: 7, lastDay: ago(0), notStored: ago(3) }, "Mainly used by EXAMPLE\\sam.", "Some sign-ins weren't stored, the last one "],
  ["a gap after four days", { use: "early", days: 4, lastDay: ago(0), gapUntil: ago(0) }, "Nobody knows yet whose it is.", "had a gap that ended today."],
  ["a gap after two days", { use: "early", days: 2, lastDay: ago(0), gapUntil: ago(1) }, "Nobody knows yet whose it is.", "had a gap that ended yesterday."],
  ["the first run", { workingOut: true }, "Whose it is is being worked out.", "It's still being worked out."],
  ["by hand", { ownership: "company", ownershipByHand: { by: "alma", at: ago(3) }, person: "Room 12", personByHand: { by: "alma", at: ago(3) } }, "The company's, Room 12 has it.", "alma said 3 days ago whose it is."],
  ["a full name", { ownership: "personal", person: "EXAMPLE\\sam", personFullName: "Sam Rivers", use: "early", personDays: 1, days: 1, lastDay: ago(0) }, "Personal, Sam Rivers (EXAMPLE\\sam).", "Sam Rivers was the first to sign in on it."],
  ["long ago", { ownership: "personal", person: "EXAMPLE\\sam", use: "main", personDays: 20, days: 20, lastDay: ago(60) }, "Personal, EXAMPLE\\sam's.", "That's from the last sign-in, on "],
])("says whose it is at the top, and why further down: %s", async (_, whose, answer, why) => {
  // Without a sign-in, there's nothing to work out, and the page says nothing.
  show(whose, [{ kind: "person", account: "EXAMPLE\\sam", last: ago(0), days: 1 }]);
  const below = (await block()).textContent;
  expect(document.querySelector(".device__whose")!.textContent).toBe(answer);
  expect(below).toContain(why);
  expect(answer + below).not.toMatch(/ownership|policy_|undefined|NaN/);
});

test("says that sign-ins are missing, also if there are none at all any more", async () => {
  show({ countsFrom: ago(3) });
  const says = (await block()).textContent;
  expect(says).toContain("It's too early to say who mainly uses it");
  expect(says).toMatch(/Sign-ins before .* don't count\./);
  expect(document.querySelector(".device__whose")!.textContent).toBe("Nobody knows yet whose it is.");
});

test("says nothing of a gap once somebody has said whose it is", async () => {
  show({ ownership: "personal", ownershipByHand: { by: "alma", at: ago(3) }, person: "EXAMPLE\\sam", use: "early", personDays: 4, days: 4, lastDay: ago(0), gapUntil: ago(3) });
  expect((await block()).textContent).not.toContain("had a gap");
});

test("doesn't say that on a dock, where days don't matter", async () => {
  show({ ownership: "company", use: "adapter", computers: 2, countsFrom: ago(3) });
  expect((await block()).textContent).not.toContain("don't count");
});

test("who signed in stays apart from who it belongs to, and a refused name from both", async () => {
  const user = userEvent.setup();
  show({ use: "early", days: 2, lastDay: ago(0) }, [
    { kind: "person", account: "EXAMPLE\\sam", last: ago(0), days: 2 },
    { kind: "person", account: "EXAMPLE\\lee", last: ago(2), days: 1 },
    { kind: "hint", account: "PC-042", last: ago(0), days: 1 },
  ]);
  const here = await block();
  expect(here.textContent).toContain("Last sign-inEXAMPLE\\sam, today, on 2 of the last 90 days");
  expect(here.textContent).toContain("Calls itselfPC-042, which the server refused");
  expect(within(here).getByText("Others").nextElementSibling!.textContent).toMatch(/^Show it/);
  await user.click(within(here).getByText("Show it"));
  expect(within(here).getByRole("listitem").textContent).toContain("EXAMPLE\\lee");
});

test("an account that's left out doesn't count, and says so", async () => {
  show({ person: "EXAMPLE\\sam", use: "main", personDays: 6, days: 6, lastDay: ago(0), leftOut: ["EXAMPLE\\help-desk"] }, [
    { kind: "person", account: "EXAMPLE\\help-desk", last: ago(0), days: 2 },
    { kind: "person", account: "EXAMPLE\\sam", last: ago(1), days: 6 },
  ]);
  const here = await block();
  expect(here.textContent).toContain("Last sign-inEXAMPLE\\help-desk, today, on 2 of the last 90 days, left out");
  // Somebody else was the last one, so the main user's days are said on their own.
  expect(here.textContent).toContain("EXAMPLE\\sam signed in on 6 of the last 6 days with a sign-in.");
  expect(within(here).getByRole("listitem", { hidden: true }).textContent).not.toContain("left out");
});

test("a name that may be a computer's isn't called refused", async () => {
  show({}, [{ kind: "uncertain", account: "PC-050", last: ago(0), days: 1 }]);
  const text = (await block()).textContent;
  expect(text).toContain("MaybePC-050, a computer that signed in under that name");
  expect(text).not.toContain("refused");
});

test("asks whether two are one, and what they're called is only text", async () => {
  show({ namesake: { id: "dev_05", name: "<img src=x>\u202e" }, person: "<b>x</b>", use: "main", personDays: 5, days: 5, lastDay: ago(0) });
  const here = await block();
  expect(here.textContent).toContain("which may be the same one");
  expect(within(here).getByRole("link", { name: /<img src=x>/ }).getAttribute("href")).toBe("/device/dev_05");
  expect(strayImages()).toEqual([]);
  expect(here.querySelector("b")).toBeNull();
});

test("both can be set by hand, and only what has changed is sent", async () => {
  const user = userEvent.setup();
  show({ person: "EXAMPLE\\sam", use: "main", personDays: 6, days: 6, lastDay: ago(0) });
  await user.click(within(await block()).getByRole("button", { name: "Say whose it is" }));
  await user.selectOptions(screen.getByLabelText("This device is"), "The company's");
  await user.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.set).toHaveBeenCalledWith(["dev_02"], { ownership: "company" }, undefined));
  await user.click(await screen.findByRole("button", { name: "Say whose it is" }));
  await user.type(screen.getByLabelText("Who has it"), "Room 12");
  await user.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.set).toHaveBeenLastCalledWith(["dev_02"], { person: "Room 12" }, undefined));
});

test("what was said can be taken back", async () => {
  const user = userEvent.setup();
  show({ ownership: "company", ownershipByHand: { by: "alma", at: ago(3) }, person: "Room 12", personByHand: { by: "alma", at: ago(3) } });
  await user.click(within(await block()).getByRole("button", { name: "Change whose it is" }));
  await user.selectOptions(screen.getByLabelText("This device is"), "Whatever the sign-ins say");
  await user.clear(screen.getByLabelText("Who has it"));
  await user.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(api.set).toHaveBeenCalledWith(["dev_02"], { ownership: "unknown", person: "" }, undefined));
});

test("a device on which nobody signs in has one line, with the button in it", async () => {
  show({});
  const line = within(await block()).getByText("Whose it is", { selector: "dt" }).nextElementSibling as HTMLElement;
  expect(line.textContent!.trim()).toBe("Not known Say whose it is");
  expect(within(line).getByRole("button", { name: "Say whose it is" })).toBeTruthy();
  expect(document.querySelector(".device__whose")).toBeNull();
});

test("says if a server has stopped reporting, but not on a device that nobody signs in on", async () => {
  show({ person: "EXAMPLE\\sam", use: "main", personDays: 5, days: 5, lastDay: ago(0) }, [], "admin", true);
  expect((await block()).textContent).toContain("Possible gapsNewer sign-ins, because a sign-in server has stopped reporting");
});

test("the reason is there for whoever asks", async () => {
  const user = userEvent.setup();
  show({ ownership: "company", person: "EXAMPLE\\sam", use: "main", personDays: 18, days: 20, computer: "EXAMPLE\\PC-042$", lastDay: ago(0) }, [{ kind: "person", account: "EXAMPLE\\sam", last: ago(0), days: 18 }]);
  const fold = within(await block()).getByText("Why").closest("details")!;
  expect(fold.open).toBe(false);
  await user.click(within(fold).getByText("Why"));
  expect(fold.open).toBe(true);
  expect(fold.textContent).toContain("The computer PC-042 from the company's domain signed in.");
});

test.each<[string, Partial<Whose>, number | undefined, boolean]>([
  ["the last sign-in is older than the gap", { person: "EXAMPLE\\sam", use: "main", personDays: 9, days: 9 }, 5, true],
  ["somebody has signed in since", { person: "EXAMPLE\\sam", use: "main", personDays: 9, days: 9 }, 1, false],
  ["it's too early to say who mainly uses it", { use: "early", days: 3 }, 1, true],
  ["somebody has said who has it", { person: "Room 12", personByHand: { by: "alma", at: ago(3) }, days: 3 }, 1, false],
  ["nobody has ever signed in on it", { computer: "PC-1$" }, undefined, false],
])("a gap in the sign-ins is only worth a word if it can change the answer: %s", async (_, whose, last, says) => {
  show(whose, last === undefined ? [{ kind: "hint", account: "PC-1", last: ago(0), days: 1 }] : [{ kind: "person", account: "EXAMPLE\\sam", last: ago(last), days: 3 }], "admin", false, { since: ago(4), until: ago(3) });
  expect(/Possible gaps.*Sign-ins from /.test((await block()).textContent!)).toBe(says);
});

test("that a server has stopped reporting makes no difference on the day of the last sign-in", async () => {
  show({ person: "EXAMPLE\\sam", use: "main", personDays: 5, days: 5, lastDay: ago(0) }, [{ kind: "person", account: "EXAMPLE\\sam", last: ago(0), days: 5 }], "admin", true);
  expect((await block()).textContent).not.toContain("Possible gaps");
});

test("members don't see any of it", async () => {
  show({ ownership: "company" }, [], "member");
  await screen.findByRole("heading", { level: 1 });
  expect(screen.queryByRole("region", { name: "Whose it is" })).toBeNull();
  expect(api.device).not.toHaveBeenCalled();
});

test("says who was refused on it, why and where, and leads to the rest", async () => {
  const one: Refusal = { id: "1", kind: "person", account: "EXAMPLE\\sam", accountId: "S-7", mac: "02:00:5e:00:53:01", vendor: "", reason: "password expired", code: 0, port: "Wi-Fi", at: "ap-lobby", wifi: "Staff", portNumber: 0, policy: "", first: ago(1), last: ago(1), times: 3 };
  signIns.refused.mockResolvedValue({ refusals: [one, { ...one, id: "2", kind: "unknown", account: "", reason: "wrong password", times: 1 }, ...["3", "4", "5", "6"].map((id) => ({ ...one, id, fullName: "Sam Rivers" }))], next: "", onlyCounted: 0 });
  show({});
  const refused = await screen.findByRole("region", { name: "Refused sign-ins" });
  // Sam was refused five times for the same reason, which is one line.
  const rows = within(refused).getAllByRole("row").slice(1).map((r) => [...r.children].map((c) => c.textContent));
  expect(rows).toEqual([
    ["Password expired", "EXAMPLE\\sam", "ap-lobby, Wi-Fi Staff", "15", "1 day ago"],
    ["Wrong name or password", "An unknown name", "ap-lobby, Wi-Fi Staff", "1", "1 day ago"],
  ]);
  expect(within(refused).getByRole("link", { name: "See them all" }).getAttribute("href")).toBe("/monitor/refused?device=dev_02");
  expect(signIns.refused).toHaveBeenCalledWith({ deviceId: "dev_02", accountId: undefined }, "", expect.anything());
});

test("leaves that out for others than administrators", async () => {
  show({}, [], "member");
  await screen.findByRole("heading", { level: 1 });
  expect(signIns.refused).not.toHaveBeenCalled();
});

test("whoever says it second is told what somebody else has said, and nothing that was typed is lost", async () => {
  const user = userEvent.setup();
  const page = show({ revision: "r1" });
  await user.click(within(await block()).getByRole("button", { name: "Say whose it is" }));
  const person = screen.getByLabelText<HTMLInputElement>("Who has it");
  await user.type(person, "Room 12");
  // The page finds out by itself. The button says something else then, and the form stays.
  api.device.mockResolvedValue({ ...none, revision: "r2", ownership: "company", ownershipByHand: { by: "alma", at: ago(0) }, person: "Room 9", personByHand: { by: "alma", at: ago(0) } });
  await page.refresh();
  expect([person.isConnected, person.value]).toEqual([true, "Room 12"]);
  api.set.mockRejectedValueOnce(new ConnectError("somebody has changed this since you opened it", Code.Aborted));
  await user.click(screen.getByRole("button", { name: "Save" }));
  const anyway = await screen.findByRole("button", { name: "Save mine anyway" });
  expect(api.set).toHaveBeenLastCalledWith(["dev_02"], { person: "Room 12" }, "r1");
  expect(anyway.closest("form")!.querySelector("[role=alert]")!.textContent).toContain("This device isThe company'sWho has itRoom 9");
  await user.click(anyway);
  // What's sent is what's in the form, compared with what they were shown.
  await waitFor(() => expect(api.set).toHaveBeenLastCalledWith(["dev_02"], { ownership: "unknown", person: "Room 12" }, "r2"));
});

test("saying whose it is of a device that's hidden by now says that nothing was saved", async () => {
  const user = userEvent.setup();
  show({});
  await user.click(within(await block()).getByRole("button", { name: "Say whose it is" }));
  await user.type(screen.getByLabelText("Who has it"), "Room 12");
  api.set.mockResolvedValueOnce({ changed: 0, leftAlone: 1 });
  await user.click(screen.getByRole("button", { name: "Save" }));
  await screen.findByText("This device is hidden or gone, so nothing was saved.");
  expect(screen.getByLabelText<HTMLInputElement>("Who has it").value).toBe("Room 12");
});
