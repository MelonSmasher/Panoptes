import { currentCompletions, startCompletion } from "@codemirror/autocomplete";
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import axe from "axe-core";
import { expect, test, vi } from "vitest";
import { WhoseSource, type HasDevice, type Person, type useWhose } from "../../api/whose";
import { fakeAuth, page, renderApp } from "../../test/render";
import { SearchApiProvider } from "../search/data/context";
import { createSampleApi } from "../search/data/sample";
import type { ParsedQuery } from "../search/data/types";
import { knowsWhose, namesIn, People } from "../search/results/People";
import { findEditor, renderSearch, resultsFor, type } from "../search/testing";
import { personPath } from "../../parts/PersonLink";
import PersonPage from "./PersonPage";

vi.hoisted(() => vi.stubEnv("VITE_SAMPLE", "true"));

function show(name: string, role: "admin" | "member" = "admin") {
  const api = createSampleApi();
  renderApp([page("/person", () => <SearchApiProvider value={api}><PersonPage /></SearchApiProvider>)], { at: personPath(name), auth: fakeAuth({ signedIn: { role } }) });
}
const part = (name: string) => screen.findByRole("region", { name });
const devicesIn = (region: HTMLElement) => within(region).getAllByRole("rowheader").map((r) => r.textContent);
const row = (region: HTMLElement, device: string) => within(region).getByRole("link", { name: device }).closest("tr")!;

test("has a person's devices, and those that they've only signed in on", async () => {
  show("example\\SAM");
  expect(await screen.findByRole("heading", { level: 1, name: "EXAMPLE\\sam" })).toBeTruthy();
  const theirs = await part("Their devices");
  expect(row(theirs, "ws-rowan").textContent).toMatch(/^ws-rowanComputer.*Personal\w+ \d+33 of 90 days3 days ago$/);
  expect(row(theirs, "tank").textContent).toMatch(/ or before8 of 90 days1 minute ago$/);
  expect(within(theirs).getByRole("link", { name: "Show in the search" }).getAttribute("href")).toBe(`/?${new URLSearchParams({ q: 'person.id:S-7,"EXAMPLE\\\\sam"' })}`);
  expect(screen.queryByText(/^Others have had the name/)).toBeNull();
  const others = await part("Also signed in on");
  expect(row(others, "ws-birch").textContent).toBe("ws-birchComputerOfficeCompany22 of 90 days3 minutes ago");
  // The last sign-in is the newest of all, whoever's device that was.
  expect(document.querySelector(".device__now")!.textContent).toMatch(/^Last signed in 1 minute agoon tank at Office/);
  expect((await axe.run(document.body, { rules: { "color-contrast": { enabled: false } } })).violations).toEqual([]);
});

test("says first why somebody can't get on, and where", async () => {
  show("EXAMPLE\\sam");
  const refused = await part("Refused sign-ins");
  // For the same reason on the same device, it's one line, however many days and places it was.
  expect(within(refused).getAllByRole("row").slice(1).map((r) => [...r.children].map((c) => c.textContent))).toEqual([["Password expired", "ws-rowan", "ap-lobby, Wi-Fi Staff and 2 more", "53", "3 minutes ago"]]);
  expect(within(refused).getByRole("link", { name: "See them all" })).toBeTruthy();
  expect(refused.compareDocumentPosition(await part("Their devices")) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
});

test("says of an account that it's left out, and of a name that it's only that", async () => {
  show("EXAMPLE\\help-desk");
  expect((await screen.findByText("This account is left out.")).parentElement!.textContent).toMatch(/sam said so (30 days|1 month) ago\. See the settings/);
  expect((await part("Their devices")).textContent).toMatch(/No device is known to be theirs\.$/);
  expect(row(await part("Also signed in on"), "ws-willow").textContent).toContain("ComputerLabCompany");
  expect(row(await part("Also signed in on"), "ws-cedar")).toBeTruthy();
});

test("a name that somebody has said by hand has a page, too", async () => {
  show("Laboratory of applied acoustics, second floor, room 2.114");
  expect(row(await part("Their devices"), "ws-elm").textContent).toContain("Company, says alma");
  expect(screen.getByText("Entered by hand, and no account")).toBeTruthy();
});

test("says that others have had a name, in the way that it was asked for", async () => {
  show("example\\ROBIN");
  expect((await screen.findByText(/^Others have had the name/)).textContent).toBe("Others have had the name example\\ROBIN before.");
  expect(screen.getByRole("heading", { level: 1, name: "Robin Ahlberg" })).toBeTruthy();
});

test("whoever isn't in the directory any more keeps their name", async () => {
  show("EXAMPLE\\kim");
  expect(await screen.findByRole("heading", { level: 1, name: "Kim Vale" })).toBeTruthy();
  expect(document.querySelector(".somebody__who")!.textContent).toBe("EXAMPLE\\kimLibraryNot in the directory any more");
});

test("has the full name, the account beside it, and the department as a way to its devices", async () => {
  show("EXAMPLE\\alma");
  expect(await screen.findByRole("heading", { level: 1, name: "Alma Reyes" })).toBeTruthy();
  const who = document.querySelector<HTMLElement>(".somebody__who")!;
  expect(who.textContent).toBe("EXAMPLE\\almaLibrary");
  expect(within(who).getByRole("link", { name: "Library" }).getAttribute("href")).toBe(`/?${new URLSearchParams({ q: "department:Library" })}`);
  expect((await axe.run(document.body, { rules: { "color-contrast": { enabled: false } } })).violations).toEqual([]);
});

test("a department finds the devices of its people, and a full name leads to its person", async () => {
  sessionStorage.setItem("panoptes.results-view", "lines");
  const app = renderSearch(resultsFor("department:library"));
  const line = (await screen.findByRole("link", { name: "ws-alder" })).closest(".row")!;
  expect(line.textContent).toContain("Alma Reyes (EXAMPLE\\alma)");
  expect(screen.queryByRole("link", { name: "ws-rowan" })).toBeNull();
  await app.go(resultsFor('person:"alma reyes"'));
  expect(within(await screen.findByText(/^Person:/)).getByRole("link", { name: "Alma Reyes" }).getAttribute("href")).toBe("/person?name=EXAMPLE%5Calma");
});

/** A person with this many devices, and one of them where they signed in last. */
function has(theirs: number, others: number, name = "EXAMPLE\\sam") {
  const device = (id: string, mine: boolean): HasDevice => ({ device: { id, name: id }, type: "", hidden: false, ownership: "unknown", theirs: mine, days: 0 });
  const all = [...Array.from({ length: theirs }, (_, i) => device(`mine-${i}`, true)), ...Array.from({ length: others }, (_, i) => device(`other-${i}`, false))];
  const some = (list: HasDevice[], n: number) => list.slice((n - 1) * 2, n * 2);
  const person = vi.fn(async (_: string, n = 1): Promise<Person> => ({
    name, accountId: "", total: theirs, totalOthers: others, last: { ...all.at(-1)!, last: new Date(Date.now() - 60_000) },
    devices: [...some(all.filter((d) => d.theirs), n), ...some(all.filter((d) => !d.theirs), n)],
  }));
  const api = createSampleApi();
  const source = { person } as unknown as ReturnType<typeof useWhose>;
  renderApp([page("/person", () => <WhoseSource.Provider value={source}><SearchApiProvider value={api}><PersonPage /></SearchApiProvider></WhoseSource.Provider>)], { at: personPath(name), auth: fakeAuth({ signedIn: { role: "admin" } }) });
}

test("many devices come in pages, and where they signed in last is known from the start", async () => {
  has(3, 5);
  expect(devicesIn(await part("Their devices"))).toHaveLength(2);
  expect(document.querySelector(".device__now")!.textContent).toMatch(/on other-4$/);
  expect(screen.getByRole("button", { name: "Show more, 3 are left" })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Show more, 1 is left" }));
  await waitFor(() => expect(devicesIn(screen.getByRole("region", { name: "Also signed in on" }))).toHaveLength(4));
  expect(devicesIn(await part("Their devices"))).toHaveLength(3);
  fireEvent.click(screen.getByRole("button", { name: "Show more, 1 is left" }));
  await waitFor(() => expect(devicesIn(screen.getByRole("region", { name: "Also signed in on" }))).toHaveLength(5));
  expect(screen.queryByRole("button", { name: /^Show more/ })).toBeNull();
});

test("shows the devices of the last week, or at least five, and the others when somebody asks", async () => {
  const ago = (days: number) => new Date(Date.now() - days * 86_400_000);
  const device = (id: string, theirs: boolean, last: Date): HasDevice => ({ device: { id, name: id }, type: "", hidden: false, ownership: "unknown", theirs, days: 1, last });
  const devices = [...[0, 1, 2, 3, 4, 5, 6, 8, 30, 80].map((d) => device(`mine-${d}`, true, ago(d))), ...[1, 20, 21, 22, 23, 24].map((d) => device(`other-${d}`, false, ago(d)))];
  const person = vi.fn(async (): Promise<Person> => ({ name: "EXAMPLE\\sam", accountId: "", total: 10, totalOthers: 6, devices }));
  const api = createSampleApi();
  renderApp([page("/person", () => <WhoseSource.Provider value={{ person } as unknown as ReturnType<typeof useWhose>}><SearchApiProvider value={api}><PersonPage /></SearchApiProvider></WhoseSource.Provider>)], { at: personPath("EXAMPLE\\sam"), auth: fakeAuth({ signedIn: { role: "admin" } }) });
  const [theirs, others] = [await part("Their devices"), await part("Also signed in on")];
  expect(devicesIn(theirs)).toEqual([0, 1, 2, 3, 4, 5, 6].map((d) => `mine-${d}`));
  expect(devicesIn(others)).toEqual([1, 20, 21, 22, 23].map((d) => `other-${d}`));
  fireEvent.click(within(theirs).getByRole("button", { name: "Show more, 3 are left" }));
  expect(devicesIn(theirs)).toHaveLength(10);
  expect(devicesIn(others)).toHaveLength(5);
  expect(person).toHaveBeenCalledTimes(1); // they were there already
});

test("an account that's left out has a way to all of its devices, too", async () => {
  has(0, 3);
  expect(devicesIn(await part("Also signed in on"))).toHaveLength(2);
  expect(screen.queryByRole("link", { name: /in the search/ })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Show more, 1 is left" }));
  await waitFor(() => expect(devicesIn(screen.getByRole("region", { name: "Also signed in on" }))).toHaveLength(3));
});

test("nobody by that name, and nobody but administrators", async () => {
  show("<img src=x>");
  expect(await screen.findByRole("heading", { name: "Nobody is called that here" })).toBeTruthy();
});

test("others don't get to see it", async () => {
  show("EXAMPLE\\sam", "member");
  expect(await screen.findByRole("heading", { name: "Only administrators see who has which device" })).toBeTruthy();
});

test.each(["person:sam", "sam"])("the search leads to people: %s", async (query) => {
  renderSearch(resultsFor(query));
  const above = await screen.findByText(/^Person:/);
  const link = within(above).getByRole("link", { name: "EXAMPLE\\sam" });
  expect(link.getAttribute("href")).toBe("/person?name=EXAMPLE%5Csam");
});

test("the results say whose they are", async () => {
  sessionStorage.setItem("panoptes.results-view", "full");
  renderSearch(resultsFor("person:sam"));
  const card = (await screen.findByRole("link", { name: "ws-rowan" })).closest("article")!;
  expect(within(card).getByText(/^Personal,/).textContent).toBe("Personal, EXAMPLE\\sam");
});

test("also in one line, if that's what somebody asks", async () => {
  sessionStorage.setItem("panoptes.results-view", "lines");
  const app = renderSearch(resultsFor("ownership:company"));
  const line = (await screen.findByRole("link", { name: "ws-alder" })).closest(".row")!;
  expect(line.textContent).toContain("The company's, Alma Reyes (EXAMPLE\\alma)");
  await app.go(resultsFor("use:shared"));
  // Another device calls itself that too, and could be named in a line.
  const row = await waitFor(() => document.querySelector(".row__name[href='/device/dev_15']")!.closest(".row")!);
  expect(row.textContent).toContain("The company's, shared");
});

test("one line still says what a device is if nothing is known about whose it is", async () => {
  sessionStorage.setItem("panoptes.results-view", "lines");
  renderSearch(resultsFor("-ownership:company -ownership:personal"));
  const what = (await screen.findByRole("link", { name: "prn-front-desk" })).closest(".row")!.querySelector(".row__what")!;
  expect(what.textContent).toMatch(/printer/i);
});

test("that nobody knows whose it is, or that it's too early to say, is nothing to say", () => {
  expect([{}, { ownership: "unknown" as const }, { ownership: "unknown" as const, use: "early" }].map(knowsWhose)).toEqual([false, false, false]);
  expect([{ ownership: "company" as const }, { use: "shared" }, { use: "adapter" }, { person: "Room 12", use: "main" }].map(knowsWhose)).toEqual([true, true, true, true]);
});

const asked = (...terms: string[]): ParsedQuery => ({ normalized: "", alternatives: [{ device: terms.map((text) => ({ text, filter: "person", implied: false, called: false })), present: [], absent: [] }], errors: [], warnings: [] });
const words = asked();

test.each([
  ["Jo", ["Jo"]], ["Jane Doe", ["Jane Doe"]], ["O'Brien", ["O'Brien"]], ['"Jane Doe"', ["Jane Doe"]], ["Zoë", ["Zoë"]],
  ["j", []], ["192.0.2.1", []], ["2114", []], ["port:22", []], ["00:00:5e:00:53:01", []],
])("a query that could be a name: %s", (query, names) => expect(namesIn(query, words)).toEqual(names));

test("person: can have several names", () => {
  expect(namesIn("x", asked("person:sam,alma", 'person:"Jane Doe","EXAMPLE\\\\jo"', "-person:lee", "person:sam"))).toEqual(["sam", "alma", "Jane Doe", "EXAMPLE\\jo"]);
});

test("each name that was asked for leads to somebody", async () => {
  renderSearch(resultsFor("person:sam,alma"));
  expect((await screen.findByText(/^People:/)).textContent).toBe("People: EXAMPLE\\sam, Alma Reyes (EXAMPLE\\alma)");
});

test("of many names, only as many are looked up as are shown", async () => {
  const people = vi.fn(async (name: string) => [{ name: `EXAMPLE\\${name}` }]);
  const source = { people } as unknown as ReturnType<typeof useWhose>;
  const all = Array.from({ length: 40 }, (_, i) => `n${i}`);
  renderApp([page("/", () => <WhoseSource.Provider value={source}><People query="x" parsed={asked(`person:${all.join(",")}`)} /></WhoseSource.Provider>)], { auth: fakeAuth({ signedIn: { role: "admin" } }) });
  expect((await screen.findByText(/^People:/)).textContent).toBe("People: EXAMPLE\\n0, EXAMPLE\\n1, EXAMPLE\\n2, EXAMPLE\\n3, EXAMPLE\\n4 and more");
  expect(people.mock.calls.map(([name]) => name)).toEqual(["n0", "n1", "n2", "n3", "n4"]);
});

test("the search bar offers people by their name, and not only the most common ones", async () => {
  renderSearch("/");
  const view = await findEditor();
  type(view, "person:help");
  await waitFor(() => expect(view.dom.querySelector(".q-name.q-on-device")).toBeTruthy()); // it knows the filters by then
  act(() => view.focus());
  act(() => void startCompletion(view));
  // No device is mainly theirs, so counting the devices wouldn't find them.
  await waitFor(() => expect(currentCompletions(view.state).map((o) => o.label)).toEqual(["EXAMPLE\\help-desk"]));
});

test("the search bar offers departments by the word that people would type", async () => {
  renderSearch("/");
  const view = await findEditor();
  const offered = async (typed: string, ...want: string[]) => {
    type(view, typed);
    act(() => view.focus());
    act(() => void startCompletion(view)); // once: another start would end the one before
    await waitFor(() => expect(currentCompletions(view.state).map((o) => o.label)).toEqual(want));
  };
  type(view, "department:lib");
  await waitFor(() => expect(view.dom.querySelector(".q-name.q-on-device")).toBeTruthy()); // it knows the filters by then
  await offered("department:lib", "Library");
  await offered("depart", "department:");
});
