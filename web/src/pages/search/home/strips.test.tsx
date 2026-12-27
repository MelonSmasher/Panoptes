import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import type { Mark, Occupancy, Part, RangeOccupancy } from "../data/occupancy";
import { renderSearch } from "../testing";

const free: Part = { inUse: 0, isNew: 0, wrong: 0, gone: 0, openPorts: 0 };
const mark = (part: number, name: string, wrong = false): Mark => ({ part, ip: `198.51.100.${part}`, device: { id: `dev_${name}`, name }, wrong, isNew: !wrong });

function range(id: string, more: Partial<RangeOccupancy> = {}): RangeOccupancy {
  const parts = Array.from({ length: 256 }, () => ({ ...free }));
  Object.assign(parts[10]!, { inUse: 1, openPorts: 1 });
  Object.assign(parts[20]!, { inUse: 1, openPorts: 3, wrong: 1 });
  Object.assign(parts[30]!, { gone: 1 });
  return {
    id, cidr: "198.51.100.0/24", site: { id: `site_${id}`, name: id }, space: { id: "aspace_main", name: "main" },
    inUse: 2, isNew: 0, wrong: 1, gone: 1, parts, partPrefix: 32, marks: [mark(20, "nvr", true)], ...more,
  };
}
const show = (ranges: RangeOccupancy[], more = 0) => renderSearch("/", { occupancy: async (): Promise<Occupancy> => ({ ranges, more, offline: [], unwatched: [] }) });
const strip = (name: RegExp | string) => screen.findByRole("slider", { name });
const says = (element: HTMLElement) => element.getAttribute("aria-valuetext");

test("a strip says how full its range is, and names what's new or wrong", async () => {
  show([range("Office")]);
  const office = await strip("Office, 198.51.100.0/24: 2 of 254 in use, 1 wrong, 1 not seen lately");
  expect(within(office).getByText("nvr")).toBeTruthy();
  const name = screen.getByRole("link", { name: /^Office 198\.51\.100\.0\/24/ });
  expect(new URL(name.getAttribute("href")!, "http://x").searchParams.get("q")).toBe("net:198.51.100.0/24 aspace:main");
});

test("the arrow keys go from device to device, and enter opens one", async () => {
  const user = userEvent.setup();
  const app = show([range("Office")]);
  const office = await strip(/^Office/);
  act(() => office.focus());
  const seen: (string | null)[] = [];
  for (const key of ["ArrowRight", "ArrowRight", "ArrowRight", "ArrowRight", "ArrowLeft", "Home", "End"]) {
    await user.keyboard(`{${key}}`);
    seen.push(says(office));
  }
  expect(seen).toEqual([
    "198.51.100.10, 1 port open",
    "nvr, 198.51.100.20, 3 ports open, something's wrong",
    "198.51.100.30, not seen lately",
    "198.51.100.30, not seen lately", // nothing comes after it
    "nvr, 198.51.100.20, 3 ports open, something's wrong",
    "198.51.100.10, 1 port open",
    "198.51.100.30, not seen lately",
  ]);
  await user.keyboard("{Escape}");
  expect(says(office)).toBe("2 of 254 in use, 1 wrong, 1 not seen lately");
  await user.keyboard("{End}{ArrowLeft}{Enter}");
  expect(app.location()).toBe("/device/dev_nvr");
});

test("an address whose device isn't known yet leads to a search for it", async () => {
  const user = userEvent.setup();
  const app = show([range("Office")]);
  const office = await strip(/^Office/);
  act(() => office.focus());
  await user.keyboard("{ArrowRight}{Enter}");
  expect(new URL(app.location(), "http://x").searchParams.get("q")).toBe("ip:198.51.100.10 aspace:main");
});

test("who has an address is asked once somebody stops there", async () => {
  const user = userEvent.setup();
  renderSearch("/");
  const office = await strip(/^Office, 192\.0\.2\.0\/24/);
  act(() => office.focus());
  await user.keyboard("{ArrowRight}{ArrowRight}");
  await waitFor(() => expect(says(office)).toMatch(/^ap-lobby, 192\.0\.2\.2, 2 ports open/));
});

test("a range that nobody is watching is the first one, says since when and why, and is hollow", async () => {
  const since = new Date();
  since.setHours(0, 5, 0, 0);
  show([range("Office"), range("Lab", { wrong: 0, marks: [], notWatched: { since, watchers: [{ who: { id: "e", name: "eye-lab" }, offline: true }] } })]);
  await strip("Lab, 198.51.100.0/24: 2 of 254 in use when somebody last looked, 1 not seen lately");
  const row = screen.getByText(/^Nobody has looked since 12:05\sAM, because eye-lab is offline$/).closest("li")!;
  expect(row.className).toContain("strips__range--was");
  expect(document.querySelectorAll(".strips__range--was")).toHaveLength(1);
  expect(document.querySelectorAll(".bars__was")).toHaveLength(1);
});

test("networks that nobody has ever reached don't take the place of those with devices", async () => {
  const never = (n: number) => ({ ...range(`Harbor ${n}`, { inUse: 0, isNew: 0, wrong: 0, gone: 0, marks: [], notWatched: { watchers: [{ who: { id: "e", name: "eye-lab" }, offline: false }] } }), id: `never${n}` });
  show([...Array.from({ length: 9 }, (_, i) => never(i)), range("Office")]);
  expect(await strip(/^Office/)).toBeTruthy();
  expect(screen.queryByText(/^Nobody has/)).toBeNull();
  expect(screen.getByRole("button", { name: "9 more ranges" })).toBeTruthy();
});

test("what nobody watches is said as it was, and is hollow in the window of sixteen too", async () => {
  vi.stubGlobal("matchMedia", vi.fn(() => ({ matches: true, addEventListener() {}, removeEventListener() {} })));
  const user = userEvent.setup();
  show([range("Lab", { notWatched: { since: new Date(), watchers: [{ who: { id: "e", name: "eye-lab" }, offline: true }] } })]);
  const lab = await strip(/^Lab/);
  act(() => lab.focus());
  await user.keyboard("{ArrowRight}");
  await waitFor(() => expect(document.querySelector(".window__link")?.textContent).toMatch(/^198\.51\.100\.10, had 1 port open when somebody last looked/));
  expect(document.querySelectorAll(".window .bars__used:not(.bars__was)")).toHaveLength(0);
  await user.keyboard("{ArrowRight}");
  await waitFor(() => expect(says(lab)).toBe("nvr, 198.51.100.20, had 3 ports open, something was wrong when somebody last looked"));
  vi.unstubAllGlobals();
});

test("a finger opens sixteen addresses, and then a device", async () => {
  show([range("Office")]);
  const office = await strip(/^Office/);
  office.querySelector<HTMLElement>(".bars")!.getBoundingClientRect = () => ({ left: 0, width: 256 }) as DOMRect;
  // jsdom has no pointer events with a type. As in Safari, the click itself doesn't say that it was a finger.
  fireEvent(office, Object.assign(new MouseEvent("pointerdown", { bubbles: true }), { pointerType: "touch" }));
  fireEvent(office, new MouseEvent("click", { bubbles: true, clientX: 19 }));
  const link = await screen.findByRole("link", { name: "nvr, 198.51.100.20, 3 ports open, something's wrong" });
  expect(link.getAttribute("href")).toBe("/device/dev_nvr");
  expect(screen.getByText("198.51.100.16")).toBeTruthy();
  expect(screen.getByText("198.51.100.31")).toBeTruthy();
});

test("where the page is narrow, the arrow keys open them too, because there's no room for a line", async () => {
  const narrow = vi.fn(() => ({ matches: true, addEventListener() {}, removeEventListener() {} }));
  vi.stubGlobal("matchMedia", narrow);
  const user = userEvent.setup();
  show([range("Office")]);
  const office = await strip(/^Office/);
  act(() => office.focus());
  await user.keyboard("{ArrowRight}");
  await waitFor(() => expect(document.querySelector(".window__link")?.textContent).toMatch(/^198\.51\.100\.10, 1 port open/));
  expect(document.querySelector(".strip__readout")).toBeNull();
  await user.keyboard("{Escape}");
  expect(document.querySelector(".window")).toBeNull();
  vi.unstubAllGlobals();
});

test("ranges without news wait behind a button, in one line each", async () => {
  const user = userEvent.setup();
  const quiet = (id: string) => range(id, { wrong: 0, isNew: 0, marks: [], inUse: 1 });
  show([quiet("a"), quiet("b"), quiet("c"), range("d"), quiet("e"), quiet("f")], 2);
  await strip(/^d/);
  const shown = screen.getAllByRole("slider").length;
  await user.click(screen.getByRole("button", { name: `${6 - shown + 2} more ranges` }));
  expect(screen.getAllByRole("img", { name: /in use/ })).toHaveLength(6 - shown);
  expect(screen.getByText("2 smaller ranges aren't listed.")).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Fewer ranges" }));
  expect(screen.queryAllByRole("img", { name: /in use/ })).toHaveLength(0);
});

test("IPv6 has no strip, only words, and a large range says what a bar is", async () => {
  const parts = Array.from({ length: 16 }, (_, i) => ({ ...free, inUse: i * 10 }));
  show([
    range("Six", { cidr: "2001:db8:10::/64", parts: [], marks: [], inUse: 7, wrong: 0, gone: 0 }),
    range("Large", { cidr: "198.18.0.0/20", parts, partPrefix: 24, marks: [], wrong: 0, gone: 0, inUse: 1200 }),
  ]);
  const large = await strip(/^Large/);
  expect(screen.getAllByRole("slider")).toHaveLength(1);
  expect(screen.getByText("7 in use")).toBeTruthy();
  expect(screen.getByText("Each bar is a /24")).toBeTruthy();
  act(() => large.focus());
  fireEvent.keyDown(large, { key: "End" });
  expect(says(large)).toBe("198.18.15.0/24, 150 in use");
});

test("without anything to show there's no block for it", async () => {
  renderSearch("/", { occupancy: () => Promise.reject(new Error("no")) });
  await screen.findByRole("heading", { name: "Needs a look" });
  expect(screen.queryByRole("region", { name: "Your ranges" })).toBeNull();
});

test("names from the network are only text", async () => {
  show([range("<b>x</b>", { marks: [mark(20, "<img src=x>\u202e", true)] })]);
  const evil = await strip(/^<b>x<\/b>/);
  expect(evil.textContent).toContain("<img src=x>\\u202e");
  expect(document.querySelector("main img, main b")).toBeNull();
});
