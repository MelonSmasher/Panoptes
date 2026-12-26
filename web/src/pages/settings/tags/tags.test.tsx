import { create } from "@bufbuild/protobuf";
import { Code, ConnectError, createRouterTransport } from "@connectrpc/connect";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { PreviewTagRuleRequestSchema, ShutOut, TagRuleService, type PreviewTagRuleRequest } from "../../../gen/panoptes/api/v1/tag_rule_pb";
import { fakeAuth } from "../../../test/render";
import { createSampleSettings } from "../data/sample";
import type { TagRulePreview } from "../data/tagRules";
import { tagRulesServer } from "../data/tagRulesServer";
import { renderSettings } from "../testing";

const entry = async (name: string) => (await screen.findByRole("heading", { name })).closest("li")!;
const changes = () => screen.findByRole("status", { name: "What changes" });
const as = (role: "member" | "viewer") => fakeAuth({ signedIn: { username: "kit", role } });

test("the list says what each is, how many have it, and which is off", async () => {
  renderSettings("/settings/tags");
  expect((await entry("instrument")).textContent).toContain("Everything that port:5025 finds2 devices have it because of this, and 1 device never gets it");
  expect((await entry("old printer")).textContent).toContain("Turned off");
  // There's one way to them, and it isn't a search for the tag: that also finds whoever has it from somebody.
  expect(within(await entry("camera")).queryByRole("link", { name: /devices/ })).toBeNull();
});

test("a new one shows who would get it before anybody can add it", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const createTagRule = vi.fn(sample.createTagRule);
  renderSettings("/settings/tags", { api: { ...sample, createTagRule } });
  await user.click(await screen.findByRole("button", { name: "Add a tag" }));
  const add = () => screen.getByRole("button", { name: "Add the tag" });
  expect(add()).toHaveProperty("disabled", true);
  await user.type(screen.getByLabelText("Tag"), " industrial");
  await user.type(screen.getByLabelText("Search that finds the devices"), "port:502");
  expect(add()).toHaveProperty("disabled", true);
  expect((await changes()).textContent).toBe("3 devices get the tag industrialplc-pressplc-ovenplc-conveyor");
  await waitFor(() => expect(add()).toHaveProperty("disabled", false));
  await user.click(add());
  expect(await screen.findByText("Added industrial.")).toBeTruthy();
  expect(createTagRule).toHaveBeenCalledWith({ tag: "industrial", query: "port:502", enabled: true });
  expect((await entry("industrial")).textContent).toContain("3 devices have it");
});

test("what can't be a rule's search is explained, with what works instead", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/tags");
  await user.click(await screen.findByRole("button", { name: "Add a tag" }));
  await user.type(screen.getByLabelText("Tag"), "kitchen");
  await user.type(screen.getByLabelText("Search that finds the devices"), "kitchen");
  const search = screen.getByLabelText("Search that finds the devices");
  const why = await screen.findByRole("alert");
  expect(why.textContent).toBe("Write name:kitchen for what a device is called, or service.text:kitchen for what a service says. A plain word also finds notes, and the tags that people give.");
  expect(search.getAttribute("aria-describedby")).toContain(why.id);
  expect(search.getAttribute("aria-invalid")).toBe("true");
  expect(document.activeElement).toBe(search);
  expect(screen.getByRole("button", { name: "Add the tag" })).toHaveProperty("disabled", true);
});

test("a change says who gets it and who loses it, and turning it off as well", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/tags");
  await user.click(await screen.findByRole("button", { name: "Edit instrument" }));
  // Nothing is different yet, so nothing is said, also if somebody in their seven days wouldn't be found now.
  const save = screen.getByRole("button", { name: "Save the tag" });
  expect(save).toHaveProperty("disabled", true);
  await new Promise((done) => setTimeout(done, 600));
  expect(screen.queryByRole("status", { name: "What changes" })).toBeNull();
  await user.clear(screen.getByLabelText("Search that finds the devices"));
  await user.type(screen.getByLabelText("Search that finds the devices"), "port:502");
  await waitFor(async () => expect((await changes()).textContent).toBe("3 devices get the tag instrumentplc-pressplc-ovenplc-conveyor2 devices lose the automatic tag instrument nowscope-1scope-2"));
  await user.click(screen.getByLabelText("Turned on"));
  await waitFor(async () => expect((await changes()).textContent).toBe("2 devices lose the automatic tag instrument nowscope-1scope-2"));
  await waitFor(() => expect(save).toHaveProperty("disabled", false));
  await user.click(save);
  await waitFor(async () => expect((await entry("instrument")).textContent).toContain("Turned off"));
});

test("deleting one says who loses it, a few by name", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const previewTagRule = vi.fn(sample.previewTagRule);
  renderSettings("/settings/tags", { api: { ...sample, previewTagRule } });
  await user.click(await screen.findByRole("button", { name: "Delete camera" }));
  expect((await screen.findByText("64 devices lose the automatic tag camera now")).closest("div")!.textContent).toContain("cam-10and 54 more");
  await user.click(screen.getByRole("button", { name: "Delete it" }));
  expect(await screen.findByText("No device gets the tag camera by this search any more.")).toBeTruthy();
  expect(screen.queryByRole("heading", { name: "camera" })).toBeNull();
  expect(previewTagRule).toHaveBeenCalledTimes(1); // nobody asks about one that's gone
});

test("its devices are listed page by page, and an editor can say that one doesn't fit", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/tags", { auth: as("member") });
  expect(screen.queryByRole("button", { name: /^(Add|Edit|Delete)/ })).toBeNull();
  await user.click(await screen.findByRole("button", { name: "Devices camera" }));
  const list = await screen.findByRole("region", { name: "They have it" });
  expect(await within(list).findByText("Page 1 of 2")).toBeTruthy();
  await user.click(within(list).getByRole("button", { name: "Next" }));
  await user.click(await within(list).findByRole("button", { name: "Take it off: cam-64" }));
  const never = await screen.findByRole("region", { name: "They never get it" });
  await user.click(await within(never).findByRole("button", { name: "Allow it again: cam-64" }));
  await waitFor(() => expect(screen.queryByRole("region", { name: "They never get it" })).toBeNull());
});

test("whoever may not change anything can read it, and a failure says why", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  const app = renderSettings("/settings/tags", { auth: as("viewer") });
  await user.click(await screen.findByRole("button", { name: "Devices instrument" }));
  expect(await screen.findByRole("link", { name: "scope-1" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: /Take it off/ })).toBeNull();
  app.endSession();
  renderSettings("/settings/tags", { auth: as("member"), api: { ...sample, declineTag: async () => { throw new ConnectError("there's no such device", Code.NotFound); } } });
  await user.click(await screen.findByRole("button", { name: "Devices instrument" }));
  await user.click(await screen.findByRole("button", { name: "Take it off: scope-1" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/no such device/i);
});

test("one that's changing says so, and one with a problem stands still and says why", async () => {
  const sample = createSampleSettings();
  const [first, second] = await sample.tagRules();
  renderSettings("/settings/tags", { api: { ...sample, tagRules: async () => [{ ...first!, problem: "the search finds more than 10000 devices; make it narrower", underway: true }, { ...second!, underway: true }] } });
  const one = await entry(first!.settings.tag);
  expect(one.textContent).toContain("It doesn't work: the search finds more than 10000 devices");
  expect(one.textContent).not.toContain("changing right now");
  expect((await entry(second!.settings.tag)).textContent).toContain("that's changing right now");
});

test("speaks with the server", async () => {
  const asked: PreviewTagRuleRequest[] = [];
  const api = tagRulesServer(
    createRouterTransport(({ service }) => {
      service(TagRuleService, {
        listTagRules: () => ({ rules: [{ tagRuleId: "r1", settings: { tag: "plc", query: "port:502", enabled: true }, devices: 3, exceptions: 1, problem: "", underway: true }] }),
        previewTagRule: (request) => { asked.push(request); return { finds: 2, gain: { total: 1, devices: [{ id: "a", name: "A" }] }, shutOut: [ShutOut.WITHOUT_VULNERABILITIES, ShutOut.WITHOUT_NOTES, 99 as ShutOut] }; },
        listTagRuleDevices: ({ exceptions, page }) => ({ total: page, devices: exceptions ? [{ device: { id: "a", name: "A" } }] : [] }),
      });
    }),
  );
  expect(await api.tagRules()).toEqual([{ id: "r1", settings: { tag: "plc", query: "port:502", enabled: true }, devices: 3, exceptions: 1, checked: undefined, problem: "", underway: true }]);
  expect(await api.previewTagRule("r1", undefined)).toEqual({ finds: 2, gain: { total: 1, devices: [{ id: "a", name: "A" }] }, lose: { total: 0, devices: [] }, shutOut: ["vulnerabilities", "notes"] });
  await api.previewTagRule(undefined, { tag: "x", query: "port:1", enabled: false });
  expect(asked).toEqual([create(PreviewTagRuleRequestSchema, { tagRuleId: "r1" }), create(PreviewTagRuleRequestSchema, { settings: { tag: "x", query: "port:1" } })]);
  expect(await api.tagRuleDevices("r1", true, 2)).toEqual({ total: 2, devices: [{ device: { id: "a", name: "A" }, since: new Date(0) }] });
});

test("a rule that's off promises nothing", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/tags");
  await user.click(await screen.findByRole("button", { name: "Edit old printer" }));
  await user.type(screen.getByLabelText("Search that finds the devices"), " port:9100");
  expect((await changes()).textContent).toBe("It's off, so no device gets the tag.");
});

test("what's wrong with the tag is at the tag, and a server that doesn't answer is at neither", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  let away = false;
  renderSettings("/settings/tags", { api: { ...sample, previewTagRule: async (...args) => { if (away) throw new ConnectError("the search index isn't available right now", Code.Unavailable); return sample.previewTagRule(...args); } } });
  await user.click(await screen.findByRole("button", { name: "Add a tag" }));
  await user.type(screen.getByLabelText("Search that finds the devices"), "port:5432");
  await user.type(screen.getByLabelText("Tag"), "Database");
  const why = await screen.findByRole("alert");
  expect(why.textContent).toMatch(/^Panoptes gives the tag Database itself/);
  expect(screen.getByLabelText("Tag").getAttribute("aria-describedby")).toContain(why.id);
  away = true;
  await user.type(screen.getByLabelText("Tag"), "s");
  await waitFor(() => expect(screen.getByRole("alert").textContent).toMatch(/search index/));
  expect(screen.getByLabelText("Tag").getAttribute("aria-invalid")).toBeNull();
});

test("if the last page is empty, the one before it is there", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  // 51 of them, so that one is alone on the second page.
  const [camera] = (await sample.tagRules()).filter((r) => r.settings.tag === "camera");
  for (let n = 52; n <= 64; n++) await sample.declineTag(camera!.id, `dev_cam-${n}`, true);
  renderSettings("/settings/tags", { api: sample });
  await user.click(await screen.findByRole("button", { name: "Devices camera" }));
  const list = await screen.findByRole("region", { name: "They have it" });
  await user.click(await within(list).findByRole("button", { name: "Next" }));
  await user.click(await within(list).findByRole("button", { name: "Take it off: cam-51" }));
  expect(await within(list).findByRole("link", { name: "cam-1" })).toBeTruthy();
});

test("whoever makes a rule hears which keys can't search for its tag any more", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  let more: TagRulePreview["shutOut"] | undefined;
  renderSettings("/settings/tags", { api: { ...sample, previewTagRule: async (...args) => { const preview = await sample.previewTagRule(...args); return more ? { ...preview, shutOut: more } : preview; } } });
  await user.click(await screen.findByRole("button", { name: "Add a tag" }));
  await user.type(screen.getByLabelText("Tag"), "urgent");
  await user.type(screen.getByLabelText("Search that finds the devices"), "vuln.kev:true");
  expect((await changes()).textContent).toBe("2 devices get the tag urgentnasprint-serverKeys that may not see vulnerabilities can't search for this tag any more.");
  more = ["vulnerabilities", "notes"];
  await user.type(screen.getByLabelText("Tag"), "!");
  await waitFor(async () => expect((await changes()).textContent).toContain("Keys that may not see vulnerabilities or notes can't search for this tag any more."));
  more = ["all"];
  await user.type(screen.getByLabelText("Tag"), "!");
  await waitFor(async () => expect((await changes()).textContent).toContain("No key can search for this tag any more."));
});

test("if somebody else has changed the search, there's a way on, and none is needed if both have written the same", async () => {
  const user = userEvent.setup();
  const sample = createSampleSettings();
  let theirs: string | undefined;
  let revision = "r1";
  const previewTagRule = vi.fn(sample.previewTagRule);
  const updateTagRule = vi.fn(async (...[id, settings, seen]: Parameters<typeof sample.updateTagRule>) => {
    if (seen !== revision) throw new ConnectError("somebody has changed this since you opened it", Code.Aborted);
    await sample.updateTagRule(id, settings);
  });
  const tagRules = async () => (await sample.tagRules()).map((r) => (r.settings.tag === "instrument" ? { ...r, revision, settings: { ...r.settings, query: theirs ?? r.settings.query } } : r));
  renderSettings("/settings/tags", { api: { ...sample, tagRules, updateTagRule, previewTagRule } });
  const search = () => screen.getByLabelText("Search that finds the devices");
  const press = async (name: string) => {
    await waitFor(() => expect(screen.getByRole("button", { name })).toHaveProperty("disabled", false));
    await user.click(screen.getByRole("button", { name }));
  };
  await user.click(await screen.findByRole("button", { name: "Edit instrument" }));
  await user.clear(search());
  await user.type(search(), "port:502");
  [theirs, revision] = ["port:23", "r2"];
  await waitFor(() => expect(screen.getByRole("button", { name: "Save the tag" })).toHaveProperty("disabled", false));
  const previewsBefore = previewTagRule.mock.calls.length;
  await user.click(screen.getByRole("button", { name: "Save the tag" }));
  expect((await screen.findByRole("alert")).textContent).toContain("Searchport:23");
  // The preview is asked for anew against what's there now.
  await waitFor(() => expect(previewTagRule.mock.calls.length).toBeGreaterThan(previewsBefore));
  // Back to what it was at first is a change now.
  await user.clear(search());
  await user.type(search(), "port:5025");
  await waitFor(() => expect(screen.getByRole("button", { name: "Save mine anyway" })).toHaveProperty("disabled", false));
  // A third person has done just that.
  [theirs, revision] = ["port:5025", "r3"];
  await press("Save mine anyway");
  expect(await screen.findByText("It's already saved like that.")).toBeTruthy();
  expect(screen.queryByLabelText("Search that finds the devices")).toBeNull();
});
