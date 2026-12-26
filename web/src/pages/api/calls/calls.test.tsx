import { Code, ConnectError } from "@connectrpc/connect";
import { EditorView } from "@codemirror/view";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { fakeAuth } from "../../../test/render";
import type { Answer, Trial } from "../data/types";
import { renderApi } from "../testing";

const good: Answer = { status: 200, json: true, body: '{"schema_version":1,"found":3}', cut: false, headers: [], tookMs: 84 };
const answering = (answer: Partial<Answer>) => vi.fn(async (_: Trial): Promise<Answer> => ({ ...good, ...answer }));

const answer = () => screen.findByRole("region", { name: "Answer" });
const curl = async () => (await screen.findByRole("group", { name: "The same with curl" })).querySelector("code")!.textContent;

/** Types into the editor for a query, which user-event can't: it's in a tree of its own. */
async function typeQuery(text: string) {
  const dom = await waitFor(() => {
    const found = document.querySelector(".queryfield__editor")?.shadowRoot?.querySelector<HTMLElement>(".cm-editor");
    expect(found).toBeTruthy();
    return found!;
  });
  const view = EditorView.findFromDOM(dom)!;
  act(() => view.dispatch({ changes: { from: 0, to: view.state.doc.length, insert: text } }));
}

test("the first call is open, and can be filled in right away", async () => {
  renderApi("/api-calls");
  const search = await screen.findByRole("button", { name: /^GET \/api\/v1\/search The devices/ });
  expect(search.getAttribute("aria-expanded")).toBe("true");
  await waitFor(() => expect(document.activeElement?.closest(".queryfield")).toBeTruthy());
  // The calls come before the keys.
  expect(screen.getAllByRole("heading", { level: 2 }).map((h) => h.textContent)).toEqual(["Calls", "Keys"]);
});

test("one call is open at a time, and the address says which", async () => {
  const user = userEvent.setup();
  const app = renderApi("/api-calls");
  const search = await screen.findByRole("button", { name: /^GET \/api\/v1\/search The devices/ });
  await user.click(search);
  expect(app.location()).toBe("/api-calls?call=none");
  expect(screen.queryByRole("button", { name: "Send" })).toBeNull();
  await user.click(search);
  expect(app.location()).toBe("/api-calls?call=search");
  expect(document.activeElement).toBe(search); // where somebody has pressed
  await user.click(screen.getByRole("button", { name: /^GET \/api\/v1\/count/ }));
  expect(app.location()).toBe("/api-calls?call=count");
  expect(screen.getAllByRole("button", { name: "Send" })).toHaveLength(1);
  expect(search.getAttribute("aria-expanded")).toBe("false");
  expect(screen.getByRole("link", { name: "OpenAPI file" }).getAttribute("href")).toMatch(/openapi/);
});

test("a call is sent as it's filled in, and the command is the same one", async () => {
  const user = userEvent.setup();
  const tryCall = answering({});
  renderApi("/api-calls?call=search", { programs: { tryCall } });
  await typeQuery("port:443");
  await user.clear(await screen.findByLabelText("limit"));
  await user.type(screen.getByLabelText("limit"), "7");
  await user.click(screen.getByLabelText("Notes about devices"));
  await waitFor(async () => expect(await curl()).toMatch(/\/api\/v1\/search\?q=port:443&limit=7'$/));
  await user.click(screen.getByRole("button", { name: "Send" }));
  const shown = await answer();
  expect(tryCall.mock.calls).toEqual([[{ id: "search", values: { q: "port:443", limit: "7" }, body: "", sees: ["notes"] }]]);
  expect(within(shown).getAllByRole("status")[0]!.textContent).toBe("200 84 ms");
  expect(shown.textContent).toContain('"found": 3');
});

test("before somebody presses, nothing is sent, and there's an example", async () => {
  const user = userEvent.setup();
  const tryCall = answering({});
  renderApi("/api-calls?call=count", { programs: { tryCall } });
  const send = await screen.findByRole("button", { name: "Send" });
  expect(screen.getByRole("region", { name: "Example" }).textContent).toContain('"found": 12');
  expect(tryCall).not.toHaveBeenCalled();
  await user.click(send);
  await answer();
  expect(screen.queryByRole("region", { name: "Example" })).toBeNull();
});

test("an answer stays until there's the next one, and goes if that fails", async () => {
  const user = userEvent.setup();
  const next = Promise.withResolvers<Answer>();
  const tryCall = answering({});
  renderApi("/api-calls?call=count", { programs: { tryCall } });
  const send = await screen.findByRole("button", { name: "Send" });
  await user.click(send);
  await answer();
  tryCall.mockReturnValueOnce(next.promise);
  await user.click(send);
  expect((await answer()).textContent).toContain('"found": 3');
  await act(async () => next.resolve({ ...good, body: '{"found":4}' }));
  expect((await answer()).textContent).toContain('"found": 4');
  tryCall.mockRejectedValueOnce(new ConnectError("no", Code.Unavailable));
  await user.click(send);
  await screen.findByRole("alert");
  expect(screen.queryByRole("region", { name: "Answer" })).toBeNull();
});

test("an example is one of the network's own devices", async () => {
  const app = renderApi("/api-calls?call=device");
  expect((await screen.findByLabelText<HTMLInputElement>("id")).value).toMatch(/^dev_/);
  await app.go("/api-calls?call=lookupMany");
  expect((await screen.findByLabelText<HTMLTextAreaElement>("ips")).value).toMatch(/^[\d.]+$/);
});

test("without a search, there's still an example", async () => {
  renderApi("/api-calls?call=lookup", { search: { search: () => Promise.reject(new ConnectError("no", Code.Unavailable)) } });
  expect((await screen.findByLabelText<HTMLInputElement>("ip")).value).toBe("192.0.2.10");
});

test("an error is shown as the program gets it", async () => {
  const user = userEvent.setup();
  renderApi("/api-calls?call=search", { programs: { tryCall: answering({ status: 429, body: '{"schema_version":1,"error":{"code":"too_many_requests","message":"x"}}', headers: [{ name: "Retry-After", value: "12" }] }) } });
  await user.click(await screen.findByRole("button", { name: "Send" }));
  const shown = await answer();
  expect(within(shown).getByText("429").className).toContain("plate--bad");
  expect(shown.textContent).toContain("Retry-After: 12");
  expect(shown.textContent).toContain('"code": "too_many_requests"');
});

test("a new key goes nowhere, and is gone once the page is left", async () => {
  const user = userEvent.setup();
  const tryCall = answering({});
  const app = renderApi("/api-calls?call=count", { programs: { tryCall } });
  await user.click(await screen.findByRole("button", { name: "Create a key" }));
  await user.type(await screen.findByLabelText("What it's for"), "Report");
  await user.click(screen.getByRole("button", { name: "Create the key" }));
  const secret = (await within(await screen.findByRole("group", { name: "The key" })).findByText(/^panoptes_script_/)).textContent;
  await user.click(screen.getByRole("button", { name: "I've copied the key" }));
  // The command leads to this server, and "Send" does without the key.
  expect(await curl()).toBe(`curl -H 'Authorization: Bearer ${secret}' '${window.location.origin}/api/v1/count?q=port:22'`);
  await user.click(screen.getByRole("button", { name: "Send" }));
  await answer();
  expect(tryCall).toHaveBeenCalledOnce();
  const kept = [tryCall.mock.calls, app.location(), window.location.href, { ...localStorage }, { ...sessionStorage }, document.cookie];
  expect(JSON.stringify(kept)).not.toContain(secret);
  await app.go("/");
  await app.go("/api-calls?call=count");
  expect(await curl()).toContain("Bearer YOUR_KEY'");
  expect(document.body.textContent).not.toContain(secret);
});

test("if the server refuses the try itself, that's no answer", async () => {
  const user = userEvent.setup();
  renderApi("/api-calls?call=count", { programs: { tryCall: () => Promise.reject(new ConnectError("the answer broke off", Code.Unavailable)) } });
  await user.click(await screen.findByRole("button", { name: "Send" }));
  expect((await screen.findByRole("alert")).textContent).toContain("The answer broke off");
  expect(screen.queryByRole("region", { name: "Answer" })).toBeNull();
});

const hostile = '<img src=x onerror="alert(1)">\u202e';

test("whatever a device calls itself is only text", async () => {
  const user = userEvent.setup();
  const body = JSON.stringify({ [hostile]: hostile, devices: [{ name: hostile, tags: [hostile] }] });
  const tryCall = answering({ body });
  const app = renderApi("/api-calls?call=search", { programs: { tryCall } });
  await user.click(await screen.findByRole("button", { name: "Send" }));
  let shown = await answer();
  expect(shown.querySelector("img")).toBeNull();
  expect(shown.textContent).toContain("<img src=x");
  expect(shown.textContent).not.toContain("\u202e");
  tryCall.mockResolvedValue({ ...good, json: false, body: `id,name\n1,${hostile}\n`, cut: true });
  await app.go("/api-calls?call=export");
  await user.click(await screen.findByRole("button", { name: "Send" }));
  shown = await answer();
  expect(shown.querySelector("img")).toBeNull();
  expect(shown.textContent).toContain("Only the beginning of the file is here.");
  expect(shown.textContent).not.toContain("\u202e");
});

test("a long answer is folded, and each part can be opened", async () => {
  const user = userEvent.setup();
  const devices = Array.from({ length: 30 }, (_, i) => ({ id: `d${i}`, name: `device-${i}`, macs: ["00:00:5e:00:53:01"], services: Array.from({ length: 9 }, (_, n) => ({ port: n, protocol: "x" })) }));
  renderApi("/api-calls?call=search", { programs: { tryCall: answering({ body: JSON.stringify({ found: 30, devices }) }) } });
  await user.click(await screen.findByRole("button", { name: "Send" }));
  const shown = await answer();
  const last = within(shown).getByRole("button", { name: /^Item 30:/ });
  expect(last.textContent).toContain('{ "name": "device-29", 3 more }');
  expect(shown.textContent).not.toContain('"id": "d29"');
  await user.click(last);
  expect(shown.textContent).toContain('"id": "d29"');
  expect(shown.textContent).toContain('"macs": ["00:00:5e:00:53:01"]');
  await user.click(within(shown).getByRole("button", { name: /^"devices"/ }));
  expect(shown.textContent).toContain('"devices": [ 30 items ]');
  expect(shown.textContent).not.toContain("d29");
});

test("the fields and the errors are there to look up", async () => {
  renderApi("/api-calls?call=lookup");
  const fields = await screen.findByRole("table", { name: "Fields of the answer", hidden: true });
  expect(within(fields).getByRole("rowheader", { name: "results[].hostnames", hidden: true })).toBeTruthy();
  const errors = screen.getByRole("table", { name: "Errors", hidden: true });
  expect(within(errors).getAllByRole("columnheader", { hidden: true }).map((c) => c.textContent)).toEqual(["Status", "What it means"]);
});

test.each(["member", "viewer"] as const)("a %s doesn't get the page, and nothing is asked for them", async (role) => {
  const asked = vi.fn(() => Promise.reject(new Error("nobody may ask")));
  renderApi("/api-calls?call=search", { auth: fakeAuth({ signedIn: { role } }), programs: { calls: asked, tryCall: asked }, settings: { keys: asked, scriptKeys: asked } });
  await screen.findByRole("heading", { level: 1, name: "Only administrators can see this" });
  expect(within(screen.getByRole("navigation", { name: "Sections" })).getAllByRole("link").map((a) => a.textContent)).toEqual(["Map"]);
  expect(asked).not.toHaveBeenCalled();
});

test("an administrator has it in the bar", async () => {
  renderApi("/api-calls");
  expect((await screen.findByRole("link", { name: "API" })).getAttribute("aria-current")).toBe("page");
});
