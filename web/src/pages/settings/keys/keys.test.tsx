import { Code, ConnectError } from "@connectrpc/connect";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { createSampleSettings } from "../data/sample";
import { renderSettings } from "../testing";

test("lists the keys, where each one looks, and when it was used", async () => {
  renderSettings("/settings/keys");
  const row = (await screen.findByRole("heading", { name: "Perimeter firewall" })).closest("li")!;
  expect(row.textContent).toContain("Looks in main, and in guest when asked to. Up to 6,000 addresses a minute.");
  expect(row.textContent).toContain("last used 3 minutes ago");
  expect(row.textContent).not.toContain("It also sees");
  const log = screen.getByRole("heading", { name: "Log enrichment" }).closest("li")!;
  expect(log.textContent).toContain("It also sees open ports with their software and known vulnerabilities.");
  // Revoked ones are folded away.
  expect(screen.getByText("Revoked keys (1)")).toBeTruthy();
});

test("a new key is shown once, and never again", async () => {
  const user = userEvent.setup();
  const createKey = vi.fn(createSampleSettings().createKey);
  renderSettings("/settings/keys", { api: { createKey } });
  await user.click(await screen.findByRole("button", { name: "Create a key" }));
  await user.type(await screen.findByLabelText("What it's for"), "Door controller");
  const create = screen.getByRole<HTMLButtonElement>("button", { name: "Create the key" });
  expect(create.disabled).toBe(true); // it has to look somewhere
  await user.click(screen.getByLabelText("main"));
  expect(screen.queryByLabelText(/^Where it looks/)).toBeNull();
  await user.click(screen.getByLabelText("lab"));
  await user.selectOptions(screen.getByLabelText("Where it looks if a request doesn't say"), "lab");
  await user.clear(screen.getByLabelText("Addresses it can look up in a minute"));
  await user.type(screen.getByLabelText("Addresses it can look up in a minute"), "50");
  await user.click(create);

  const secret = await within(await screen.findByRole("group", { name: "The key" })).findByText(/^panoptes_lookup_/);
  expect(createKey).toHaveBeenCalledWith({ name: "Door controller", spaces: ["aspace_lab", "aspace_main"], perMinute: 50, extras: [] });
  const { textContent } = secret;
  await user.click(screen.getByRole("button", { name: "I've copied the key" }));
  expect(document.body.textContent).not.toContain(textContent);
});

test("a key only sees more if somebody says so", async () => {
  const user = userEvent.setup();
  const createKey = vi.fn(createSampleSettings().createKey);
  renderSettings("/settings/keys", { api: { createKey } });
  await user.click(await screen.findByRole("button", { name: "Create a key" }));
  await user.type(await screen.findByLabelText("What it's for"), "Inventory");
  await user.click(screen.getByLabelText("main"));
  const more = within(screen.getByRole("group", { name: "What it gets to see besides who has an address" }));
  expect(more.getAllByRole<HTMLInputElement>("checkbox").map((c) => c.checked)).toEqual([false, false]);
  await user.click(more.getByLabelText("Known vulnerabilities"));
  await user.click(more.getByLabelText("Open ports, protocols and software"));
  await user.click(screen.getByRole("button", { name: "Create the key" }));
  await screen.findByRole("group", { name: "The key" });
  expect(createKey.mock.calls[0]![0].extras).toEqual(["services", "vulnerabilities"]);
});

test("copying says that it worked, or selects the text if the browser won't let it", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/keys");
  await user.click(await screen.findByRole("button", { name: "Create a key" }));
  await user.type(await screen.findByLabelText("What it's for"), "x");
  await user.click(screen.getByLabelText("main"));
  await user.click(screen.getByRole("button", { name: "Create the key" }));
  const key = within(await screen.findByRole("group", { name: "The key" }));
  await user.click(key.getByRole("button"));
  await waitFor(async () => expect(await navigator.clipboard.readText()).toMatch(/^panoptes_lookup_/));
  expect(key.getByRole("status").textContent).toBe("Copied");

  vi.spyOn(navigator.clipboard, "writeText").mockRejectedValue(new Error("not allowed"));
  await user.click(key.getByRole("button"));
  await waitFor(() => expect(key.getByRole("status").textContent).toContain("copy it with the keyboard"));
  expect(window.getSelection()?.toString()).toMatch(/^panoptes_lookup_/);
});

test("without an address space, it says where one comes from", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/keys", { api: { network: async () => ({ ...(await createSampleSettings().network()), spaces: [] }) } });
  await user.click(await screen.findByRole("button", { name: "Create a key" }));
  expect(await screen.findByText(/the first one comes with the first site/)).toBeTruthy();
});

test("revoking a key takes a second step", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/keys");
  await user.click(await screen.findByRole("button", { name: "Revoke Log enrichment" }));
  await user.click(screen.getByRole("button", { name: "Revoke the key" }));
  await screen.findByText("Revoked keys (2)");
  expect(screen.getByText("Revoked the key for Log enrichment.")).toBeTruthy();
});

test("a failure keeps the panel open, and says what happened", async () => {
  const user = userEvent.setup();
  renderSettings("/settings/keys", { api: { revokeKey: () => Promise.reject(new ConnectError("the database is read-only", Code.Internal)) } });
  await user.click(await screen.findByRole("button", { name: "Revoke Log enrichment" }));
  await user.click(screen.getByRole("button", { name: "Revoke the key" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/the database is read-only/i);
});
