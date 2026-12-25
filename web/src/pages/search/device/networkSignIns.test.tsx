import { cleanup, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { createSampleApi } from "../data/sample";
import type { Device, Fact } from "../data/types";
import { renderSearch } from "../testing";

vi.hoisted(() => vi.stubEnv("VITE_SAMPLE", "true"));

test("the refused name stays separate from the people who signed in", async () => {
  const user = userEvent.setup();
  renderSearch("/device/dev_02");
  const block = await screen.findByRole("region", { name: "Whose it is" });
  expect(block.textContent).toContain("Last signed in: EXAMPLE\\sam, today, on 8 of the last 90 days");
  expect(block.textContent).toContain("Calls itself PC-042, but the server refused that");
  expect(block.textContent).toMatch(/Sign-ins from .+ to .+ may be missing, because there's a gap in a server's log\./);
  await user.click(within(block).getByText("Who else signed in (1)"));
  expect(within(block).getByRole("listitem").textContent).toContain("EXAMPLE\\lee");
});
test("what's wrong comes right after the name, then what it is, and the overview has the same order for every device", async () => {
  const tank = await createSampleApi().device("dev_02");
  const at = new Date();
  const fact = (value: string): Fact => ({ value, several: [], probably: false, readAt: at, from: "itself", reasons: [] });
  const disk = { kind: "storage", object: "hrStorageTable", sequence: 1n, onBattery: false, label: "Archive", value: "48% full", percent: 48, at, stale: false, other: false };
  renderSearch("/device/dev_02", { device: async () => ({ ...tank, readings: [disk], facts: { maker: fact("Tamarind"), model: fact("TS-421") } }) });
  const wrong = await screen.findByRole("list", { name: "What's wrong with it" });
  expect(wrong.previousElementSibling!.contains(screen.getByRole("heading", { level: 1 }))).toBe(true);
  const order = [
    wrong,
    await screen.findByText("Tamarind TS-421, storage"),
    await screen.findByText(/^Mainly used by/),
    await screen.findByRole("heading", { name: "Plugged in at" }),
    screen.getByRole("heading", { name: "Disks" }),
    screen.getByText("Model", { selector: "dt" }),
    screen.getByText("MAC", { selector: "dt" }),
    await screen.findByRole("heading", { name: "Whose it is" }),
    screen.getByRole("heading", { name: "What answers" }),
    await screen.findByRole("heading", { name: "Notes on it" }),
  ];
  order.slice(1).forEach((one, i) => expect(order[i]!.compareDocumentPosition(one) & Node.DOCUMENT_POSITION_FOLLOWING, one.textContent!).toBeTruthy());
});

test("the line about what it is doesn't claim more than is known", async () => {
  const tank = await createSampleApi().device("dev_02");
  const show = (more: Partial<Device>) => renderSearch("/device/dev_02", { device: async () => ({ ...tank, ...more }) });
  const kind = (type: string, confidence: number) => ({ type, workedOut: type, confidence, reasons: [] });
  show({ facts: {}, kind: kind("printer", 0.7) });
  expect((await screen.findByText(/^Mainly used by/)).closest("p")!.textContent).toBe("Probably printer. Mainly used by EXAMPLE\\sam.");
  cleanup();
  show({ facts: {}, kind: kind("printer", 0.95) });
  expect((await screen.findByText(/^Mainly used by/)).closest("p")!.textContent).toBe("Printer. Mainly used by EXAMPLE\\sam.");
  cleanup();
  show({ facts: {}, kind: kind("", 0) });
  // Whose it is stands alone if nobody knows what it is.
  expect((await screen.findByText(/^Mainly used by/)).closest("p")!.textContent).toBe("Mainly used by EXAMPLE\\sam.");
});

test("an access point begins with its port, too", async () => {
  renderSearch("/device/dev_37");
  const port = await screen.findByRole("heading", { name: "Plugged in at" });
  expect(port.compareDocumentPosition(await screen.findByRole("heading", { name: "Connected through it" })) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
});
