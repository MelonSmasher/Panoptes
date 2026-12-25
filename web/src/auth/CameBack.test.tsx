import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, test, vi } from "vitest";
import { beside } from "../services";
import { CameBack } from "./CameBack";
import { arrival, backFrom, markFor, takeMark, tripAt, type Trip } from "./trips";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const trip = { id: "t", provider: "Example ID" };
const at = (address: string) => tripAt(new URL(address, "http://x"));

test("only what the server sends somebody back to is the end of a trip", () => {
  expect(at(`${backFrom("a b&c")}&result=confirmed`)).toEqual({ id: "a b&c", result: "confirmed" });
  expect(at("/confirmed")).toEqual({ id: "", result: "" });
  expect(at("/sign-in?result=expired")).toEqual({ id: "", result: "expired" });
  // These are about signing in.
  expect(at("/sign-in?result=waiting")).toBeUndefined();
  expect(at("/settings/account?result=busy")).toBeUndefined();
  // Without a mark, somebody has only opened that page.
  expect(at("/settings/sign-in?result=tested")).toBeUndefined();
});

test("the window of a test of a provider only shows that it's over", () => {
  markFor(trip, window);
  expect(arrival(new URL("/settings/sign-in?result=tested", "http://x"), window)).toEqual({ trip: { id: "t", result: "tested", provider: "Example ID" }, only: true });
  markFor(trip, window);
  expect(arrival(new URL("/settings/sign-in", "http://x"), window)).toEqual({ trip: undefined, only: false });
});

test("a trip that the server has lost is known by the window that it was for, once", () => {
  markFor(trip, window);
  const url = new URL("/sign-in?result=expired", "http://x");
  expect(tripAt(url, takeMark())).toEqual({ id: "t", result: "expired", provider: "Example ID" });
  // Whatever somebody does in that window next is something else.
  expect(tripAt(url, takeMark())).toEqual({ id: "", result: "expired" });
});

test.each([
  ["confirmed", "Thank you, that's you", "Panoptes goes on in the window that you came from. You can close this one."],
  ["tested", "The test is over", "Panoptes shows what came of it in the window that you came from. You can close this one."],
  ["cancelled", "That didn't work", "You didn't finish signing in at the provider. You can close this window."],
  ["another_person", "That didn't work", "Somebody else signed in at the provider. It has to be whoever you are here. You can close this window."],
  ["not_fresh", "That didn't work", "The provider let you through without asking, or didn't say when you last signed in there. Trying again won't help. You can close this window."],
  ["expired", "That didn't work", "That took longer than ten minutes, or the page was opened twice. Try again. You can close this window."],
])("the window says how it went, tells the one that waits, and closes: %s", async (result, title, words) => {
  const close = vi.spyOn(window, "close").mockImplementation(() => {});
  const told: Trip[] = [];
  const waiting = new BroadcastChannel("panoptes.trips");
  waiting.onmessage = ({ data }: MessageEvent<Trip>) => told.push(data);
  render(<CameBack trip={{ id: "t", result }} />);
  expect(screen.getByRole("heading", { name: title })).toBeTruthy();
  expect(screen.getByRole("main").querySelector(".notice p")!.textContent).toBe(words);
  await waitFor(() => expect(told).toEqual([{ id: "t", result }]));
  waiting.close();
  expect(close).toHaveBeenCalled();
});

test("the window calls the provider by its name, if it remembers that", () => {
  vi.spyOn(window, "close").mockImplementation(() => {});
  render(<CameBack trip={{ id: "t", result: "cancelled", provider: "Example ID" }} />);
  expect(screen.getByText("You didn't finish signing in at Example ID. You can close this window.")).toBeTruthy();
});

describe("a window of its own", () => {
  const opened = () => ({ closed: false, opener: window as unknown, close: vi.fn(), location: { replace: vi.fn() }, sessionStorage: { setItem: vi.fn() } });

  test("is there before anybody knows the address, and then goes there on its own", async () => {
    const other = opened();
    const open = vi.spyOn(window, "open").mockReturnValue(other as unknown as Window);
    const done = beside(async () => {
      expect(open).toHaveBeenCalledOnce();
      return "https://login.example.com/x";
    }, trip);
    expect(await done).toBeUndefined();
    expect(other.sessionStorage.setItem).toHaveBeenCalledWith("panoptes.trip", JSON.stringify(trip));
    expect(other.location.replace).toHaveBeenCalledWith("https://login.example.com/x");
    expect(other.opener).toBeNull();
  });

  test("doesn't stay if there's nowhere to go", async () => {
    const other = opened();
    vi.spyOn(window, "open").mockReturnValue(other as unknown as Window);
    await expect(beside(async () => { throw new Error("no"); }, trip)).rejects.toThrow("no");
    // Nor for anything but a page.
    await expect(beside(async () => "javascript:alert(1)", trip)).rejects.toThrow("javascript:");
    expect(other.close).toHaveBeenCalledTimes(2);
    expect(other.location.replace).not.toHaveBeenCalled();
  });

  test("is a link through a page of ours if the browser opens none", async () => {
    vi.spyOn(window, "open").mockReturnValue(null);
    expect(await beside(async () => "https://login.example.com/x", trip)).toBe("/confirming?trip=t");
  });
});
