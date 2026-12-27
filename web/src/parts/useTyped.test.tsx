import { act, fireEvent, render, screen } from "@testing-library/react";
import { useState } from "react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { useTyped } from "./useTyped";

beforeEach(() => vi.useFakeTimers());
afterEach(() => vi.useRealTimers());

let arrives: (value: string) => void = () => {};
const sent: string[] = [];
/** A field whose text only gets into the address once the test says so. */
function Field() {
  const [value, setValue] = useState("");
  arrives = setValue;
  const [text, setText] = useTyped(value, (text) => sent.push(text));
  return <input type="search" aria-label="Find" value={text} onChange={(event) => setText(event.target.value)} />;
}
const field = () => screen.getByRole<HTMLInputElement>("searchbox", { name: "Find" });
const type = (text: string) => fireEvent.change(field(), { target: { value: text } });
const pause = () => act(() => vi.advanceTimersByTime(301));

test("what somebody types while the address is still being changed stays, and the field follows any other change", () => {
  render(<Field />);
  type("sw-1");
  pause();
  expect(sent).toEqual(["sw-1"]);
  // They've typed on before the address has it, or have cleared the field for something else.
  type("");
  act(() => arrives("sw-1"));
  expect(field().value).toBe("");
  type("sw-22");
  pause();
  expect(sent).toEqual(["sw-1", "sw-22"]);
  act(() => arrives("sw-22"));

  // The back button, or a button that shows everything again.
  act(() => arrives("sw-1"));
  expect(field().value).toBe("sw-1");
  act(() => arrives(""));
  expect(field().value).toBe("");
  pause();
  expect(sent).toEqual(["sw-1", "sw-22"]);
});
