import { render } from "@testing-library/react";
import { expect, test } from "vitest";
import { DeviceName } from "./DeviceName";

const shown = (text: string) => {
  const { container } = render(<DeviceName text={text} />);
  return [container.textContent, container.querySelector(".devicename__end")?.textContent];
};

test.each([
  ["iPhone ·91:3f:a2", "·91:3f:a2"],
  ["iPhone ·91:3f:a2 (guest (old))", "·91:3f:a2 (guest (old))"],
  ["android ·192.0.2.7", "·192.0.2.7"],
  ["android ·2001:db8::7", "·2001:db8::7"],
  // Only the last one is from the server.
  ["iPhone ·00:53:01 ·91:3f:a2", "·91:3f:a2"],
])("%s keeps its end in one piece", (text, end) => {
  expect(shown(text)).toEqual([text, end]);
});

test.each(["tank", "iPhone", "·91:3f:a2", "a · b", "iPhone ·kitchen"])("%s is a name and nothing else", (text) => {
  expect(shown(text)).toEqual([text, undefined]);
});

test("what's in it stays text", () => {
  expect(shown("evil\u202e ·91:3f:a2 (\u202elan)")).toEqual(["evil\\u202e ·91:3f:a2 (\\u202elan)", "·91:3f:a2 (\\u202elan)"]);
});
