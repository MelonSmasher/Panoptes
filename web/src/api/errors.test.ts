import { Code, ConnectError } from "@connectrpc/connect";
import { expect, test } from "vitest";
import { describeError, isTemporary } from "./errors";

test("a failure to connect says so, however it arrives", () => {
  const failed = new TypeError("Failed to fetch");
  for (const err of [failed, ConnectError.from(failed)]) {
    expect(describeError(err)).toMatchObject({ title: "Can't reach the Panoptes server", retry: true });
    expect(isTemporary(err)).toBe(true);
  }
});

test("passes on what the server said, as a sentence and without the code in front", () => {
  const problem = describeError(new ConnectError("there's no device dev_404", Code.NotFound));
  expect(problem).toEqual({ title: "Not found", detail: "There's no device dev_404.", retry: false });
});

test("says what to do if the database doesn't answer, and leaves an eye's trouble to its own words", () => {
  const detail = (message: string) => describeError(new ConnectError(message, Code.Unavailable)).detail;
  expect(detail("the database doesn't answer")).toBe("The database doesn't answer. Try again in a moment. If it stays like this, whoever runs this installation can see why in its log.");
  expect(detail("eye-lab doesn't answer")).toBe("Eye-lab doesn't answer.");
});

test("offers another try only where one could help", () => {
  const retry = (code: Code) => describeError(new ConnectError("x", code)).retry;
  expect(retry(Code.Unavailable)).toBe(true);
  expect(retry(Code.DeadlineExceeded)).toBe(true);
  expect(retry(Code.PermissionDenied)).toBe(false);
  expect(retry(Code.InvalidArgument)).toBe(false);
});

test("repeats only temporary failures without being asked", () => {
  expect(isTemporary(new ConnectError("x", Code.Unavailable))).toBe(true);
  expect(isTemporary(new ConnectError("x", Code.Internal))).toBe(false);
  expect(isTemporary(new Error("a bug"))).toBe(false);
});
