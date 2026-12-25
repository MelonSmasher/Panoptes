import { Code, ConnectError, type UnaryRequest, type UnaryResponse } from "@connectrpc/connect";
import { expect, test, vi } from "vitest";
import { watchForSignOut } from "./transport";

const request = {} as UnaryRequest;

test("reports an answer that nobody is signed in, and still fails the call", async () => {
  const signedOut = vi.fn();
  const refused = new ConnectError("no session", Code.Unauthenticated);
  const call = watchForSignOut(signedOut)(() => Promise.reject(refused));
  await expect(call(request)).rejects.toBe(refused);
  expect(signedOut).toHaveBeenCalledOnce();
});

test("leaves other failures and successes alone", async () => {
  const signedOut = vi.fn();
  const watch = watchForSignOut(signedOut);
  const response = {} as UnaryResponse;
  await expect(watch(() => Promise.resolve(response))(request)).resolves.toBe(response);
  const denied = new ConnectError("no", Code.PermissionDenied);
  await expect(watch(() => Promise.reject(denied))(request)).rejects.toBe(denied);
  expect(signedOut).not.toHaveBeenCalled();
});
