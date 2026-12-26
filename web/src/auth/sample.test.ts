import { afterEach, expect, test, vi } from "vitest";

afterEach(() => {
  vi.unstubAllEnvs();
  vi.resetModules();
  sessionStorage.clear();
});

const sample = async (user?: string) => {
  if (user) vi.stubEnv("VITE_SAMPLE_USER", user);
  return (await import("./sample")).sampleAuth;
};

test("the sample asks who somebody is, unless it was built for a demo", async () => {
  expect((await (await sample()).state()).session).toBeNull();
});

test("a demo starts signed in, and whoever signs out can sign in as anybody", async () => {
  const auth = await sample("sam");
  expect((await auth.state()).session?.username).toBe("sam");
  await auth.signOut();
  expect((await auth.state()).session).toBeNull();
  await auth.signIn("visitor", "anything");
  expect((await auth.state()).session?.username).toBe("visitor");
});
