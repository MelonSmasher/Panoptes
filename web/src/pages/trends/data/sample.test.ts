// The sample has to behave as the server does, or a test of a page passes that nobody could use. These
// are the cases of TestTrackedSearches in internal/api.
import { Code } from "@connectrpc/connect";
import { describe, expect, test } from "vitest";
import { createSampleTrends } from "./sample";

const filtersOf = async (api: ReturnType<typeof createSampleTrends>, id: string) => (await api.trends()).trends.find((t) => t.id === id)?.filters;

describe("tracking a search", () => {
  test("adds filters to those that it has, and only removes those that are named", async () => {
    const api = createSampleTrends();
    await api.track("s", ["vendor"]);
    await api.track("s", ["port"]);
    expect(await filtersOf(api, "s")).toEqual(["vendor", "port"]);
    await api.track("s", []);
    expect(await filtersOf(api, "s")).toEqual(["vendor", "port"]);
    await api.track("s", [], ["vendor", "gone-by-now"]);
    expect(await filtersOf(api, "s")).toEqual(["port"]);
  });

  test("refuses a sixth filter, and one that's added and removed at once", async () => {
    const api = createSampleTrends();
    await api.track("s", ["vendor", "port"]);
    await expect(api.track("s", ["device.type", "tag", "site", "product"])).rejects.toMatchObject({ code: Code.InvalidArgument, rawMessage: expect.stringContaining("remove another one") });
    await expect(api.track("s", ["port"], ["port"])).rejects.toMatchObject({ code: Code.InvalidArgument });
    // One for another is fine.
    await api.track("s", ["device.type", "tag", "site", "product"], ["vendor"]);
    expect(await filtersOf(api, "s")).toHaveLength(5);
  });

  test("keeps what was counted so far, and has nothing before the first count", async () => {
    const api = createSampleTrends();
    const before = (await api.trends()).trends.find((t) => t.id === "saved_remote")!;
    await api.track("saved_remote", ["vendor"]);
    expect((await api.trends()).trends.find((t) => t.id === "saved_remote")).toMatchObject({ firstDay: before.firstDay, filters: ["site", "vendor"] });
    await api.track("s", []);
    expect((await api.trends()).trends.find((t) => t.id === "s")!.firstDay).toBe("");
  });

  test("can only be stopped once", async () => {
    const api = createSampleTrends();
    await api.untrack("saved_remote");
    await expect(api.untrack("saved_remote")).rejects.toMatchObject({ code: Code.NotFound });
  });
});
