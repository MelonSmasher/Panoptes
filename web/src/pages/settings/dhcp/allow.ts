import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useSettingsApi } from "../data/source";
import type { SettingsApi } from "../data/types";

/** What the button says, on the page and in the log of events. */
export const belongs = "This server belongs here";

/** A function that changes which servers belong where, and then brings the list and the events about them up to date. */
export function useServerChange<Args extends unknown[], Result>(change: (api: SettingsApi, ...args: Args) => Promise<Result>) {
  const api = useSettingsApi();
  const queries = useQueryClient();
  const { mutateAsync } = useMutation({
    mutationFn: (args: Args) => change(api, ...args),
    onSuccess: () => queries.invalidateQueries({ predicate: ({ queryKey: [area, part] }) => (area === "settings" && (part === "dhcp" || part === "changes")) || (area === "monitor" && part === "events") }),
  });
  return (...args: Args): Promise<Result> => mutateAsync(args);
}
