import { useQuery, type QueryKey, type UseQueryOptions } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { ErrorNotice } from "../../shell/Notice";

interface LoadedProps<T, K extends QueryKey> {
  query: UseQueryOptions<T, Error, T, K>;
  /** What is loading, as in "Loading the users…". */
  what: string;
  children(data: T): ReactNode;
}

/** Shows what was asked for once it's there, or why it isn't. */
export function Loaded<T, K extends QueryKey>({ query, what, children }: LoadedProps<T, K>) {
  const { data, error, refetch } = useQuery(query);
  if (data !== undefined) return children(data);
  if (error) return <ErrorNotice error={error} onRetry={() => void refetch()} />;
  return <p role="status">Loading {what}…</p>;
}
