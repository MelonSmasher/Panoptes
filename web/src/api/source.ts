import type { Transport } from "@connectrpc/connect";
import { createContext, useContext, type Context } from "react";
import { useServices } from "../services";

/**
 * Makes a hook that gives pages their data, and a context that supplies another source in tests.
 * There's one source for each connection, so that what the sample remembers lasts from page to
 * page. The last of the three is for a source that needs another one.
 */
export function defineSource<T>(create: (transport: Transport) => T): [() => T, Context<T | null>, (transport: Transport) => T] {
  const Source = createContext<T | null>(null);
  const made = new WeakMap<Transport, T>();
  function sourceFor(transport: Transport): T {
    let source = made.get(transport);
    if (!source) made.set(transport, (source = create(transport)));
    return source;
  }
  function useSource(): T {
    const { transport } = useServices();
    const supplied = useContext(Source);
    return supplied ?? sourceFor(transport);
  }
  return [useSource, Source, sourceFor];
}
