import { Code, ConnectError } from "@connectrpc/connect";

/** The same API on a day when nothing answers, to see what the pages say then. */
export function failing<T extends object>(api: T): T {
  return new Proxy(api, {
    get(target, key) {
      const value: unknown = Reflect.get(target, key);
      if (typeof value !== "function") return value;
      return (...args: unknown[]): unknown => {
        const result: unknown = value.apply(target, args);
        if (!(result instanceof Promise)) return result;
        // Nor does it say then that something isn't there.
        const fail = () => {
          throw new ConnectError("the database doesn't answer", Code.Unavailable);
        };
        return result.then(fail, fail);
      };
    },
  });
}
