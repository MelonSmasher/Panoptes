import {
  Code,
  ConnectError,
  type Interceptor,
  type Transport,
} from "@connectrpc/connect";
import { createConnectTransport } from "@connectrpc/connect-web";

/** Calls back whenever the server answers that nobody is signed in. */
export function watchForSignOut(signedOut: () => void): Interceptor {
  return (next) => async (req) => {
    try {
      return await next(req);
    } catch (err) {
      if (ConnectError.from(err).code === Code.Unauthenticated) signedOut();
      throw err;
    }
  };
}

/**
 * The connection every generated client uses. The API is on the page's own origin, and the
 * session is a cookie that scripts can't read, so there's nothing here to configure or keep.
 */
export function createTransport(signedOut: () => void): Transport {
  return createConnectTransport({
    baseUrl: window.location.origin,
    interceptors: [watchForSignOut(signedOut)],
    defaultTimeoutMs: 30_000,
  });
}
