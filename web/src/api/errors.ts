import { Code, ConnectError } from "@connectrpc/connect";

export interface Problem {
  title: string;
  detail: string;
  /** Whether the same request could work if it's tried again. */
  retry: boolean;
}

/** Says what went wrong with a request, and what to do about it. */
export function describeError(err: unknown): Problem {
  if (isOffline(err)) {
    return {
      title: "Can't reach the Panoptes server",
      detail: "Check that it's running and that this computer can connect to it.",
      retry: true,
    };
  }
  const { code, rawMessage } = ConnectError.from(err);
  const detail = sentence(rawMessage);
  switch (code) {
    case Code.Unauthenticated:
      return { title: "You're signed out", detail: "Sign in again to continue.", retry: false };
    // Somebody was asked who they are, and didn't say.
    case Code.Canceled:
      return { title: "Nothing was changed", detail, retry: true };
    case Code.PermissionDenied:
      return {
        title: "Your account can't do this",
        detail: "Ask an administrator for access.",
        retry: false,
      };
    case Code.NotFound:
      return { title: "Not found", detail, retry: false };
    // Somebody else was faster.
    case Code.Aborted:
      return { title: "Nothing was saved", detail, retry: true };
    case Code.InvalidArgument:
    case Code.FailedPrecondition:
      return { title: "The server turned this request down", detail, retry: false };
    case Code.ResourceExhausted:
      return {
        title: "Too many requests",
        detail: "Wait a minute, then try again.",
        retry: true,
      };
    case Code.DeadlineExceeded:
      return {
        title: "The server took too long to answer",
        detail: "It may be busy. Try again, or make the search narrower.",
        retry: true,
      };
    case Code.Unavailable:
      return {
        title: "Part of Panoptes isn't running",
        // What an eye or a provider doesn't answer is about that one, and its own words say so.
        detail: detail && !/database|search index/i.test(detail) ? detail : `${detail && `${detail} `}Try again in a moment. If it stays like this, whoever runs this installation can see why in its log.`,
        retry: true,
      };
    default:
      return { title: "Something went wrong", detail, retry: true };
  }
}

/** Go's error messages start in lower case and have no full stop. */
function sentence(message: string): string {
  const text = message.trim();
  return text && `${text.charAt(0).toUpperCase()}${text.slice(1)}${/[.?!]$/.test(text) ? "" : "."}`;
}

/** Whether a failed request is worth repeating without being asked to. */
export function isTemporary(err: unknown): boolean {
  if (isOffline(err)) return true;
  const { code } = ConnectError.from(err);
  return code === Code.Unavailable || code === Code.DeadlineExceeded;
}

/** The browser reports any failure to connect as a TypeError. */
export function isOffline(err: unknown): boolean {
  return err instanceof TypeError || (err instanceof ConnectError && err.cause instanceof TypeError);
}

/** Whether what it was about isn't there, or not any more. */
export const isGone = (err: unknown): boolean => ConnectError.from(err).code === Code.NotFound;

/** Whether nothing was saved because somebody else was first. */
export const isChanged = (err: unknown): boolean => ConnectError.from(err).code === Code.Aborted;
