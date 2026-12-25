// Where somebody was going when they had to sign in. The way through the provider leaves this page, and
// comes back to /sign-in if it didn't work.

const key = "panoptes.return-to";

/** A path in this app, and nothing that a browser would take for another site. */
const isOurs = (path: string | null): path is string => path !== null && /^\/(?![/\\])/.test(path) && !path.startsWith("/sign-in");

/** Remembers a path, and returns it. From the sign-in page, that's the one from before. */
export function goingTo(path: string): string {
  // What came of a trip to the provider is said once.
  if (path.startsWith("/settings/account?")) path = "/settings/account";
  if (isOurs(path)) {
    keep(path);
    return path;
  }
  return wasGoingTo();
}

export function wasGoingTo(): string {
  try {
    const path = sessionStorage.getItem(key);
    return isOurs(path) ? path : "/";
  } catch {
    return "/"; // storage is blocked
  }
}

function keep(path: string) {
  try {
    sessionStorage.setItem(key, path);
  } catch {
    // Then it's the first page.
  }
}
