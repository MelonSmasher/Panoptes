// Where the app is on its server. That's the top of it, except for the demo on the project's website, which is in a folder.
// vite's --base says so, and the router goes by that. Whatever else reads or sets the browser's own address asks here.

/** Empty at the top, or such as "/folder/demo", without a slash at the end. */
const base = import.meta.env.BASE_URL.replace(/\/$/, "");

/** An address of the app, such as "/map", as the browser has to be sent to it. Any other address stays as it is. */
export const fromTop = (path: string, below = base): string => (/^\/(?![/\\])/.test(path) ? below + path : path);

/** Where the browser is in the app, whatever folder that's in. */
export function here({ pathname, search }: Pick<Location, "pathname" | "search"> = window.location, below = base): Pick<Location, "pathname" | "search"> {
  const inside = below !== "" && (pathname === below || pathname.startsWith(`${below}/`));
  return { pathname: (inside ? pathname.slice(below.length) : pathname) || "/", search };
}
