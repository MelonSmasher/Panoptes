/** What a list of hidden devices can be asked for: a name, an address, or a part of one. */
const askable = /^(?:ip|mac|hostname|name):(?=.)/i;
const macLike = /^(?:[0-9a-f]{1,2}[:-]){2,}[0-9a-f]{0,2}$/i;
/** As many words as the server takes. */
const most = 5;

/**
 * The address of the page with the hidden devices, asked for the same thing as a query if that's possible. It's a list of its
 * own that knows names and addresses, and none of the filters.
 */
export function hiddenPath(query = ""): string {
  const words = query
    .trim()
    .split(/\s+/)
    .filter((word) => word && !/^(?:status|last_seen):/i.test(word))
    .map((word) => word.replace(askable, ""));
  const plain = words.length <= most && words.every((word) => macLike.test(word) || (/^[\p{L}\p{Nd}·][\p{L}\p{Nd}_.:@/-]*$/u.test(word) && word !== "OR" && !/^[a-z_.]+:(?!:)/i.test(word) && !word.includes("/")));
  return plain && words.length > 0 ? `/hidden?${new URLSearchParams({ q: words.join(" ") })}` : "/hidden";
}
