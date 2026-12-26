/** The eight groups of an IPv6 address, or undefined if it isn't one. */
function groupsOf(address: string): number[] | undefined {
  const halves = address.trim().split("::");
  const [front = [], back = []] = halves.map((half) => (half === "" ? [] : half.split(":")));
  const missing = 8 - front.length - back.length;
  if (halves.length > 2 || (halves.length === 2 ? missing < 1 : missing !== 0) || ![...front, ...back].every((g) => /^[\da-f]{1,4}$/i.test(g))) return undefined;
  return [...front, ...Array<string>(missing).fill("0"), ...back].map((g) => parseInt(g, 16));
}

/** The bits of an IPv4 address, or undefined if it isn't one. */
function bitsOf(address: string): number | undefined {
  const parts = address.trim().split(".");
  if (parts.length !== 4 || !parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) < 256)) return undefined;
  return parts.reduce((all, p) => all * 256 + Number(p), 0);
}

export const isAddress = (address: string) => bitsOf(address) !== undefined;

/** Whether an address is in a network, such as 192.0.2.0/24 or 2001:db8::/64. */
export function inNetwork(address: string, cidr: string): boolean {
  const [first = "", length = ""] = cidr.split("/");
  const [six, net] = [groupsOf(address), groupsOf(first)];
  if (six && net && /^\d+$/.test(length)) {
    return six.every((group, i) => {
      const rest = 2 ** (16 - Math.min(16, Math.max(0, Number(length) - 16 * i)));
      return Math.floor(group / rest) === Math.floor(net[i]! / rest);
    });
  }
  const a = bitsOf(address);
  const n = bitsOf(first);
  if (a === undefined || n === undefined || !/^\d+$/.test(length)) return false;
  const size = 2 ** (32 - Number(length));
  return Math.floor(a / size) === Math.floor(n / size);
}
