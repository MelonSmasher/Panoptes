/** The bits of an IPv4 address, or undefined if it isn't one. */
function bitsOf(address: string): number | undefined {
  const parts = address.trim().split(".");
  if (parts.length !== 4 || !parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) < 256)) return undefined;
  return parts.reduce((all, p) => all * 256 + Number(p), 0);
}

export const isAddress = (address: string) => bitsOf(address) !== undefined;

/** Whether an IPv4 address is in a network, such as 192.0.2.0/24. */
export function inNetwork(address: string, cidr: string): boolean {
  const [first = "", length = ""] = cidr.split("/");
  const a = bitsOf(address);
  const n = bitsOf(first);
  if (a === undefined || n === undefined || !/^\d+$/.test(length)) return false;
  const size = 2 ** (32 - Number(length));
  return Math.floor(a / size) === Math.floor(n / size);
}
