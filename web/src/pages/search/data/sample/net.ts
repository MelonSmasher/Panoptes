/** An address as a number, and how many bits it has. */
export interface Address {
  value: bigint;
  bits: 32 | 128;
  /** The usual way to write it. */
  text: string;
}

export function parseAddress(s: string): Address | undefined {
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (v4) {
    const parts = v4.slice(1).map(Number);
    if (parts.some((n) => n > 255)) return undefined;
    return { value: parts.reduce((all, n) => (all << 8n) | BigInt(n), 0n), bits: 32, text: parts.join(".") };
  }
  if (!s.includes(":") || !/^[0-9a-f:.]+$/i.test(s) || !URL.canParse(`http://[${s}]`)) return undefined;
  const text = new URL(`http://[${s}]`).hostname.slice(1, -1);
  const [head = "", tail] = text.split("::");
  // The IPv4 part of the IPv6 space is written as IPv4.
  const mapped = /^::ffff:([0-9a-f]+):([0-9a-f]+)$/.exec(text);
  if (mapped) return parseAddress(mapped.slice(1).flatMap((g) => [parseInt(g, 16) >> 8, parseInt(g, 16) & 255]).join("."));
  const groups = (part: string) => (part ? part.split(":") : []);
  const [before, after] = [groups(head), groups(tail ?? "")];
  const zeros = Array<string>(8 - before.length - after.length).fill("0");
  const all = [...before, ...zeros, ...after];
  return { value: all.reduce((n, g) => (n << 16n) | BigInt(`0x${g}`), 0n), bits: 128, text };
}

export interface Network extends Address {
  length: number;
}

export function parseNetwork(s: string): Network | undefined {
  const [ip = "", written] = s.split("/");
  const address = parseAddress(ip);
  if (!address) return undefined;
  // One that's written as IPv6, but is IPv4, has 96 bits more.
  const more = address.bits === 32 && ip.includes(":") ? 96 : 0;
  const length = written === undefined ? address.bits : /^\d{1,3}$/.test(written) ? Number(written) - more : NaN;
  if (!(length >= 0 && length <= address.bits)) return undefined;
  const rest = BigInt(address.bits - length);
  const value = (address.value >> rest) << rest;
  return { value, bits: address.bits, length, text: `${writeAddress(value, address.bits)}/${length}` };
}

function writeAddress(value: bigint, bits: Address["bits"]): string {
  const part = (size: number, i: number) => Number((value >> BigInt(bits - size * (i + 1))) & ((1n << BigInt(size)) - 1n));
  if (bits === 32) return [0, 1, 2, 3].map((i) => part(8, i)).join(".");
  return new URL(`http://[${[0, 1, 2, 3, 4, 5, 6, 7].map((i) => part(16, i).toString(16)).join(":")}]`).hostname.slice(1, -1);
}

export function contains(network: Network, address: Address): boolean {
  if (network.bits !== address.bits) return false;
  const rest = BigInt(network.bits - network.length);
  return network.value >> rest === address.value >> rest;
}

export function parseMac(s: string): string | undefined {
  const digits = s.toLowerCase().replace(/[:.-]/g, "");
  return /^[0-9a-f]{12}$/.test(digits) ? digits.match(/../g)!.join(":") : undefined;
}

/** What's in front of the end of a hardware address, as in the lists of devices with the same name. */
const end = "·";

/** A hardware address or a part of one, the way the server writes it. */
export function parseMacPart(s: string): string | undefined {
  const whole = parseMac(s);
  if (whole) return whole;
  const said = s.startsWith(end);
  const text = s.slice(said ? end.length : 0).toLowerCase();
  const known =
    (said ? /^[0-9a-f]{1,2}(:[0-9a-f]{2})+$/ : /^[0-9a-f]{2}(:[0-9a-f]{2})*:[0-9a-f]{1,2}$/).test(text) ||
    /^[0-9a-f]{2}(-[0-9a-f]{2})+$/.test(text) ||
    /^([0-9a-f]{4}\.)+([0-9a-f]{2}|[0-9a-f]{4})$/.test(text) ||
    /^[0-9a-f]+$/.test(text);
  const digits = text.replace(/[:.-]/g, "");
  if (!known || digits.length < 4 || digits.length > 12) return undefined;
  const last = said || (digits === text && digits.length < 6);
  const pairs = digits.match(last && digits.length % 2 ? /^.|../g : /..?/g)!.join(":");
  return last && digits.length < 12 ? end + pairs : pairs;
}

export const isMacPart = (mac: string) => mac.length < "00:00:5e:00:53:01".length || mac.startsWith(end);

/** Whether an address is the one that's wanted, or has that part. */
export const hasMac = (mac: string, wanted: string) =>
  wanted.startsWith(end) ? mac.endsWith(wanted.slice(end.length)) : `:${mac}`.includes(`:${wanted}`);
