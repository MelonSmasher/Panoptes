import { called } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import type { Ignored } from "../data/types";

type Place = Pick<Ignored, "ip" | "port" | "space">;

/**
 * An address and a port as they're usually written, and the address space if it's only about that. A
 * port of 0 is all of them.
 */
export function placeOf({ ip, port, space }: Place): string {
  const at = port === 0 ? ip : ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`;
  return space ? `${at} in ${visible(called(space, "address space"))}` : at;
}

/**
 * Whether a place is on a list, whatever the reasons say. One that's there without an address space
 * is ignored in all of them.
 */
export const isIgnored = (ignored: Ignored[], { ip, port, space }: Place): boolean =>
  ignored.some((i) => i.ip === ip && i.port === port && (!i.space || i.space.id === space?.id));

const v4 = String.raw`\d{1,3}(?:\.\d{1,3}){3}`;
const v6 = "[0-9a-f.]*:[0-9a-f.]*:[0-9a-f:.]*";
const colonPort = String.raw`:(\d{1,5})`;
const place = new RegExp(`^(?:\\[(${v6})\\](?:${colonPort})?|(${v4})${colonPort}|(${v4}|${v6}))$`, "i");

/** Reads an address, with or without a port. The server checks the address itself. */
export function readPlace(text: string): Place | undefined {
  const [, six, sixPort, four, fourPort, bare] = place.exec(text.trim()) ?? [];
  const ip = six ?? four ?? bare;
  const port = Number(sixPort ?? fourPort ?? 0);
  return ip === undefined || port > 65535 ? undefined : { ip, port };
}
