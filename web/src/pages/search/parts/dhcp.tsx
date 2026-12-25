import { Untrusted } from "../../../text/Untrusted";
import { Pivot } from "./Pivot";

/**
 * The MAC address in a DHCPv6 server's DUID, if it has one: DUID-LLT and DUID-LL do, for Ethernet
 * (RFC 8415, section 11). It's from when the server was set up, so it may be of a card that's gone.
 */
export function macInDuid(duid: string): string | undefined {
  const found = /^(?:00010001[0-9a-f]{8}|00030001)([0-9a-f]{12})$/.exec(duid);
  return found?.[1]!.replace(/..(?!$)/g, "$&:");
}

/** What a DHCP server says it is: an address, which leads to whoever has it, or a DUID. */
export function DhcpServerName({ server }: { server: string }) {
  if (/^[0-9.]+$/.test(server) && server.includes(".")) return <Pivot filter="ip" value={server} />;
  return (
    <span className="mono">
      <Untrusted text={server} />
    </span>
  );
}
