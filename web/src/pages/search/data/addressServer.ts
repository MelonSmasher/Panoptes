import { timestampDate, timestampFromDate } from "@bufbuild/protobuf/wkt";
import { createClient, type Transport } from "@connectrpc/connect";
import { AddressService, AddressStretch_Doubt as Doubt, AddressStretch_Holder as By, AddressStretch_State as State, ListRangeAddressesResponse_Lack as ApiLack, type AddressHolder, type AddressStretch, type Reservation as ApiReservation } from "../../../gen/panoptes/api/v1/address_pb";
import { endings, type AddressApi, type Ended, type Holder } from "./address";
import type { AddressState, Lack, Reservation, Stretch } from "./rangeAddresses";

/** Asks the server who had an address. */
export function addressServer(transport: Transport): AddressApi {
  const addresses = createClient(AddressService, transport);
  return {
    async holders(ip, { at, cursor = "" } = {}, signal) {
      const { holders, nextCursor, others, unwatched, watchingForgotten, alsoUsing } = await addresses.listAddressHolders({ ip, at: at && timestampFromDate(at), cursor }, { signal });
      return {
        holders: holders.map(holder), next: nextCursor || undefined, others: others.map(holder), forgotten: watchingForgotten, alsoUsing: alsoUsing.map(holder),
        unwatched: unwatched.map(({ addressSpace, from, to, eyes }) => ({ space: named(addressSpace), from: from && timestampDate(from), to: to && timestampDate(to), eyes: eyes.map(named) })),
      };
    },
    async rangeAddresses(rangeId, block = "", signal) {
      const { cidr, site, addressSpace, windowDays, blocks, block: listed, stretches, dhcpPart, dhcpHeard, lacks: rawLacks, daysLeft, allReachable, reliedOnReach, routed, dhcpRevision, dhcpListed } = await addresses.listRangeAddresses({ rangeId, block }, { signal });
      return {
        cidr, site: named(site), space: named(addressSpace), windowDays, block: listed,
        blocks: blocks.map(({ cidr, inUse, had, reserved, dhcp, unsure, silent }) => ({ cidr, in_use: inUse, had, reserved, dhcp, unsure, silent })),
        dhcpPart: dhcpPart && { spans: dhcpPart.spans.map(span), by: named(dhcpPart.by), at: dhcpPart.at ? timestampDate(dhcpPart.at) : new Date(0) },
        dhcpListed: dhcpListed && { spans: dhcpListed.spans.map(span), servers: dhcpListed.servers.map((s) => s.name), others: dhcpListed.others },
        dhcpRevision: dhcpRevision || undefined,
        dhcpHeard: dhcpHeard && span(dhcpHeard),
        lacks: rawLacks.map((l) => lackMap[l]).filter((l): l is Lack => l !== undefined),
        daysLeft,
        allReachable: allReachable && { by: named(allReachable.by), at: allReachable.at ? timestampDate(allReachable.at) : new Date(0) },
        reliedOnReach,
        routed,
        stretches: stretches.map(stretch),
      };
    },
    async reserve(rangeId, { first, last }, purpose) {
      const { reservation: made } = await addresses.reserveAddresses({ rangeId, first, last, purpose });
      if (!made) throw new Error("the server didn't say what it has reserved");
      return reservation(made);
    },
    async cancelReservation(reservationId) {
      await addresses.cancelReservation({ reservationId });
    },
    async setDhcpPart(rangeId, spans, revision) {
      await addresses.setDhcpPart({ rangeId, spans: spans ?? [], unknown: spans === undefined, revision });
    },
    async setAllReachable(rangeId, reachable) {
      await addresses.setAllReachable({ rangeId, reachable });
    },
    async letGo(rangeId, ip) {
      await addresses.letGoOfAddress({ rangeId, ip });
    },
    async dnsNames(rangeId, ip, signal) {
      const { names, unanswered, nobodyToAsk } = await addresses.lookUpNames({ rangeId, ip }, { signal });
      return { names, unanswered, nobodyToAsk };
    },
    rangeFile: (id) => `/api/v1/export/addresses?${new URLSearchParams({ range_id: id })}`,
  };
}

const states: Partial<Record<State, AddressState>> = { [State.IN_USE]: "in_use", [State.HAD]: "had", [State.RESERVED]: "reserved", [State.DHCP]: "dhcp", [State.SILENT]: "silent" };
const span = ({ first, last }: { first: string; last: string }) => ({ first, last });
const reservation = ({ reservationId: id, first, last, purpose, by, at }: ApiReservation): Reservation => ({ id, first, last, purpose, by: named(by), at: at ? timestampDate(at) : new Date(0) });
const holders: Partial<Record<By, Stretch["holder"]>> = { [By.DEVICE]: "device", [By.EYE]: "eye", [By.ROUTER]: "router", [By.VIRTUAL_GATEWAY]: "virtual_gateway", [By.SOMEBODY]: "somebody" };
const doubts: Partial<Record<Doubt, Stretch["doubt"]>> = {
  [Doubt.LISTED]: "listed", [Doubt.ENTERED]: "entered", [Doubt.LEASED]: "leased", [Doubt.ASKED_FOR]: "asked_for", [Doubt.SPOKEN_FOR]: "spoken_for", [Doubt.LEFT_OUT]: "left_out", [Doubt.NOT_LOOKED_AT]: "not_looked_at", [Doubt.GATEWAY]: "gateway", [Doubt.DNS_SERVER]: "dns_server",
};
const lackMap: Partial<Record<ApiLack, Lack>> = {
  [ApiLack.NO_NETWORK]: "no_network", [ApiLack.DHCP_UNKNOWN]: "dhcp_unknown", [ApiLack.DHCP_OUTDATED]: "dhcp_outdated",
  [ApiLack.ROUTER_UNREAD]: "router_unread", [ApiLack.ROUTER_STARTLESS]: "router_startless", [ApiLack.ROUTER_OTHER]: "router_other",
  [ApiLack.ROUTER_UNTESTED]: "router_untested", [ApiLack.KEPT_APART]: "kept_apart", [ApiLack.NOBODY_SAYS_REACH]: "nobody_says_reach",
  [ApiLack.NOT_LOOKED_AT]: "not_looked_at", [ApiLack.TOO_FEW_DAYS]: "too_few_days", [ApiLack.DHCP_OTHER]: "dhcp_other",
};

const stretch = ({ first, last, state, holder, doubt, who, mac, lastSeenAt, on, since, daysLooked, longestGap, reservation: kept, looksFree, freeSince, noHost, rememberedSince }: AddressStretch): Stretch => ({
  first, last, daysLooked, longestGap,
  // What this app doesn't know is nothing to rely on.
  state: states[state] ?? "unsure",
  holder: holders[holder],
  doubt: doubts[doubt],
  who: named(who),
  mac: mac || undefined,
  lastSeen: lastSeenAt && timestampDate(lastSeenAt),
  remembered: rememberedSince && timestampDate(rememberedSince),
  on: on || undefined,
  since: since || undefined,
  reservation: kept && reservation(kept),
  looksFree: looksFree || undefined,
  freeSince: freeSince || undefined,
  noHost: noHost || undefined,
});

const known = (reason: string): reason is Ended => Object.hasOwn(endings, reason);

const named = (of?: { id: string; name: string }) => ({ id: of?.id ?? "", name: of?.name ?? "" });

const holder = ({ device, retired, addressSpace, mac, from, lastSeenAt, to, endedBecause, contested, certain, seenBefore, seenAfter, rememberedSince }: AddressHolder): Holder => ({
  device: named(device),
  retired,
  space: named(addressSpace),
  mac: mac || undefined,
  from: from ? timestampDate(from) : new Date(0),
  lastSeen: lastSeenAt ? timestampDate(lastSeenAt) : new Date(0),
  to: to && timestampDate(to),
  ended: known(endedBecause) ? endedBecause : undefined,
  contested,
  certain,
  seenBefore: seenBefore && timestampDate(seenBefore),
  seenAfter: seenAfter && timestampDate(seenAfter),
  remembered: rememberedSince && timestampDate(rememberedSince),
});
