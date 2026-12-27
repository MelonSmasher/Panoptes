import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import { TextField, CodeField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Entries, Entry, Part, Section, useDone } from "../../../parts/Section";
import { called, duration, every } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../../search/data/context";
import { waitingQuery } from "../../search/data/queries";
import { canList } from "../../search/data/rangeAddresses";
import { Ago } from "../../search/parts/Ago";
import { Pivot } from "../../search/parts/Pivot";
import { Routers, WaitingAddresses } from "../../search/parts/WaitingAddresses";
import { eyesQuery, partQuery, useChange, useSettingsApi } from "../data/source";
import type { Named, Network, OwnedNetwork, Range } from "../data/types";
import { Loaded } from "../parts";
import { EyeGuard, PortScans } from "./PortScans";
import { MoreNetworks, Offers } from "./Offers";
import { AddRange, EditRange } from "./RangeForm";

/** The networks that eyes scan. */
export function Ranges() {
  const adding = useParams()["*"] === "add";
  const [params] = useSearchParams();
  return (
    <Section
      title="Ranges"
      intro="The networks that your eyes scan."
      add={{ name: "Add a range", panel: (close) => <AddRange eyeId={params.get("eye") ?? ""} close={close} /> }}
      adding={adding}
    >
      <Loaded query={partQuery(useSettingsApi(), "network")} what="the ranges">
        {(network) => (
          <>
            <MoreNetworks />
            <RangeList
              ranges={network.ranges}
              network={network}
              empty={
                <Notice title="Nothing is scanned yet">
                  <p>Devices appear minutes after the first network is added.</p>
                </Notice>
              }
            />
            <Offers spaces={network.spaces.length} />
            <Owned networks={network.owned} />
          </>
        )}
      </Loaded>
    </Section>
  );
}

interface RangeListProps {
  ranges: Range[];
  network: Network;
  /** What's there without any. */
  empty?: ReactNode;
  /** Set on the page of the eye that they all have. What that page says anyway isn't said again for each. */
  own?: {
    site: Named;
    /** The page also has a table of how often everything is done, and when it was last. */
    table: boolean;
  };
}

/** Several ranges, with what they have in common once above them. */
export function RangeList({ ranges, network, empty, own }: RangeListProps) {
  const said = common(ranges);
  if (own?.table) said.refresh = undefined;
  return (
    <>
      {(said.refresh || said.scans) && (
        <p>
          {said.refresh && `Known devices are checked ${every(said.refresh)}. `}
          {said.scans && (
            <>
              {said.scans.worker ? <Untrusted text={called(said.scans.worker, "worker")} /> : "A worker"} port-scans the devices in {said.scans.ranges === ranges.length ? "all of these" : `${said.scans.ranges} of these ${ranges.length}`} ranges.
            </>
          )}
        </p>
      )}
      <Entries empty={empty}>
        {ranges.map((range) => (
          <RangeEntry key={range.id} range={range} network={network} said={said} own={own} />
        ))}
      </Entries>
    </>
  );
}

interface Common {
  /** How often known hosts are checked, in minutes. */
  refresh?: number;
  /** Who port-scans the devices, and in how many of the ranges. The others say why nobody does. */
  scans?: { worker?: Named; ranges: number };
}

/** How often known hosts are checked in a range, if that's anything that can be done there. */
const checks = ({ settings: { cidr, reach } }: Range) => (reach.kind === "attached" && !cidr.includes(":") ? [reach.refreshMinutes] : []);

function common(ranges: Range[]): Common {
  const same = (of: unknown[]) => of.length > 1 && of.every((one) => one === of[0]);
  const refresh = ranges.flatMap(checks);
  const scanned = ranges.filter((r) => r.scans.state === "scanned");
  return {
    refresh: same(refresh) ? refresh[0] : undefined,
    scans: same(scanned.map((r) => r.scans.worker?.id)) ? { worker: scanned[0]!.scans.worker, ranges: scanned.length } : undefined,
  };
}

/** A range, what's done there, and how the last sweep went. */
function RangeEntry({ range, network, said, own }: { range: Range; network: Network; said: Common; own?: RangeListProps["own"] }) {
  const collect = useChange((api, eyeId: string, rangeId: string) => api.collectNow(eyeId, rangeId));
  const done = useDone();
  const { settings } = range;
  const elsewhere = own?.site.id !== range.site.id;
  const several = network.spaces.length > 1;
  const space = <>the address space <Pivot filter="aspace" value={range.space.name} /></>;
  const who = canList(settings.cidr) && <Link to={`/range/${encodeURIComponent(range.id)}`}>See who has which address</Link>;
  return (
    <Entry
      name={settings.cidr}
      title={<Pivot filter="net" value={settings.cidr} />}
      actions={[
        {
          name: "Scan now",
          run: async () => {
            const { started } = await collect(range.eye.id, range.id);
            done(started > 0 ? `${range.eye.name} is scanning ${settings.cidr}.` : `${range.eye.name} was scanning ${settings.cidr} already.`);
          },
        },
        { name: "Edit", panel: (close) => <EditRange range={range} network={network} close={close} /> },
        { name: "Delete", panel: (close) => <DeleteRange range={range} close={close} /> },
      ]}
    >
      {own && !elsewhere ? (
        <p>
          {settings.reach.kind === "attached" ? <>On <Untrusted text={settings.reach.interface} /></> : "Through a router"}
          {several && <>, in {space}</>}.{!own.table && ` ${what(range, said.refresh !== undefined)}`} {who}
        </p>
      ) : (
        <>
          <p>
            <Pivot filter="eye" value={range.eye.name} />{" "}
            {settings.reach.kind === "attached" ? <>is on it with <Untrusted text={settings.reach.interface} /></> : "reaches it through a router"}.{!own?.table && ` ${what(range, said.refresh !== undefined)}`}
          </p>
          <p>
            Devices there are at <Pivot filter="site" value={range.site.name} />
            {several && <>, in {space}</>}. {who}
          </p>
        </>
      )}
      {!own && <Idle eyeId={range.eye.id} />}
      {range.guardLacks && <EyeGuard eye={range.eye} change={range.guardLacks} />}
      <LastSweep range={range} table={own?.table} />
      {!(said.scans && range.scans.state === "scanned") && <PortScans scans={range.scans} />}
      <WaitingInRange id={range.id} />
    </Entry>
  );
}

/** Says so if the range's eye isn't there to scan it. */
function Idle({ eyeId }: { eyeId: string }) {
  const { data: eyes } = useQuery(eyesQuery(useSettingsApi()));
  const eye = eyes?.find((e) => e.id === eyeId);
  if (eye?.state !== "offline" && eye?.state !== "revoked") return null;
  return (
    <p className="entry__alarm">
      Nothing scans it now, because <Untrusted text={eye.name} /> is {eye.state}.
    </p>
  );
}

/** Hosts that only a router could say more about. One call has the numbers for every range. */
function WaitingInRange({ id }: { id: string }) {
  const { data } = useQuery(waitingQuery(useSearchApi()));
  const here = data?.ranges.find((r) => r.id === id);
  return (
    here && (
      <WaitingAddresses filter={{ rangeId: id }} count={here.count}>
        <Routers routers={here.routers} />
      </WaitingAddresses>
    )
  );
}

/** What's done there, and how often. It leaves out how often known hosts are checked if that's said for all ranges. */
function what({ settings: { reach, cidr } }: Range, saidRefresh: boolean): string {
  if (reach.kind === "routed") return reach.sweepMinutes ? `It's swept ${every(reach.sweepMinutes)}.` : "It isn't swept.";
  const six = cidr.includes(":");
  const looks = [
    !six && reach.sweepMinutes > 0 && `It's swept ${every(reach.sweepMinutes)}.`,
    !six && reach.refreshMinutes > 0 && !(saidRefresh && reach.sweepMinutes > 0) && `Known devices are checked ${every(reach.refreshMinutes)}.`,
    six && reach.ipv6ProbeMinutes > 0 && `Hosts are asked to answer ${every(reach.ipv6ProbeMinutes)}.`,
  ].filter(Boolean);
  if (looks.length > 0) return looks.join(" ");
  // It mustn't say that the eye only listens if it asks anything.
  const asks = [
    !six && reach.ipv6ProbeMinutes > 0 && `IPv6 hosts are asked to answer ${every(reach.ipv6ProbeMinutes)}.`,
    reach.askMinutes > 0 && reach.listen.some((protocol) => askable.includes(protocol)) && `The eye asks for services and names ${every(reach.askMinutes)}.`,
  ].filter(Boolean);
  if (asks.length > 0) return asks.join(" ");
  return reach.listen.length > 0 ? "The eye only listens there." : "Nothing is sent there.";
}

/** The protocols that the eye can ask over, and not only listen for. */
const askable = ["mdns", "ssdp", "netbios"];

function LastSweep({ range: { lastSweep: sweep, sweepSeconds }, table = false }: { range: Range; /** There's a table that says when the last one was. */ table?: boolean }) {
  if (sweepSeconds === 0) return null;
  if (!sweep) return <p className="entry__aside">Not swept yet. A sweep takes up to {duration(sweepSeconds)}.</p>;
  return (
    <>
      {sweep.problem ? (
        <p className="entry__alarm">
          The sweep <Ago date={sweep.finished} /> doesn't count: <Untrusted text={sweep.problem} />.
          {sweep.lastOk && (
            <>
              {" "}
              The last good one was <Ago date={sweep.lastOk} />.
            </>
          )}
        </p>
      ) : !table && (
        <p className="entry__aside">
          Last swept <Ago date={sweep.finished} />.
        </p>
      )}
      {sweep.blanketResponder && (
        <p className="entry__alarm">
          Something there answers for every address, such as a firewall.
        </p>
      )}
    </>
  );
}

function DeleteRange({ range, close }: { range: Range; close: () => void }) {
  const remove = useChange((api, id: string) => api.deleteRange(id));
  const done = useDone();
  return (
    <Form
      action="Delete the range"
      busyAction="Deleting it…"
      danger
      onCancel={close}
      submit={async () => {
        await remove(range.id);
        done(`${range.settings.cidr} isn't scanned any more.`);
        close();
      }}
    >
      <p>
        <Untrusted text={range.eye.name} /> stops scanning {range.settings.cidr}, and the devices found there stay.
      </p>
    </Form>
  );
}

/** Address space on the internet that may be scanned. Most organizations have none. */
function Owned({ networks }: { networks: OwnedNetwork[] }) {
  return (
    <Part
      title="Public networks you own"
      intro="The only addresses on the internet that may be scanned."
      add={{ name: "Add a network", panel: (close) => <AddOwned close={close} /> }}
    >
      {networks.length > 0 && (
        <Entries>
          {networks.map((network) => (
            <Entry
              key={network.cidr}
              name={network.cidr}
              title={<Pivot filter="net" value={network.cidr} />}
              actions={[{ name: "Remove", panel: (close) => <RemoveOwned cidr={network.cidr} close={close} /> }]}
            >
              {network.note && <p><Untrusted text={network.note} /></p>}
            </Entry>
          ))}
        </Entries>
      )}
    </Part>
  );
}

function AddOwned({ close }: { close: () => void }) {
  const add = useChange((api, cidr: string, note: string) => api.addOwned(cidr, note));
  const done = useDone();
  return (
    <Form
      action="Add the network"
      busyAction="Adding it…"
      onCancel={close}
      submit={async (field) => {
        const { cidr } = await add(field("cidr").trim(), field("note").trim());
        done(`${cidr} counts as yours now.`);
        close();
      }}
    >
      <CodeField label="Network" name="cidr" placeholder="203.0.113.0/24" required autoFocus />
      <TextField label="Note" name="note" placeholder="Assigned by the provider" maxLength={500} />
    </Form>
  );
}

function RemoveOwned({ cidr, close }: { cidr: string; close: () => void }) {
  const remove = useChange((api, cidr: string) => api.removeOwned(cidr));
  const done = useDone();
  return (
    <Form
      action="Remove the network"
      busyAction="Removing it…"
      danger
      onCancel={close}
      submit={async () => {
        await remove(cidr);
        done(`Removed ${cidr}.`);
        close();
      }}
    >
      <p>No new range behind a router can be in {cidr} any more.</p>
    </Form>
  );
}
