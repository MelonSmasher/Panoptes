import { useQuery } from "@tanstack/react-query";
import { Link, useParams, useSearchParams } from "react-router";
import { TextField, CodeField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Entries, Entry, Part, Section, useDone } from "../../../parts/Section";
import { duration, every } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../../search/data/context";
import { waitingQuery } from "../../search/data/queries";
import { canList } from "../../search/data/rangeAddresses";
import { Ago } from "../../search/parts/Ago";
import { Pivot } from "../../search/parts/Pivot";
import { Routers, WaitingAddresses } from "../../search/parts/WaitingAddresses";
import { eyesQuery, partQuery, useChange, useSettingsApi } from "../data/source";
import type { Network, OwnedNetwork, Range } from "../data/types";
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
      intro="A range is a network that an eye scans. Nothing outside of them is ever sent anything."
      add={{ name: "Add a range", panel: (close) => <AddRange eyeId={params.get("eye") ?? ""} close={close} /> }}
      adding={adding}
    >
      <Loaded query={partQuery(useSettingsApi(), "network")} what="the ranges">
        {(network) => (
          <>
            <MoreNetworks />
            {network.ranges.length > 0 ? (
              <Entries>
                {network.ranges.map((range) => (
                  <RangeEntry key={range.id} range={range} network={network} />
                ))}
              </Entries>
            ) : (
              <Notice title="Nothing is scanned yet">
                <p>Add the network that your eye is on. Its devices show up within minutes.</p>
              </Notice>
            )}
            <Offers spaces={network.spaces.length} />
            <Owned networks={network.owned} />
          </>
        )}
      </Loaded>
    </Section>
  );
}

/** A range, what's done there, and how the last sweep went. */
export function RangeEntry({ range, network }: { range: Range; network: Network }) {
  const collect = useChange((api, eyeId: string, rangeId: string) => api.collectNow(eyeId, rangeId));
  const done = useDone();
  const { settings } = range;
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
      <p>
        <Pivot filter="eye" value={range.eye.name} />{" "}
        {settings.reach.kind === "attached" ? (
          <>
            is on it with <Untrusted text={settings.reach.interface} />
          </>
        ) : (
          "reaches it through a router"
        )}
        . {what(range)}
      </p>
      <p>
        Devices there are at <Pivot filter="site" value={range.site.name} />
        {network.spaces.length > 1 && (
          <>
            , in the address space <Pivot filter="aspace" value={range.space.name} />
          </>
        )}
        .
        {canList(settings.cidr) && (
          <>
            {" "}
            <Link to={`/range/${encodeURIComponent(range.id)}`}>See who has which address</Link>
          </>
        )}
      </p>
      <Idle eyeId={range.eye.id} />
      {range.guardLacks && <EyeGuard eye={range.eye} change={range.guardLacks} />}
      <LastSweep range={range} />
      <PortScans scans={range.scans} />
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

function what({ settings: { reach, cidr } }: Range): string {
  if (reach.kind === "routed") return reach.sweepMinutes ? `It's swept ${every(reach.sweepMinutes)}.` : "It isn't swept.";
  const six = cidr.includes(":");
  const looks = [
    !six && reach.sweepMinutes > 0 && `It's swept ${every(reach.sweepMinutes)}.`,
    !six && reach.refreshMinutes > 0 && `Known hosts are checked ${every(reach.refreshMinutes)}.`,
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

function LastSweep({ range: { lastSweep: sweep, sweepSeconds } }: { range: Range }) {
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
      ) : (
        <p className="entry__aside">
          Last swept <Ago date={sweep.finished} />.
        </p>
      )}
      {sweep.blanketResponder && (
        <p className="entry__alarm">
          Something answers for every address, such as a firewall. An answer over TCP isn't taken for a device there.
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
        <Untrusted text={range.eye.name} /> stops scanning {range.settings.cidr} within seconds. The devices found there stay, and go stale.
      </p>
    </Form>
  );
}

/** Address space on the internet that may be scanned. Most organizations have none. */
function Owned({ networks }: { networks: OwnedNetwork[] }) {
  return (
    <Part
      title="Public networks you own"
      intro="Nothing on the internet is swept or scanned, so that nobody else's devices are ever touched. If you have public networks of your own, list them here."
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
              <p className={network.note ? undefined : "entry__aside"}>{network.note ? <Untrusted text={network.note} /> : "No note"}</p>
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
