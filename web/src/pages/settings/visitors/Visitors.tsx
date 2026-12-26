import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import { CheckField, CodeField, SelectField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Entries, Entry, Section, useDone } from "../../../parts/Section";
import { explainFailure, Mistake, type Fields } from "../../../parts/useSubmit";
import { useSettled } from "../../../parts/useSettled";
import { counted, list } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { contains, parseNetwork } from "../../search/data/sample/net";
import { forHowLong } from "../../search/parts/Ago";
import { Pivot } from "../../search/parts/Pivot";
import { searchPath, termFor } from "../../search/query/build";
import { partQuery, useChange, useSettingsApi, visitorsCheckQuery } from "../data/source";
import type { Named, Network, VisitorCheck, VisitorNetwork, VisitorSettings } from "../data/types";
import { Loaded } from "../parts";
import "./visitors.css";

/** The networks that are for visitors, and how many of them there are. */
export function Visitors() {
  const api = useSettingsApi();
  const { data: network } = useQuery(partQuery(api, "network"));
  const { data: ready } = useQuery(partQuery(api, "canMarkVisitors"));
  return (
    <Section
      title="Visitors"
      intro="Devices on your guests' networks stay out of searches and alerts about new devices."
      add={ready && network && network.ranges.length > 0 ? { name: "Mark a network", panel: (close) => <Mark network={network} close={close} /> } : undefined}
    >
      <Loaded query={{ ...partQuery(api, "visitors"), refetchInterval: (q) => (q.state.data?.some((v) => !v.reviewed) ? 2000 : 60_000) }} what="the networks for visitors">
        {(all) =>
          all.length > 0 ? (
            <Entries>
              {all.map((v) => (
                <Marked key={v.id} of={v} spaces={network?.spaces ?? []} />
              ))}
            </Entries>
          ) : ready === false ? (
            <Notice title="This server doesn't support marking guest networks">
              <p>Update the server to mark a network for visitors.</p>
            </Notice>
          ) : (
            <Notice title="No networks are marked for visitors">
              <p>{network?.ranges.length === 0 ? "One can be marked once a range has it." : "New phones on a guests' Wi-Fi set off alerts until its network is marked."}</p>
            </Notice>
          )
        }
      </Loaded>
    </Section>
  );
}

function Marked({ of, spaces }: { of: VisitorNetwork; spaces: Named[] }) {
  const { cidr, space, vlans, scan, askNames, reviewed, eyes, now, week } = of;
  return (
    <Entry
      name={cidr}
      title={<Pivot filter="net" value={cidr} />}
      actions={[
        { name: "Edit", panel: (close) => <Edit of={of} close={close} /> },
        { name: "Take the mark off", panel: (close) => <Unmark of={of} close={close} /> },
      ]}
    >
      {reviewed ? (
        <p>
          <Link className="visitors__count" to={searchPath(`visitor:true status:active ${termFor("net", cidr)}`)}>
            {counted(now, "address", "addresses")} now
          </Link>
          , {week.toLocaleString("en")} in the last 7 days
        </p>
      ) : (
        <p role="status">Going through the devices that are there…</p>
      )}
      <p className="entry__aside">
        {vlans.length > 0 ? `VLAN ${list(vlans.map(String))}` : "VLAN unknown, so a guest that only a switch has seen can set off an alert"}
        {spaces.length > 1 && <Untrusted text={`, in ${space.name}`} />}
        {eyes.length > 0 ? <Untrusted text={`, seen by ${list(eyes.map((e) => e.name))}`} /> : ". No range is in it any more"}
      </p>
      {(scan || askNames) && <p className="entry__aside">Visitors there are {list([...(scan ? ["scanned"] : []), ...(askNames ? ["asked what they're called"] : [])])}.</p>}
    </Entry>
  );
}

const other = "other";

/** Asks which network, says what marking it would do, and who there may be no visitor. */
function Mark({ network, close }: { network: Network; close: () => void }) {
  const api = useSettingsApi();
  const { data: marked = [] } = useQuery(partQuery(api, "visitors"));
  const mark = useChange((a, spaceId: string, cidr: string, how: VisitorSettings, known: string[]) => a.markVisitors(spaceId, cidr, how, known));
  const done = useDone();
  // Several eyes can have a range each for the same network.
  const ranges = [...new Map(network.ranges.map((r) => [`${r.space.id} ${r.settings.cidr}`, r])).entries()].filter(
    ([, r]) => !marked.some((m) => m.space.id === r.space.id && m.cidr === r.settings.cidr),
  );
  const [chosen, choose] = useState(ranges[0]?.[0] ?? other);
  const [typed, type] = useState({ space: network.spaces[0]!.id, cidr: "" });
  const range = ranges.find(([key]) => key === chosen)?.[1];
  const { space, cidr } = range ? { space: range.space.id, cidr: range.settings.cidr } : typed;
  const settled = useSettled(cidr, range ? 0 : 400);
  const check = useQuery(visitorsCheckQuery(api, space, settled));
  const whole = parseNetwork(settled);
  const inside = marked.filter((m) => {
    const part = parseNetwork(m.cidr);
    return m.space.id === space && whole && part && contains(whole, part);
  });
  return (
    <Form
      action="Mark the network"
      busyAction="Marking it…"
      onCancel={close}
      disabled={check.data === undefined || settled !== cidr}
      explain={(err) => ({ ...explainFailure(err), field: range ? undefined : "cidr" })}
      submit={async (field) => {
        const known = field.all("known");
        const made = await mark(space, cidr, read(field), known);
        done(`${made.cidr} is for visitors from now on.${known.length > 0 ? ` ${counted(known.length, "device")} there ${known.length > 1 ? "are" : "is"} known, and stay${known.length > 1 ? "" : "s"} as ${known.length > 1 ? "they are" : "it is"}.` : ""}`);
        close();
      }}
    >
      <SelectField label="Network" name="network" value={chosen} onChange={(event) => choose(event.target.value)} autoFocus>
        {ranges.map(([key, r]) => (
          <option key={key} value={key}>
            {r.settings.cidr}, {visible(r.site.name)}
            {network.spaces.length > 1 && `, ${visible(r.space.name)}`}
          </option>
        ))}
        <option value={other}>Another one, or several at once</option>
      </SelectField>
      {!range && (
        <div className="form__pair">
          <CodeField label="Its address" name="cidr" placeholder="10.50.0.0/16" hint="The mark goes for everything in it." value={typed.cidr} onChange={(event) => type({ ...typed, cidr: event.target.value.trim() })} required />
          {network.spaces.length > 1 && (
            <SelectField label="Address space" name="space" value={typed.space} onChange={(event) => type({ ...typed, space: event.target.value })}>
              {network.spaces.map((s) => (
                <option key={s.id} value={s.id}>
                  {visible(s.name)}
                </option>
              ))}
            </SelectField>
          )}
        </div>
      )}
      {check.error && settled === cidr && !check.isFetching && (
        <p className="form__error" role="alert">
          <Untrusted text={explainFailure(check.error).message} />
        </p>
      )}
      {check.isFetching && <p role="status">Looking at who's there…</p>}
      {check.data && inside.length > 0 && <p>{list(inside.map((m) => m.cidr))} {inside.length > 1 ? "become" : "becomes"} part of it.</p>}
      {check.data && <Found key={`${space} ${settled}`} check={check.data} />}
    </Form>
  );
}

function Found({ check: { visitors, ordinary, vlans, residents } }: { check: VisitorCheck }) {
  return (
    <>
      <p role="status">
        <strong>{counted(visitors, "device")}</strong> {visitors === 1 ? "becomes a visitor" : "become visitors"}.
        {ordinary > 0 && ` ${ordinary === 1 ? "Another one has" : `${ordinary.toLocaleString("en")} others have`} been in another network too, and stay${ordinary === 1 ? "s" : ""} as ${ordinary === 1 ? "it is" : "they are"}.`}
      </p>
      {residents.length > 0 && (
        <fieldset className="field choices visitors__residents">
          <legend>Which of these are no visitors?</legend>
          {residents.map(({ device, ip, vendor, type, firstSeen, perhapsGateway }) => (
            <CheckField
              key={device.id}
              name="known"
              value={device.id}
              defaultChecked={perhapsGateway}
              label={device.name ? visible(device.name) : "A device without a name"}
              hint={
                <>
                  <Untrusted text={[ip, type || vendor].filter(Boolean).join(", ")} />, {perhapsGateway ? "perhaps the gateway" : `there for ${forHowLong(firstSeen)}`}
                </>
              }
            />
          ))}
          <small>These stay in the lists, and are scanned as before.</small>
        </fieldset>
      )}
      <How vlans={vlans} suggested={vlans.length > 0} />
    </>
  );
}

/** What can be said about a network for visitors at any time. */
function How({ vlans, scan = false, askNames = false, suggested = false }: Partial<VisitorSettings> & { suggested?: boolean }) {
  return (
    <>
      <CodeField
        label="VLANs"
        name="vlans"
        placeholder="50"
        defaultValue={vlans?.join(", ")}
        hint={suggested ? "As your switches say." : "With this, a switch can tell that a device is a guest."}
      />
      <CheckField label="Scan visitors" name="scan" defaultChecked={scan} hint="Otherwise only the network's own switches, routers and access points are scanned." />
      <CheckField label="Ask what they're called" name="askNames" defaultChecked={askNames} hint="Otherwise the eyes only hear the names that devices announce by themselves." />
    </>
  );
}

function read(field: Fields): VisitorSettings {
  const vlans = field("vlans").split(/[\s,;]+/).filter(Boolean).map(Number);
  if (vlans.some((v) => !Number.isInteger(v) || v < 1 || v > 4094)) throw new Mistake("A VLAN is a number from 1 to 4094. Put a comma between several.", "vlans");
  return { vlans: [...new Set(vlans)].sort((a, b) => a - b), scan: field("scan") === "on", askNames: field("askNames") === "on" };
}

function Edit({ of, close }: { of: VisitorNetwork; close: () => void }) {
  const update = useChange((api, id: string, how: VisitorSettings) => api.updateVisitors(id, how));
  const done = useDone();
  return (
    <Form
      action="Save it"
      busyAction="Saving it…"
      onCancel={close}
      submit={async (field) => {
        const { cidr } = await update(of.id, read(field));
        done(`Saved ${cidr}.`);
        close();
      }}
    >
      <How {...of} />
    </Form>
  );
}

function Unmark({ of: { id, cidr, now, marked, cameSince }, close }: { of: VisitorNetwork; close: () => void }) {
  const unmark = useChange((api, which: string) => api.unmarkVisitors(which));
  const done = useDone();
  return (
    <Form
      action="Take the mark off"
      busyAction="Taking it off…"
      danger
      onCancel={close}
      submit={async () => {
        await unmark(id);
        done(`${cidr} is a network like the others again.`);
        close();
      }}
    >
      <p>{now === 1 ? "The visitor there becomes an ordinary device" : `The ${now.toLocaleString("en")} visitors there become ordinary devices`}.</p>
      {cameSince > 0 && (
        <p>
          <Link to={searchPath(`visitor:true ${termFor("net", cidr)} first_seen:>=${marked.toISOString()}`)}>{counted(cameSince, "device")}</Link> came since it was marked, and nobody heard of {cameSince === 1 ? "it" : "them"}.
        </p>
      )}
    </Form>
  );
}
