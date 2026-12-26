import { Code, ConnectError } from "@connectrpc/connect";
import { useQuery } from "@tanstack/react-query";
import { Fragment } from "react";
import { Link } from "react-router";
import { CodeField, SelectField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { useKeptOptions } from "../../../parts/Kept";
import { Entries, Entry, Part, Section, useDone } from "../../../parts/Section";
import { explainFailure } from "../../../parts/useSubmit";
import { counted } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { visible } from "../../../text/untrusted";
import { Pivot } from "../../search/parts/Pivot";
import { searchPath, termFor } from "../../search/query/build";
import { partQuery, useChange, useSettingsApi } from "../data/source";
import type { WifiPlace } from "../data/types";
import { Loaded } from "../parts";

/** Which Wi-Fi leads to which VLAN. Sign-ins and access points say it by themselves, and people can add the others. */
export function WifiNames() {
  const api = useSettingsApi();
  return (
    <Section title="Wi-Fi names" intro="Learned from sign-ins and access points: which Wi-Fi leads to which VLAN.">
      <Loaded query={partQuery(api, "wifi")} what="the names">
        {(places) => {
          const learned = places.filter((p) => p.learned);
          return (
            <>
              {learned.length > 0 ? (
                <Entries>
                  {byWifi(learned).map(({ name, places }) => (
                    <Entry key={name} name={name} title={<Pivot filter="wifi" value={name} />}>
                      <Places of={places} />
                    </Entry>
                  ))}
                </Entries>
              ) : (
                <Notice title="No Wi-Fi names yet">
                  <p>
                    They appear by themselves once a <Link to="/settings/sign-in-servers">sign-in server</Link> or an access point reports them.
                  </p>
                </Notice>
              )}
              <ByHand places={places.filter((p) => !p.learned)} learned={learned} />
            </>
          );
        }}
      </Loaded>
    </Section>
  );
}

/** One Wi-Fi can lead to several VLANs. It's one entry all the same, or it would look like a mistake. */
function byWifi(places: WifiPlace[]): { name: string; places: WifiPlace[] }[] {
  return [...Map.groupBy(places, (p) => p.name)].map(([name, all]) => ({ name, places: all }));
}

/** The VLANs of a Wi-Fi, site by site. */
function Places({ of }: { of: WifiPlace[] }) {
  return [...Map.groupBy(of, (p) => p.site.id)].map(([id, vlans]) => (
    <p key={id}>
      <Untrusted text={vlans[0]!.site.name} />:{" "}
      {vlans.map((v, i) => (
        <Fragment key={v.vlan}>
          {i > 0 && ", "}
          <Vlan of={v} />
        </Fragment>
      ))}
    </p>
  ));
}

function Vlan({ of: { site, vlan, vlanName, now, points = 0 } }: { of: WifiPlace }) {
  if (vlan === 0) return `${counted(points, "access point")}, VLAN not known`;
  const devices = searchPath(`${termFor("vlan", String(vlan))} ${termFor("site", site.name)}`);
  return (
    <>
      {vlanName && `VLAN ${vlan} `}
      <Link className="pivot" to={devices}>
        {vlanName ? <Untrusted text={vlanName} /> : `VLAN ${vlan}`}
      </Link>{" "}
      ({now.toLocaleString("en")} now)
    </>
  );
}

function ByHand({ places, learned }: { places: WifiPlace[]; learned: WifiPlace[] }) {
  const { data } = useQuery(partQuery(useSettingsApi(), "network"));
  if (!data) return null;
  const { sites } = data;
  return (
    <Part
      title="Added by hand"
      intro={sites.length > 0 ? "For a Wi-Fi that isn't learned." : "Names belong to a site, and there's none yet."}
      add={sites.length > 0 ? { name: "Add a name", panel: (close) => <AddName close={close} sites={sites} learned={learned} /> } : undefined}
    >
      {places.length > 0 && (
        <Entries>
          {byWifi(places).map(({ name, places: all }) => (
            <Entry key={name} name={name} title={<Pivot filter="wifi" value={name} />} actions={[{ name: "Remove", panel: (close) => <RemoveName places={all} close={close} /> }]}>
              <Places of={all} />
            </Entry>
          ))}
        </Entries>
      )}
    </Part>
  );
}

/** What the server says with these is about the name, and belongs right below it. */
const aboutName = [Code.InvalidArgument, Code.AlreadyExists];

function AddName({ sites: current, learned, close }: { sites: { id: string; name: string }[]; learned: WifiPlace[]; close: () => void }) {
  const sites = useKeptOptions(current);
  const add = useChange((api, siteId: string, vlan: number, name: string) => api.addWifiName(siteId, vlan, name));
  const done = useDone();
  return (
    <Form
      action="Add the name"
      busyAction="Adding it…"
      onCancel={close}
      explain={(err) => (aboutName.includes(ConnectError.from(err).code) ? { ...explainFailure(err), field: "name" } : undefined)}
      submit={async (field) => {
        const added = await add(field("site"), Number(field("vlan")), field("name").trim());
        const known = learned.some((l) => l.site.id === added.site.id && l.vlan === added.vlan && l.name === added.name);
        done(`Added ${visible(added.name)} for VLAN ${added.vlan}${known ? ", which was learned already" : ""}.`);
        close();
      }}
    >
      <TextField label="Name of the Wi-Fi" name="name" placeholder="Guests" maxLength={32} required autoFocus />
      <CodeField label="VLAN" name="vlan" type="number" min={1} max={4094} step={1} placeholder="20" required />
      {sites.length > 1 ? (
        <SelectField label="Site" name="site">
          {sites.map(({ id, name }) => (
            <option key={id} value={id}>
              {visible(name)}
            </option>
          ))}
        </SelectField>
      ) : (
        <input type="hidden" name="site" value={sites[0]!.id} />
      )}
    </Form>
  );
}

/** Takes the name from one VLAN. If it has several, somebody says which. */
function RemoveName({ places, close }: { places: WifiPlace[]; close: () => void }) {
  const remove = useChange((api, siteId: string, vlan: number, name: string) => api.removeWifiName(siteId, vlan, name));
  const done = useDone();
  const [first] = places;
  return (
    <Form
      action="Remove the name"
      busyAction="Removing it…"
      danger
      onCancel={close}
      submit={async (field) => {
        const { site, vlan, name } = places[Number(field("place"))]!;
        await remove(site.id, vlan, name);
        done(`Removed ${visible(name)} from VLAN ${vlan}.`);
        close();
      }}
    >
      {places.length > 1 ? (
        <SelectField label="VLAN" name="place">
          {places.map(({ site, vlan }, i) => (
            <option key={`${site.id} ${vlan}`} value={i}>
              {`${vlan} at ${visible(site.name)}`}
            </option>
          ))}
        </SelectField>
      ) : (
        <>
          <input type="hidden" name="place" value="0" />
          <p>Devices in VLAN {first!.vlan} lose this name.</p>
        </>
      )}
    </Form>
  );
}
