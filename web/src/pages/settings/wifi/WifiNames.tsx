import { Code, ConnectError } from "@connectrpc/connect";
import { useQuery } from "@tanstack/react-query";
import { CodeField, SelectField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Entries, Entry, Section, useDone } from "../../../parts/Section";
import { explainFailure } from "../../../parts/useSubmit";
import { list } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { visible } from "../../../text/untrusted";
import { Pivot } from "../../search/parts/Pivot";
import { partQuery, useChange, useSettingsApi } from "../data/source";
import type { WifiName } from "../data/types";
import { Loaded } from "../parts";

/** What the Wi-Fi of each VLAN is called. Panoptes can't know, so somebody says it. */
export function WifiNames() {
  const api = useSettingsApi();
  const { data } = useQuery(partQuery(api, "network"));
  return (
    <Section
      title="Wi-Fi names"
      intro="A switch says in which VLAN a device is, and not on which Wi-Fi. If each of your VLANs has a Wi-Fi of its own, say what it's called, and the pages of devices behind access points have the name. They show it as something that a person has said."
      add={data && data.sites.length > 0 ? { name: "Add a name", panel: (close) => <AddName close={close} sites={data.sites} /> } : undefined}
    >
      <Loaded query={partQuery(api, "network")} what="the names">
        {({ wifiNames, sites }) =>
          wifiNames.length > 0 ? (
            <Entries>
              {wifiNames.map((name) => (
                <NameEntry key={`${name.site.id} ${name.vlan} ${name.name}`} of={name} all={wifiNames} />
              ))}
            </Entries>
          ) : (
            <Notice title="No names yet">
              <p>{sites.length > 0 ? "Your access points' settings say which Wi-Fi is in which VLAN." : "Names belong to a site. Add one first, under Sites."}</p>
            </Notice>
          )
        }
      </Loaded>
    </Section>
  );
}

function NameEntry({ of, all }: { of: WifiName; all: WifiName[] }) {
  const { site, vlan, name } = of;
  const others = all.filter((o) => o !== of && o.site.id === site.id && o.vlan === vlan).map((o) => o.name);
  return (
    <Entry
      name={`${name}, VLAN ${vlan} at ${site.name}`}
      title={<Untrusted text={name} />}
      actions={[{ name: "Remove", panel: (close) => <RemoveName of={of} close={close} /> }]}
    >
      <p>
        VLAN <Pivot filter="vlan" value={String(vlan)} /> at <Pivot filter="site" value={site.name} />
      </p>
      {others.length > 0 && (
        <p className="entry__aside">
          <Untrusted text={list(others)} /> {others.length > 1 ? "are" : "is"} in that VLAN too, so nobody can tell which one a device is on. Its page has all of them.
        </p>
      )}
    </Entry>
  );
}

/** What the server says with these is about the name, and belongs right below it. */
const aboutName = [Code.InvalidArgument, Code.AlreadyExists];

function AddName({ sites, close }: { sites: { id: string; name: string }[]; close: () => void }) {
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
        done(`Added ${visible(added.name)} for VLAN ${added.vlan}.`);
        close();
      }}
    >
      <TextField label="Name of the Wi-Fi" name="name" placeholder="Guests" maxLength={32} required autoFocus />
      <CodeField label="VLAN" name="vlan" type="number" min={1} max={4094} step={1} placeholder="20" required />
      {sites.length > 1 ? (
        <SelectField label="Site" name="site" hint="The same VLAN can be another Wi-Fi elsewhere.">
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

function RemoveName({ of: { site, vlan, name }, close }: { of: WifiName; close: () => void }) {
  const remove = useChange((api, siteId: string, vlan: number, name: string) => api.removeWifiName(siteId, vlan, name));
  const done = useDone();
  return (
    <Form
      action="Remove the name"
      busyAction="Removing it…"
      danger
      onCancel={close}
      submit={async () => {
        await remove(site.id, vlan, name);
        done(`Removed ${visible(name)}.`);
        close();
      }}
    >
      <p>The pages of devices in VLAN {vlan} don't have this name any more. Nothing else changes.</p>
    </Form>
  );
}
