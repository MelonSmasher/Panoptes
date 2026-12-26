import { useParams } from "react-router";
import { SelectField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { useKeptOptions } from "../../../parts/Kept";
import { Entries, Entry, Part, Section, useDone } from "../../../parts/Section";
import { counted, list } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { Pivot } from "../../search/parts/Pivot";
import { partQuery, useChange, useSettingsApi } from "../data/source";
import type { Named, Network, Site, SiteSettings } from "../data/types";
import { Loaded } from "../parts";
import { useOpened } from "../../../parts/useOpened";

/** The places, and the address spaces that they're in. */
export function Sites() {
  const adding = useParams()["*"] === "add";
  return (
    <Section
      title="Sites"
      intro="A site is a place with networks of its own, such as home or an office."
      add={{ name: "Add a site", panel: (close) => <AddSite close={close} /> }}
      adding={adding}
    >
      <Loaded query={partQuery(useSettingsApi(), "network")} what="the sites">
        {(network) => (
          <>
            <Entries
              empty={
                <Notice title="No sites yet" />
              }
            >
              {network.sites.map((site) => (
                <SiteEntry key={site.id} site={site} network={network} />
              ))}
            </Entries>
            <Part
              title="Address spaces"
              intro="For sites that use the same addresses for different devices."
              add={{ name: "Add an address space", panel: (close) => <AddSpace close={close} /> }}
            >
              <Entries>
                {network.spaces.map((space) => (
                  <SpaceEntry key={space.id} space={space} network={network} />
                ))}
              </Entries>
            </Part>
          </>
        )}
      </Loaded>
    </Section>
  );
}

function SiteEntry({ site, network }: { site: Site; network: Network }) {
  const ranges = network.ranges.filter((r) => r.site.id === site.id).length;
  return (
    <Entry
      name={site.name}
      title={<Pivot filter="site" value={site.name} />}
      actions={[
        { name: "Edit", panel: (close) => <EditSite site={site} network={network} close={close} /> },
        { name: "Delete", panel: (close) => <DeleteSite site={site} close={close} /> },
      ]}
    >
      <p>
        {ranges === 0 ? "Nothing is scanned there yet" : `${counted(ranges, "range")}`}, in the address space{" "}
        <Pivot filter="aspace" value={site.space.name} />
      </p>
    </Entry>
  );
}

/** What a site consists of. The first one doesn't need to know about address spaces. */
export function SiteFields({ site, spaces: current }: { site?: Site; spaces: Named[] }) {
  const spaces = useKeptOptions(current, site && [site.space]);
  return (
    <>
      <TextField label="Name" name="name" placeholder="Office" defaultValue={site?.name} maxLength={100} required autoFocus />
      {spaces.length > 0 && (
        <SelectField
          label="Address space"
          name="space"
          defaultValue={site?.space.id ?? ""}
        >
          <option value="">{site ? "A new one, with the site's name" : "Its own, with the site's name"}</option>
          {spaces.map((space) => (
            <option key={space.id} value={space.id}>
              {visible(space.name)}
            </option>
          ))}
        </SelectField>
      )}
    </>
  );
}

function AddSite({ close }: { close: () => void }) {
  const create = useChange((api, site: SiteSettings) => api.createSite(site));
  const done = useDone();
  return (
    <Loaded query={partQuery(useSettingsApi(), "network")} what="the address spaces">
      {({ spaces }) => (
        <Form
          action="Add the site"
          busyAction="Adding it…"
          onCancel={close}
          submit={async (field) => {
            const { id, name } = await create({ name: field("name").trim(), spaceId: field("space") });
            done(`Added ${name}.`, { name: "Add an eye there", to: `/settings/eyes/add?site=${encodeURIComponent(id)}` });
            close();
          }}
        >
          <SiteFields spaces={spaces} />
        </Form>
      )}
    </Loaded>
  );
}

function EditSite({ site, network, close }: { site: Site; network: Network; close: () => void }) {
  const update = useChange((api, id: string, settings: SiteSettings, revision?: string) => api.updateSite(id, settings, revision));
  const api = useSettingsApi();
  const done = useDone();
  const opened = useOpened(site, async () => (await api.network()).sites.find(({ id }) => id === site.id), (now) => [{ label: "Name", value: now.name }, { label: "Address space", value: now.space.name }]);
  return (
    <Form
      action="Save the site"
      busyAction="Saving it…"
      onCancel={close}
      opened={opened}
      submit={async (field) => {
        const { name } = await update(site.id, { name: field("name").trim(), spaceId: field("space") }, opened.revision());
        done(`Saved ${name}.`);
        close();
      }}
    >
      <SiteFields site={opened.first} spaces={network.spaces} />
    </Form>
  );
}

function DeleteSite({ site, close }: { site: Site; close: () => void }) {
  const remove = useChange((api, id: string) => api.deleteSite(id));
  const done = useDone();
  return (
    <Form
      action="Delete the site"
      busyAction="Deleting it…"
      danger
      onCancel={close}
      submit={async () => {
        await remove(site.id);
        done(`Deleted ${site.name}.`);
        close();
      }}
    >
      <p>
        Devices found at <Untrusted text={site.name} /> stay, without a site, and the Wi-Fi names of its VLANs are deleted.
      </p>
    </Form>
  );
}

function SpaceEntry({ space, network }: { space: Named; network: Network }) {
  const sites = network.sites.filter((s) => s.space.id === space.id).map((s) => s.name);
  const ranges = network.ranges.filter((r) => r.space.id === space.id).length;
  return (
    <Entry
      name={space.name}
      title={<Pivot filter="aspace" value={space.name} />}
      actions={[
        { name: "Rename", panel: (close) => <RenameSpace space={space} close={close} /> },
        { name: "Delete", panel: (close) => <DeleteSpace space={space} close={close} /> },
      ]}
    >
      <p>
        {sites.length > 0 ? (
          <>
            For <Untrusted text={list(sites)} />
          </>
        ) : ranges > 0 ? (
          `For ${counted(ranges, "range")}, and no whole site`
        ) : (
          "Nothing is in it"
        )}
      </p>
    </Entry>
  );
}

function AddSpace({ close }: { close: () => void }) {
  const create = useChange((api, name: string) => api.createSpace(name));
  const done = useDone();
  return (
    <Form
      action="Add the address space"
      busyAction="Adding it…"
      onCancel={close}
      submit={async (field) => {
        const { name } = await create(field("name").trim());
        done(`Added ${name}.`);
        close();
      }}
    >
      <TextField label="Name" name="name" placeholder="guest" maxLength={100} required autoFocus />
    </Form>
  );
}

function RenameSpace({ space, close }: { space: Network["spaces"][number]; close: () => void }) {
  const update = useChange((api, id: string, name: string, revision?: string) => api.updateSpace(id, name, revision));
  const api = useSettingsApi();
  const done = useDone();
  const opened = useOpened(space, async () => (await api.network()).spaces.find(({ id }) => id === space.id), (now) => [{ label: "Name", value: now.name }]);
  return (
    <Form
      action="Rename it"
      busyAction="Renaming it…"
      onCancel={close}
      opened={opened}
      submit={async (field) => {
        const { name } = await update(space.id, field("name").trim(), opened.revision());
        done(`${space.name} is now called ${name}.`);
        close();
      }}
    >
      <TextField label="Name" name="name" defaultValue={opened.first.name} maxLength={100} required autoFocus />
    </Form>
  );
}

function DeleteSpace({ space, close }: { space: Named; close: () => void }) {
  const remove = useChange((api, id: string) => api.deleteSpace(id));
  const done = useDone();
  return (
    <Form
      action="Delete the address space"
      busyAction="Deleting it…"
      danger
      onCancel={close}
      submit={async () => {
        await remove(space.id);
        done(`Deleted ${space.name}.`);
        close();
      }}
    >
      <p>That only works if no site uses it and nothing was ever found in it.</p>
    </Form>
  );
}
