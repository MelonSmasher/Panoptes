import { useParams } from "react-router";
import { SelectField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Entries, Entry, Part, Section, useDone } from "../../../parts/Section";
import { counted, list } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { Pivot } from "../../search/parts/Pivot";
import { partQuery, useChange, useSettingsApi } from "../data/source";
import type { Named, Network, Site, SiteSettings } from "../data/types";
import { Loaded } from "../parts";

/** The places, and the address spaces that they're in. */
export function Sites() {
  const adding = useParams()["*"] === "add";
  return (
    <Section
      title="Sites"
      intro="A site is a place, such as home, an office or a branch. Every device belongs to the one it was found at."
      add={{ name: "Add a site", panel: (close) => <AddSite close={close} /> }}
      adding={adding}
    >
      <Loaded query={partQuery(useSettingsApi(), "network")} what="the sites">
        {(network) => (
          <>
            {network.sites.length > 0 ? (
              <Entries>
                {network.sites.map((site) => (
                  <SiteEntry key={site.id} site={site} network={network} />
                ))}
              </Entries>
            ) : (
              <Notice title="No sites yet">
                <p>Add one for each place that has networks of its own. Most installations start with one.</p>
              </Notice>
            )}
            <Part
              title="Address spaces"
              intro="In an address space, each IP address stands for one host. Sites that can reach each other's networks share one. Sites that reuse the same addresses each need their own."
              add={{ name: "Add an address space", panel: (close) => <AddSpace close={close} /> }}
            >
              {network.spaces.length > 0 && (
                <Entries>
                  {network.spaces.map((space) => (
                    <SpaceEntry key={space.id} space={space} network={network} />
                  ))}
                </Entries>
              )}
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
export function SiteFields({ site, spaces }: { site?: Site; spaces: Named[] }) {
  return (
    <>
      <TextField label="Name" name="name" placeholder="Office" defaultValue={site?.name} maxLength={100} required autoFocus />
      {spaces.length > 0 && (
        <SelectField
          label="Address space"
          name="space"
          defaultValue={site?.space.id ?? ""}
          hint={
            site
              ? "Only counts for ranges and eyes that you add from now on."
              : "Pick one that's there if the new site can reach its networks. Otherwise the same address could be two hosts."
          }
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
  const update = useChange((api, id: string, settings: SiteSettings) => api.updateSite(id, settings));
  const done = useDone();
  return (
    <Form
      action="Save the site"
      busyAction="Saving it…"
      onCancel={close}
      submit={async (field) => {
        const { name } = await update(site.id, { name: field("name").trim(), spaceId: field("space") });
        done(`Saved ${name}.`);
        close();
      }}
    >
      <SiteFields site={site} spaces={network.spaces} />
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
        Devices found at <Untrusted text={site.name} /> stay, without a site. It can only go once it has no eyes and no ranges. The Wi-Fi names of its VLANs go with it.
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

function RenameSpace({ space, close }: { space: Named; close: () => void }) {
  const update = useChange((api, id: string, name: string) => api.updateSpace(id, name));
  const done = useDone();
  return (
    <Form
      action="Rename it"
      busyAction="Renaming it…"
      onCancel={close}
      submit={async (field) => {
        const { name } = await update(space.id, field("name").trim());
        done(`${space.name} is now called ${name}.`);
        close();
      }}
    >
      <TextField label="Name" name="name" defaultValue={space.name} maxLength={100} required autoFocus />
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
      <p>That only works as long as no site uses it, and nothing has ever been found in it.</p>
    </Form>
  );
}
