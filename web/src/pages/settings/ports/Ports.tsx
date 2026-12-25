import { Link } from "react-router";
import { LinesField, SelectField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Entries, Entry, Section, useDone } from "../../../parts/Section";
import type { Fields } from "../../../parts/useSubmit";
import { visible } from "../../../text/untrusted";
import { partQuery, useChange, useSettingsApi } from "../data/source";
import type { CommonPorts, Ports as PortLists } from "../data/types";
import { Loaded } from "../parts";
import { readPorts, writePorts } from "./list";

/** Which open ports are nothing special. */
export function Ports() {
  return (
    <Section
      title="Common ports"
      intro={
        <>
          Open ports that are nothing special. The <Link to="/monitor/alerts">alert about uncommon ports</Link> goes off for any other one.
        </>
      }
      add={{ name: "Add a list for a site", panel: (close) => <AddList close={close} /> }}
    >
      <Loaded query={partQuery(useSettingsApi(), "network")} what="the common ports">
        {({ commonPorts }) => (
          <Entries>
            {commonPorts.map((list) => (
              <ListEntry key={list.site?.id ?? ""} list={list} others={commonPorts.length > 1} />
            ))}
          </Entries>
        )}
      </Loaded>
    </Section>
  );
}

function ListEntry({ list, others }: { list: CommonPorts; others: boolean }) {
  const { site, tcp, udp, builtIn } = list;
  return (
    <Entry
      name={site?.name ?? (others ? "Every other site" : "Every site")}
      actions={[
        { name: "Edit", panel: (close) => <EditList list={list} close={close} /> },
        ...(site || !builtIn ? [{ name: site ? "Delete" : "Reset", panel: (close: () => void) => <DropList list={list} close={close} /> }] : []),
      ]}
    >
      <PortLine kind="TCP" ports={tcp} />
      <PortLine kind="UDP" ports={udp} />
      {builtIn && <p className="entry__aside">The list that Panoptes comes with</p>}
    </Entry>
  );
}

function PortLine({ kind, ports }: { kind: string; ports: number[] }) {
  return (
    <p>
      <span className="entry__aside">{kind}</span> {writePorts(ports) || "none"}
    </p>
  );
}

function PortFields({ ports }: { ports: PortLists }) {
  return (
    <>
      <LinesField label="TCP" name="tcp" defaultValue={writePorts(ports.tcp)} hint="Commas or spaces go between them. 8000-8100 is a range." autoFocus />
      <LinesField label="UDP" name="udp" defaultValue={writePorts(ports.udp)} />
    </>
  );
}

const read = (field: Fields): PortLists => ({ tcp: readPorts(field("tcp"), "tcp"), udp: readPorts(field("udp"), "udp") });

function AddList({ close }: { close: () => void }) {
  const set = useChange((api, siteId: string, ports: PortLists) => api.setCommonPorts(siteId, ports));
  const done = useDone();
  return (
    <Loaded query={partQuery(useSettingsApi(), "network")} what="the sites">
      {({ sites, commonPorts }) => {
        const free = sites.filter(({ id }) => !commonPorts.some((list) => list.site?.id === id));
        const start = commonPorts.find((list) => !list.site) ?? { tcp: [], udp: [] };
        if (free.length === 0) return <p>{sites.length > 0 ? "Every site has a list of its own already." : "There's no site yet."}</p>;
        return (
          <Form
            action="Add the list"
            busyAction="Adding it…"
            onCancel={close}
            submit={async (field) => {
              await set(field("site"), read(field));
              done(`Added a list for ${free.find(({ id }) => id === field("site"))?.name}.`);
              close();
            }}
          >
            <SelectField label="Site" name="site" hint="It starts with the ports that are common everywhere.">
              {free.map(({ id, name }) => (
                <option key={id} value={id}>
                  {visible(name)}
                </option>
              ))}
            </SelectField>
            <PortFields ports={start} />
          </Form>
        );
      }}
    </Loaded>
  );
}

function EditList({ list, close }: { list: CommonPorts; close: () => void }) {
  const set = useChange((api, siteId: string | undefined, ports: PortLists) => api.setCommonPorts(siteId, ports));
  const done = useDone();
  return (
    <Form
      action="Save the list"
      busyAction="Saving it…"
      onCancel={close}
      submit={async (field) => {
        await set(list.site?.id, read(field));
        done("Saved. It counts from the next look at a device on.");
        close();
      }}
    >
      <PortFields ports={list} />
    </Form>
  );
}

/** Deletes a site's list, or puts the one for every site back. */
function DropList({ list: { site }, close }: { list: CommonPorts; close: () => void }) {
  const reset = useChange((api, siteId: string | undefined) => api.resetCommonPorts(siteId));
  const done = useDone();
  return (
    <Form
      action={site ? "Delete the list" : "Reset the list"}
      busyAction={site ? "Deleting it…" : "Resetting it…"}
      danger
      onCancel={close}
      submit={async () => {
        await reset(site?.id);
        done(site ? `${site.name} goes by the list for every site again.` : "The list is the one that Panoptes comes with again.");
        close();
      }}
    >
      <p>{site ? "The site goes by the list for every site then." : "What was added to it or taken out is lost."}</p>
    </Form>
  );
}
