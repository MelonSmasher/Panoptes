import { useState } from "react";
import { Link } from "react-router";
import { LinesField, SelectField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Entries, Entry, Section, useDone } from "../../../parts/Section";
import type { Fields } from "../../../parts/useSubmit";
import { visible } from "../../../text/untrusted";
import { partQuery, useChange, useSettingsApi } from "../data/source";
import type { CommonPorts, Network, Ports as PortLists } from "../data/types";
import { Loaded } from "../parts";
import { readPorts, writePorts } from "./list";
import { useOpened } from "../../../parts/useOpened";

/** Which open ports are nothing special. */
export function Ports() {
  return (
    <Section
      title="Common ports"
      intro={
        <>
          Any other open port sets off the <Link to="/monitor/alerts">alert about uncommon ports</Link>.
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
      <LinesField label="TCP" name="tcp" defaultValue={writePorts(ports.tcp)} hint="8000-8100 is a range." autoFocus />
      <LinesField label="UDP" name="udp" defaultValue={writePorts(ports.udp)} />
    </>
  );
}

const read = (field: Fields): PortLists => ({ tcp: readPorts(field("tcp"), "tcp"), udp: readPorts(field("udp"), "udp") });

const portsOf = ({ tcp, udp }: PortLists) => [{ label: "TCP", value: writePorts(tcp) || "None" }, { label: "UDP", value: writePorts(udp) || "None" }];

/** What a site without a list of its own has. */
const noList = { tcp: [], udp: [], revision: "none" };

function AddList({ close }: { close: () => void }) {
  return (
    <Loaded query={partQuery(useSettingsApi(), "network")} what="the sites">
      {(network) => <NewList network={network} close={close} />}
    </Loaded>
  );
}

function NewList({ network: { sites, commonPorts }, close }: { network: Network; close: () => void }) {
  const set = useChange((api, siteId: string, ports: PortLists, revision?: string) => api.setCommonPorts(siteId, ports, revision));
  const api = useSettingsApi();
  const done = useDone();
  // Those without a list when this was opened. Somebody else can add one for the same site, and that's no reason to take the site away.
  const [free] = useState(() => sites.filter(({ id }) => !commonPorts.some((list) => list.site?.id === id)));
  const [siteId, setSiteId] = useState(free[0]?.id ?? "");
  const [start] = useState(() => commonPorts.find((list) => !list.site) ?? noList);
  const opened = useOpened<PortLists & { revision?: string }>(noList, async () => (await api.network()).commonPorts.find(({ site }) => site?.id === siteId) ?? noList, portsOf, siteId);
  if (free.length === 0) return <p>{sites.length > 0 ? "Every site has a list of its own already." : "There's no site yet."}</p>;
  return (
    <Form
      action="Add the list"
      busyAction="Adding it…"
      onCancel={close}
      opened={opened}
      submit={async (field) => {
        await set(siteId, read(field), opened.revision());
        done(`Added a list for ${free.find(({ id }) => id === siteId)?.name}.`);
        close();
      }}
    >
      <SelectField label="Site" name="site" value={siteId} onChange={(event) => setSiteId(event.target.value)}>
        {free.map(({ id, name }) => (
          <option key={id} value={id}>
            {visible(name)}
          </option>
        ))}
      </SelectField>
      <PortFields ports={start} />
    </Form>
  );
}

function EditList({ list, close }: { list: CommonPorts; close: () => void }) {
  const set = useChange((api, siteId: string | undefined, ports: PortLists, revision?: string) => api.setCommonPorts(siteId, ports, revision));
  const api = useSettingsApi();
  const done = useDone();
  const opened = useOpened(list, async () => (await api.network()).commonPorts.find(({ site }) => site?.id === list.site?.id) ?? { ...list, ...noList }, portsOf);
  return (
    <Form
      action="Save the list"
      busyAction="Saving it…"
      onCancel={close}
      opened={opened}
      submit={async (field) => {
        await set(list.site?.id, read(field), opened.revision());
        done("Saved.");
        close();
      }}
    >
      <PortFields ports={opened.first} />
    </Form>
  );
}

/** Deletes a site's list, or puts the one for every site back. */
function DropList({ list, close }: { list: CommonPorts; close: () => void }) {
  // What goes is what somebody has seen. If somebody else has changed the list since, it stays.
  const [{ site, revision }] = useState(list);
  const reset = useChange((api, siteId: string | undefined, seen?: string) => api.resetCommonPorts(siteId, seen));
  const done = useDone();
  return (
    <Form
      action={site ? "Delete the list" : "Reset the list"}
      busyAction={site ? "Deleting it…" : "Resetting it…"}
      danger
      onCancel={close}
      submit={async () => {
        await reset(site?.id, revision);
        done(site ? `${site.name} goes by the list for every site again.` : "The list is the one that Panoptes comes with again.");
        close();
      }}
    >
      <p>{site ? "The site goes by the list for every site then." : "What was added to it or taken out is lost."}</p>
    </Form>
  );
}
