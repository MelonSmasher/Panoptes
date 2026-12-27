import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useLeases, type LeaseServer } from "../../../api/dhcpLeases";
import { useSession } from "../../../auth/SessionGate";
import { CopyText } from "../../../parts/CopyText";
import { SelectField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { KeptOptions } from "../../../parts/Kept";
import { RunsOn } from "../../../parts/RunsOn";
import { Entries, Entry, Part, useDone } from "../../../parts/Section";
import { counted, list } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { Ago } from "../../search/parts/Ago";
import { Pivot } from "../../search/parts/Pivot";
import { partQuery, useSettingsApi } from "../data/source";
import { SenderSteps } from "../keys/SenderSteps";
import { Loaded } from "../parts";

const queryKey = ["dhcp-leases"];

/** Why a lease wasn't used, after how many there are of them. */
const reasons: Record<string, string> = {
  visitors: "in networks for visitors",
  no_mac: "without a MAC address",
  bad_address: "without a usable IPv4 address",
  bad_end: "that end in an impossible year",
  twice: "for an address that was in the list already",
};

/** The DHCP servers that send their leases, which is how devices get names in networks that no eye listens to. */
export function LeaseServers() {
  const api = useLeases();
  const admin = useSession().session.role === "admin";
  return (
    <Part
      title="Names from leases"
      intro={<p>Windows DHCP servers can send device names from their leases every 15 minutes.</p>}
      add={admin ? { name: "Add a server that sends leases", panel: (close) => <Add close={close} /> } : undefined}
    >
      <Loaded query={{ queryKey: [...queryKey, "servers"], queryFn: ({ signal }) => api.servers(signal), refetchInterval: 60_000 }} what="the servers that send leases">
        {(servers) =>
          servers.length === 0 ? <p>No server sends its leases yet.</p> : (
            <>
              <Entries>
                {servers.map((server) => <Server key={server.id} server={server} admin={admin} />)}
              </Entries>
              {admin && (
                <details className="more">
                  <summary>Update the scripts</summary>
                  <div className="addeye">
                    <SenderSteps server="DHCP" Heading="h3">
                      <li><h3>Press Enter to keep the installed key</h3></li>
                    </SenderSteps>
                  </div>
                </details>
              )}
            </>
          )
        }
      </Loaded>
    </Part>
  );
}

function Server({ server, admin }: { server: LeaseServer; admin: boolean }) {
  const { name, space, heard, leases, known, refused, unread, addedBy } = server;
  const unused = Object.entries(refused).filter(([, n]) => n > 0);
  return (
    <Entry name={name} actions={admin ? [{ name: "Delete", panel: (close) => <Remove server={server} close={close} /> }] : []}>
      <RunsOn machine={server.machine} />
      {heard ? (
        <p>{counted(leases, "lease")}, {known.toLocaleString("en")} of them for devices that Panoptes knows</p>
      ) : (
        <p>Hasn't sent anything yet</p>
      )}
      {unread.length > 0 && (
        <p>
          The server couldn't read <Untrusted text={list(unread.slice(0, 5))} />
          {unread.length > 5 && ` and ${counted(unread.length - 5, "other network")}`}.
        </p>
      )}
      {unused.length > 0 && (
        <details className="more">
          <summary>{counted(unused.reduce((sum, [, n]) => sum + n, 0), "lease")} not used</summary>
          {unused.map(([why, n]) => <p key={why}>{n.toLocaleString("en")} {reasons[why] ?? visible(why)}</p>)}
        </details>
      )}
      <p className="entry__aside">
        {heard && <>Last heard <Ago date={heard} />, in </>}
        {!heard && "In "}
        the address space <Pivot filter="aspace" value={space.name} />
        {addedBy && <>, added by <Untrusted text={addedBy} /></>}
      </p>
    </Entry>
  );
}

function Add({ close }: { close(): void }) {
  const api = useLeases();
  const cache = useQueryClient();
  const settings = useSettingsApi();
  const [created, setCreated] = useState<{ name: string; secret: string }>();
  if (created) {
    return (
      <div className="addeye">
        <h2>Set up <Untrusted text={created.name} /></h2>
        <SenderSteps server="DHCP" Heading="h3">
          <li>
            <h3>Paste the key</h3>
            <p className="addeye__aside">It isn't shown again.</p>
            <CopyText label="The key" text={created.secret} />
          </li>
        </SenderSteps>
        <div><button className="button" type="button" onClick={close}>I've copied the key</button></div>
      </div>
    );
  }
  return (
    <Loaded query={partQuery(settings, "network")} what="the address spaces">
      {({ spaces }) => (
        <KeptOptions options={spaces}>
          {(spaces) =>
            spaces.length === 0 ? <p>There's no address space yet. Adding a site makes the first one.</p> : (
              <Form action="Create the key" busyAction="Creating it…" onCancel={close} submit={async (field) => {
                const name = field("name").trim();
                const secret = await api.add(name, spaces.find((s) => s.id === field("space")) ?? spaces[0]!);
                setCreated({ name, secret });
                void cache.invalidateQueries({ queryKey });
              }}>
                <TextField label="Server name" name="name" placeholder="DHCP East" maxLength={100} required autoFocus />
                {spaces.length > 1 && (
                  <SelectField label="Address space of its networks" name="space" defaultValue="" required>
                    <option value="" disabled>Choose one</option>
                    {spaces.map(({ id, name }) => <option key={id} value={id}>{visible(name)}</option>)}
                  </SelectField>
                )}
                <p>Whoever has the key can name devices for this server.</p>
              </Form>
            )
          }
        </KeptOptions>
      )}
    </Loaded>
  );
}

function Remove({ server, close }: { server: LeaseServer; close(): void }) {
  const api = useLeases();
  const cache = useQueryClient();
  const done = useDone();
  return (
    <Form action="Delete the server" busyAction="Deleting it…" danger onCancel={close} submit={async () => {
      await api.remove(server.id);
      done(`Deleted ${server.name}.`);
      close();
      await cache.invalidateQueries({ queryKey });
    }}>
      <p>Its key stops working and its leases are deleted.</p>
    </Form>
  );
}
