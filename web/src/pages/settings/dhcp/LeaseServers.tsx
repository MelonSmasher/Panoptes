import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useLeases, type LeaseServer } from "../../../api/dhcpLeases";
import { useSession } from "../../../auth/SessionGate";
import { SelectField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Entries, Entry, Part, useDone } from "../../../parts/Section";
import { counted, list } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { Ago } from "../../search/parts/Ago";
import { Pivot } from "../../search/parts/Pivot";
import { partQuery, useSettingsApi } from "../data/source";
import { Secret } from "../keys/parts";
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
      intro={<p>A DHCP server knows what each device calls itself. It can send that here, also for networks that no eye listens to. A script for Windows Server is in <code>tools/dhcp</code>.</p>}
      add={admin ? { name: "Add a server that sends leases", panel: (close) => <Add close={close} /> } : undefined}
    >
      <Loaded query={{ queryKey: [...queryKey, "servers"], queryFn: ({ signal }) => api.servers(signal), refetchInterval: 60_000 }} what="the servers that send leases">
        {(servers) =>
          servers.length === 0 ? <p>No server sends its leases yet.</p> : (
            <Entries>
              {servers.map((server) => <Server key={server.id} server={server} admin={admin} />)}
            </Entries>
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
      {heard ? (
        <p>{counted(leases, "lease")}, {known.toLocaleString("en")} of them for devices that Panoptes knows</p>
      ) : (
        <p>Hasn't sent anything yet</p>
      )}
      {unread.length > 0 && (
        <p>
          The server couldn't read <Untrusted text={list(unread.slice(0, 5))} />
          {unread.length > 5 && ` and ${counted(unread.length - 5, "other network")}`}. The previous leases stay.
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
  const [created, setCreated] = useState<{ name: string; secret: string }>();
  if (created) {
    return <Secret {...created} exampleLabel="Run this on the DHCP server, in Windows PowerShell. It asks for the key." example={`.\\Send-DhcpLeases.ps1 -Endpoint ${window.location.origin}/api/v1/dhcp-leases`} close={close} />;
  }
  return (
    <Loaded query={partQuery(useSettingsApi(), "network")} what="the address spaces">
      {({ spaces }) =>
        spaces.length === 0 ? <p>A server's addresses are in an address space, and there isn't one yet. Adding a site makes the first one.</p> : (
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
            <p>Whoever has the key can name devices for this server. The key can't read your inventory.</p>
          </Form>
        )
      }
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
      done(`Deleted ${server.name}. Within a minute, its leases go, and the names that only it gave move to the history.`);
      close();
      await cache.invalidateQueries({ queryKey });
    }}>
      <p>Its key stops working. Its leases go, and the names that only <Untrusted text={server.name} /> gave move to the history.</p>
    </Form>
  );
}
