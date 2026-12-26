import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useMatch } from "react-router";
import { useSignIns, type Server } from "../../../api/networkSignIns";
import { CopyText } from "../../../parts/CopyText";
import { TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Entries, Entry, Section, useDone } from "../../../parts/Section";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { Secret } from "./parts";
import { Ago, At } from "../../search/parts/Ago";

const queryKey = ["network-signins", "servers"];

export function SignInServers() {
  return useMatch("/settings/sign-in-servers/setup") ? <Setup /> : <Servers />;
}

function Setup() {
  return (
    <Section title="Set up network sign-ins">
      <div className="stack">
        <p><Link to="/settings/sign-in-servers">Network sign-ins</Link></p>
        <p>Windows must trust the Panoptes certificate. If Panoptes uses its own certificate authority, ask your administrator to verify its public certificate and add it to the trusted roots for the local computer.</p>
        <ol className="stack">
          <li>Add each NPS server separately. Keep its key private.</li>
          <li>Copy the <code>tools/nps</code> folder from the Panoptes source folder to the NPS server. Put it where only administrators can change it. Open 64-bit Windows PowerShell 5.1 as an administrator in that folder and run this command.</li>
        </ol>
        <CopyText label="Install in Windows PowerShell" text={".\\Install-PanoptesSignIns.ps1"} />
        <p>When asked for the address, paste <strong>Where to send sign-ins</strong>. Then paste <strong>The key</strong>. PowerShell hides it as you type.</p>
        <p>The installer sends a test report. Check that Windows logs NPS sign-ins too. The task runs as SYSTEM and sends new sign-ins every minute.</p>
      </div>
    </Section>
  );
}

function Servers() {
  const api = useSignIns();
  const { data, error, refetch } = useQuery({ queryKey, queryFn: ({ signal }) => api.servers(signal), refetchInterval: 60000 });
  return (
    <Section title="Network sign-ins" intro={<>Your NPS servers can tell who signed in to the network on which device. <Link to="/settings/sign-in-servers/setup">How to set it up</Link></>}
      add={{ name: "Add a server", panel: (close) => <Add close={close} /> }}>
      {error ? <ErrorNotice error={error} onRetry={() => void refetch()} /> : !data ? <p role="status">Loading servers…</p> : !data.length ? (
        <Notice title="No sign-in servers yet"><p>See who last signed in on each device's page. You need an administrator on a Windows server that logs NPS sign-ins. Add the server here to get a key for the script in tools/nps.</p></Notice>
      ) : (
        <Entries>
          {data.map((s) => (
            <Entry key={s.id} name={s.name} actions={[
              ...s.revoked ? [] : [{ name: "Revoke key", panel: (close: () => void) => <Revoke server={s} close={close} /> }],
              { name: "Delete", panel: (close) => <Remove server={s} close={close} /> }]}>
              {s.revoked && <p>Key revoked. Past sign-ins are still available.</p>}
              {s.clockAhead && <p>The server clock was about an hour ahead <Ago date={s.clockAhead} />. Panoptes used the time the records arrived.</p>}
              {s.limited && <p>A limit was reached <Ago date={s.limited} />. Some records were skipped.</p>}
              {s.silent && <p><strong>Silent for over 10 minutes</strong></p>}
              <p>{s.heard ? <>Last heard <Ago date={s.heard} /></> : "No reports yet."}</p>
              {s.oldest && <p>The Windows log goes back to <At date={s.oldest} />.</p>}
              <p className="entry__aside">{s.stored.toLocaleString()} sign-ins{s.refused > 0n && <>, {s.refused.toLocaleString()} not taken</>}{s.addedBy && <>, added by <Untrusted text={s.addedBy} /></>}</p>
              <details className="more">
                <summary>Record counts</summary>
                <p>{s.received.toLocaleString()} received including retries, {s.stored.toLocaleString()} stored, {s.waiting.toLocaleString()} waiting for a device</p>
              </details>
              {s.refused > 0n && (
                <details className="more">
                  <summary>Why records aren't taken</summary>
                  <p>Panoptes leaves out visitors and addresses shared by different devices. It also skips unreadable records, unsupported ports, accounts it can't identify, records outside the time window and records over the storage limits.</p>
                </details>
              )}
              {s.gaps.length > 0 && <details className="more">
                <summary>Gaps in the log ({s.gaps.length})</summary>
                {s.gaps.map(({ since, until }, i) => <p key={i}>From <At date={since} /> to <At date={until} /></p>)}
              </details>}
            </Entry>
          ))}
        </Entries>
      )}
    </Section>
  );
}

function Add({ close }: { close(): void }) {
  const api = useSignIns();
  const cache = useQueryClient();
  const [created, setCreated] = useState<{ name: string; secret: string }>();
  if (created) return (
    <Secret {...created} exampleLabel="Where to send sign-ins" example={"https://" + window.location.host + "/api/v1/network-signins"} close={close} />
  );
  return (
    <Form action="Create the key" busyAction="Creating it…" onCancel={close} submit={async (field) => {
      const name = field("name").trim();
      setCreated({ name, secret: await api.add(name) });
      void cache.invalidateQueries({ queryKey });
    }}>
      <TextField label="Server name" name="name" placeholder="East" maxLength={100} required autoFocus />
      <p>Anyone with this key can add sign-ins. The key can't read your inventory.</p>
    </Form>
  );
}

function Remove({ server, close }: { server: Server; close(): void }) {
  const api = useSignIns();
  const cache = useQueryClient();
  const done = useDone();
  return (
    <Form action="Delete the server" busyAction="Deleting it…" danger onCancel={close} submit={async () => {
      await api.remove(server.id);
      done(`Deleted ${server.name} and its sign-ins.`);
      close();
      await cache.invalidateQueries({ queryKey: ["network-signins"] });
    }}>
      <p>Permanently delete <Untrusted text={server.name} /> and all its sign-ins and computer names? Its key will no longer work.</p>
      {server.devices > 0 && (
        <p>
          <strong>{server.devices === 1 ? "1 device has" : `${server.devices.toLocaleString("en")} devices have`} sign-ins from it.</strong> Whose {server.devices === 1 ? "it is, and who mainly uses it, is" : "they are, and who mainly uses them, is"} worked out anew from later sign-ins only. What somebody has said by hand stays.
        </p>
      )}
      <p>{server.revoked ? "Its key is revoked already. If you leave it like that, everything stays." : "If the server has only retired, revoke its key instead. That keeps everything."}</p>
    </Form>
  );
}

function Revoke({ server, close }: { server: Server; close(): void }) {
  const api = useSignIns();
  const cache = useQueryClient();
  return (
    <Form action="Revoke the key" busyAction="Revoking it…" danger onCancel={close} submit={async () => {
      await api.revoke(server.id);
      close();
      await cache.invalidateQueries({ queryKey: ["network-signins"] });
    }}>
      <p>Stop reports from <Untrusted text={server.name} />? You can still read its past sign-ins.</p>
    </Form>
  );
}
