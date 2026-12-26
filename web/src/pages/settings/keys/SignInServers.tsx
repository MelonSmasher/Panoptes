import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { Link, useMatch } from "react-router";
import { useSignIns, type Server } from "../../../api/networkSignIns";
import { useSession } from "../../../auth/SessionGate";
import { CopyText } from "../../../parts/CopyText";
import { TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Entries, Entry, Section, useDone } from "../../../parts/Section";
import { ErrorNotice, Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import "../eyes/eyes.css";
import { installCommand, signInZip } from "./signInScripts";
import { Ago, At } from "../../search/parts/Ago";

const queryKey = ["network-signins", "servers"];

export function SignInServers() {
  return useMatch("/settings/sign-in-servers/setup") ? <Setup /> : <Servers />;
}

/** What to do on the Windows server. The last step is about the key. */
function Steps({ Heading, children }: { Heading: "h2" | "h3"; children: ReactNode }) {
  const { version } = useSession().session;
  const zip = signInZip(version?.name);
  return (
    <ol className="addeye__steps">
      <li>
        <Heading>Download the scripts on the NPS server</Heading>
        <div>
          <a className="button" href={`/api/v1/setup/${zip}`} download={zip}>Download</a>
        </div>
      </li>
      <li>
        <Heading>Run this there as an administrator, in the folder with the download</Heading>
        <CopyText label="The command that installs the scripts" text={installCommand(zip)} />
      </li>
      {children}
    </ol>
  );
}

function Setup() {
  return (
    <Section title="Update the scripts">
      <div className="addeye">
        <p><Link to="/settings/sign-in-servers">Network sign-ins</Link></p>
        <Steps Heading="h2">
          <li><h2>Press Enter when it asks for the key, to keep the one it has</h2></li>
        </Steps>
      </div>
    </Section>
  );
}

/** From a new key to a server that reports, in one place. It's the only time that anybody gets to see the key. */
function Created({ id, name, secret, close }: { id: string; name: string; secret: string; close(): void }) {
  const api = useSignIns();
  const done = useDone();
  const { data } = useQuery({ queryKey, queryFn: ({ signal }) => api.servers(signal), refetchInterval: 5000 });
  const here = data?.some((s) => s.id === id && s.heard);
  return (
    <div className="addeye">
      <h2>Set up <Untrusted text={name} /></h2>
      <Steps Heading="h3">
        <li>
          <h3>Paste the key</h3>
          <p className="addeye__aside">It isn't shown again.</p>
          <CopyText label="The key" text={secret} />
        </li>
      </Steps>
      <section className={here ? "arrival arrival--here" : "arrival"} aria-label="Whether it has worked">
        <span className="arrival__mark" aria-hidden="true" />
        <div className="arrival__words" role="status">
          {here ? <p><strong><Untrusted text={name} /> has reported.</strong></p> : <p>Waiting for <Untrusted text={name} /> to report…</p>}
        </div>
      </section>
      <div>
        <button className="button" type="button" onClick={() => { done(`Created the key for ${name}.`); close(); }}>
          {here ? "Done" : "I've copied the key"}
        </button>
      </div>
    </div>
  );
}

function Servers() {
  const api = useSignIns();
  const { data, error, refetch } = useQuery({ queryKey, queryFn: ({ signal }) => api.servers(signal), refetchInterval: 60000 });
  return (
    <Section title="Network sign-ins" intro={<>Your NPS servers can tell who signed in to the network on which device.{!!data?.length && <> <Link to="/settings/sign-in-servers/setup">Update the scripts</Link></>}</>}
      add={{ name: "Add a server", panel: (close) => <Add close={close} /> }}>
      {error ? <ErrorNotice error={error} onRetry={() => void refetch()} /> : !data ? <p role="status">Loading servers…</p> : !data.length ? (
        <Notice title="No sign-in servers yet"><p>See who last signed in on each device's page. You have to be an administrator on the Windows server with NPS.</p></Notice>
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
  const [created, setCreated] = useState<{ id: string; name: string; secret: string }>();
  if (created) return <Created {...created} close={close} />;
  return (
    <Form action="Create the key" busyAction="Creating it…" onCancel={close} submit={async (field) => {
      const name = field("name").trim();
      setCreated({ name, ...await api.add(name) });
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
