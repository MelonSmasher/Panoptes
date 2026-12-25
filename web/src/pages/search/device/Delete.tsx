import { Code, ConnectError } from "@connectrpc/connect";
import { useState } from "react";
import { Untrusted } from "../../../text/Untrusted";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router";
import { useSession } from "../../../auth/SessionGate";
import { dayWords, whenWords } from "../../../parts/dates";
import { DeviceName } from "../../../parts/DeviceName";
import { Form } from "../../../parts/Form";
import { usePanels } from "../../../parts/Panels";
import { counted, list } from "../../../parts/words";
import { ErrorNotice } from "../../../shell/Notice";
import { useSearchApi } from "../data/context";
import type { Device, Deletion } from "../data/types";
import "./delete.css";

/** A way for administrators to delete the device for good, where somebody has turned that on. It's the last thing on its page, away from what people do every day. */
export function Delete({ device, onDeleted }: { device: Device; onDeleted(name: string, stays: boolean, journalFailed: boolean): void }) {
  const admin = useSession().session.role === "admin";
  const { buttons, panel } = usePanels([{ name: "Delete it for good", panel: (close) => <Question device={device} close={close} onDeleted={onDeleted} /> }]);
  if (!admin || !device.deletable) return null;
  return (
    <div className="delete">
      {buttons}
      {panel}
    </div>
  );
}

function Question({ device, close, onDeleted }: { device: Device; close(): void; onDeleted(name: string, stays: boolean, journalFailed: boolean): void }) {
  const [previous, setPrevious] = useState<Deletion>();
  const api = useSearchApi();
  const queries = useQueryClient();
  const { data, error, refetch } = useQuery({ queryKey: ["preview-deletion", device.id], queryFn: ({ signal }) => api.previewDeletion(device.id, signal), staleTime: Infinity, gcTime: 0, retry: false });
  if (error) return <ErrorNotice error={error} onRetry={() => void refetch()} />;
  if (!data) return <p role="status">Looking for everything that's known about it…</p>;
  if (data.inUse && !data.inSettings) return <p>Devices still count as plugged into this switch or one of its parts. Try again in a few minutes.</p>;
  if (data.inSettings) {
    return (
      <>
        <h2>It's in the settings</h2>
        <p>
          Eyes read this network device or one of its parts. <Link to="/settings/switches">Remove it in the settings</Link> first. Then it can be deleted here.
        </p>
      </>
    );
  }
  return (
    <>
      <h2>
        Delete <DeviceName text={data.name || "this device"} name /> for good?
      </h2>
      <Form
        action="Delete it for good"
        busyAction="Deleting it…"
        danger
        cancel="Keep it"
        onCancel={close}
        submit={async () => {
          const { staysDeleted, journalFailed } = await api.deleteDevice(device.id, data.parts, data.ownershipRevision).catch(async (err: unknown) => {
            if (ConnectError.from(err).code === Code.FailedPrecondition) {
              setPrevious(data);
              await refetch();
            }
            throw err;
          });
          onDeleted(data.name, staysDeleted, journalFailed);
          queries.removeQueries({ queryKey: ["device", device.id] });
          for (const key of ["search", "count", "hidden", "occupancy", "timeline"]) void queries.invalidateQueries({ queryKey: [key] });
        }}
      >
        {previous && previous.ownershipRevision !== data.ownershipRevision && <Changes before={previous} after={data} />}
        {data.hereLately && (
          <p>
            <strong>It was seen {whenWords(data.lastSeen)}.</strong>
          </p>
        )}
        <div className="delete__what">
          <section aria-labelledby="goes">
            <h3 id="goes">What goes</h3>
            <ul>
              <li>
                Its history since {dayWords(data.firstSeen)}
                {counts(data).length > 0 && `, with ${list(counts(data))}`}
              </li>
              <li>Its name, tags, notes, scan settings and picture decisions. Picture files go later.</li>
              <li>Who signed in with it on the network, with the names of their accounts, if servers report that</li>
              {data.parts.map((id, i) => (
                <li key={id}>Also <DeviceName text={data.partNames[i] || id} name /></li>
              ))}
            </ul>
          </section>
          <section aria-labelledby="stays">
            <h3 id="stays">What stays</h3>
            <ul>
              <li>Your backups and a record of deletion. {data.returns ? "A restore can bring it back to protect another device’s history." : "A restore needs this installation’s deletion record to remove it again."}</li>
              <li>Sent messages, and messages naming several devices for up to 90 days</li>
              <li>The log of changes, for 2 years. Other timelines can identify it until cleanup.</li>
              {data.mentions > 0 && <li>{counted(data.mentions, "conflict")} in the timelines of others, with the time and the address, and no longer with who it was</li>}
            </ul>
          </section>
        </div>
        <p>If it returns, it starts fresh. Current defaults may allow camera pictures you refused.</p>
        <p><strong>Nobody can undo this.</strong></p>
      </Form>
    </>
  );
}

const counts = ({ addresses, services, screenshots, events, alerts }: Deletion): string[] => [
  ...(addresses ? [counted(addresses, "address", "addresses")] : []),
  ...(services ? [counted(services, "service")] : []),
  ...(screenshots ? [counted(screenshots, "screenshot")] : []),
  ...(events ? [counted(events, "event")] : []),
  ...(alerts ? [counted(alerts, "alert")] : []),
];

function Changes({ before, after }: { before: Deletion; after: Deletion }) {
  function added(a: Deletion, b: Deletion) {
    return [
      ...a.parts.flatMap((id, i) => b.parts.includes(id) ? [] : [a.partNames[i] || id]),
      ...a.ownedAddresses.filter((address) => !b.ownedAddresses.includes(address)),
    ];
  }
  const more = added(after, before);
  const fewer = added(before, after);
  return (
    <div role="status">
      <strong>Check the updated list before deleting.</strong>
      {more.length > 0 && <p>Now included — <Untrusted text={list(more)} /></p>}
      {fewer.length > 0 && <p>No longer included — <Untrusted text={list(fewer)} /></p>}
      {!more.length && !fewer.length && <p>The same addresses are listed, but their ownership or history changed.</p>}
    </div>
  );
}
