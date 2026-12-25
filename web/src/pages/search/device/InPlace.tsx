import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { describeError } from "../../../api/errors";
import { mayEdit } from "../../../auth/auth";
import { useSession } from "../../../auth/SessionGate";
import { dayWords } from "../../../parts/dates";
import { counted, list } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import { visible } from "../../../text/untrusted";
import { useSearchApi } from "../data/context";
import type { InPlace as Port, OwnPort, Scans, Transport } from "../data/types";
import { Pivot } from "../parts/Pivot";
import { protocolName } from "../parts/protocols";

const over = (transports: Transport[]) => list([...new Set(transports)].sort().map((t) => t.toUpperCase()));

/** A port as people say it, such as "DNS on port 53". */
const named = (port: number, protocol: string) => (protocol ? `${protocolName(protocol)} on port ${port}` : `Port ${port}`);

/**
 * The ports that may be answered by something in between, such as a router that redirects all DNS to itself. They aren't
 * among the services, so somebody who misses one has to find out here. Where only a person can know, a person can say it.
 */
export function InPlace({ id, scans: { inPlace, forNetworks, ownPorts } }: { id: string; scans: Scans }) {
  const api = useSearchApi();
  const queries = useQueryClient();
  const edits = mayEdit(useSession().session);
  const [done, setDone] = useState("");
  const status = useRef<HTMLParagraphElement>(null);
  const say = useMutation({
    mutationFn: async ({ port, transports, own }: { port: number; transports: Transport[]; own: boolean }) => {
      for (const transport of transports) await api.setOwnPort(id, transport, port, own);
    },
    onSuccess: (_, { port, own }) => setDone(own ? `Port ${port} isn't compared from the next scan on.` : `Port ${port} is compared again from the next scan on.`),
    onSettled: () => queries.invalidateQueries({ queryKey: ["scans", id] }),
  });
  // The button that had the focus is gone then.
  useEffect(() => {
    if (done) status.current?.focus();
  }, [done]);

  const isOwn = ({ port, transport }: Port) => ownPorts.some((o) => o.port === port && o.transport === transport);
  const open = inPlace.filter((p) => !isOwn(p));
  const everything = open.some((p) => p.port === 0);
  // TCP and UDP together, unless only one of them stays listed.
  const ports = [...Map.groupBy(open.filter((p) => p.port > 0), (p) => `${p.port} ${p.listed}`).values()];
  const own = [...Map.groupBy(ownPorts, (p) => p.port).values()];
  if (!everything && ports.length + own.length + forNetworks.length === 0 && !done) return null;
  return (
    <div className="inplace">
      {forNetworks.length > 0 && (
        <div>
          <p>
            <strong>Something may answer here in place of other devices.</strong> It can be this router, or something else on the way from the worker. Their ports aren't counted where an address that nobody has gave the same answer.
          </p>
          <ul className="inplace__networks">
            {forNetworks.map(({ network, transport, port, protocol, addresses }) => (
              <li key={`${network} ${transport} ${port}`}>
                <Pivot filter="net" value={network} />: <Untrusted text={port === 0 ? "every TCP port that says nothing" : `${named(port, protocol)}, over ${over([transport])}`} />, at {counted(addresses, "address", "addresses")}
              </li>
            ))}
          </ul>
        </div>
      )}
      {ports.map((same) => {
        const { port, protocol, since, listed } = same[0]!;
        const transports = same.map((p) => p.transport);
        const last = new Date(Math.max(...same.map((p) => p.last.getTime())));
        return (
          <div key={`${port} ${listed}`}>
            <p>
              <strong>
                <Untrusted text={named(port, protocol)} /> {listed ? `can't be checked since ${dayWords(since)}.` : "isn't counted."}
              </strong>{" "}
              An address in the same network that nobody has gave the same answer over {over(transports)}, last on {dayWords(last)}, so something in between may be answering, such as the router.{" "}
              {listed ? "It stays listed as it was before." : "Whether this device has it too can't be told from here."}
            </p>
            {edits && !listed && (
              <button className="button button--quiet" type="button" disabled={say.isPending} onClick={() => say.mutate({ port, transports: [...new Set(transports)], own: true })}>
                This device really has it
              </button>
            )}
          </div>
        );
      })}
      {everything && (
        <p>
          <strong>TCP ports that say nothing aren't counted, unless they were found before.</strong> At an address that nobody has, even a port that nobody uses took connections. A firewall in between may do that. So a new port that says nothing by itself can be missing here, such as a printer's port 9100.
        </p>
      )}
      {own.map((same) => (
        <Own key={same[0]!.port} same={same} busy={say.isPending} takeBack={edits ? () => say.mutate({ port: same[0]!.port, transports: same.map((p) => p.transport), own: false }) : undefined} />
      ))}
      {done && (
        <p ref={status} className="scans__aside" role="status" tabIndex={-1}>
          {done}
        </p>
      )}
      {say.error && (
        <p role="alert">
          That wasn't saved. {describeError(say.error).title}. {visible(describeError(say.error).detail)}
        </p>
      )}
    </div>
  );
}

function Own({ same, busy, takeBack }: { same: OwnPort[]; busy: boolean; takeBack?: () => void }) {
  const { port, by, at } = same[0]!;
  return (
    <div>
      <p>
        <Untrusted text={by.name || "Somebody"} /> said on {dayWords(at)} that this device really has port {port}, over {over(same.map((p) => p.transport))}. So it isn't compared.
      </p>
      {takeBack && (
        <button className="button button--quiet" type="button" disabled={busy} onClick={takeBack}>
          Take that back
        </button>
      )}
    </div>
  );
}
