import type { ReactNode } from "react";
import { Link } from "react-router";
import { CopyText } from "../../../parts/CopyText";
import { called } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import type { GuardChange, Named, PortScan } from "../data/types";
import { allowCommand, isInterface } from "../eyes/commands";

/** Whether workers connect to the devices of a range, and if they don't, why, and what to do. */
export function PortScans({ scans: { state, worker, change } }: { scans: PortScan }): ReactNode {
  const name = worker && <Untrusted text={called(worker, "worker")} />;
  switch (state) {
    case "scanned":
      return <p className="entry__aside">{name ?? "A worker"} port-scans the devices there.</p>;
    case "off":
      return <p>The devices there aren't port-scanned, because somebody switched it off.</p>;
    case "excluded":
      return (
        <p>
          The devices there aren't port-scanned, because <Link to="/settings/exclusions">all of it is excluded</Link>.
        </p>
      );
    case "no_worker":
      return (
        // Not everybody wants one, so it's nothing that's wrong.
        <p>
          Nobody port-scans the devices there, because no worker is for this address space. <Link to="/settings/workers">Go to the workers</Link>
        </p>
      );
    case "no_worker_at_site":
      return (
        <p className="entry__alarm">
          Nobody port-scans the devices there, because every worker is only for other sites. <Link to="/settings/workers">Go to the workers</Link>
        </p>
      );
    case "waits_for_guard":
      return (
        <p className="entry__alarm">
          Nobody port-scans the devices there now, because {name ?? "the worker"} waits for the firewall guard on its host. <Link to="/settings/workers">Go to the workers</Link>
        </p>
      );
    case "worker_offline":
      return (
        <p className="entry__alarm">
          Nobody port-scans the devices there now, because {name ?? "the worker"} is offline. <Link to="/settings/workers">Go to the workers</Link>
        </p>
      );
    case "guarded":
    case "partly":
      return (
        <>
          <p className="entry__alarm">
            {state === "guarded" ? (
              <>{name ?? "The worker"} can't port-scan the devices there: </>
            ) : (
              <>{name ?? "The worker"} only port-scans the devices in a part of it: </>
            )}
            the firewall guard on {change?.host ? <Untrusted text={change.host} /> : "its host"} doesn't let it in{state === "partly" && " everywhere"}.
          </p>
          {change && <GuardSteps change={change} />}
        </>
      );
    case "unknown":
      return null; // the server is newer than this page
  }
}

/** Says so if the eye can't collect in a range, because the guard on its host doesn't know the interface. */
export function EyeGuard({ eye, change }: { eye: Named; change: GuardChange }) {
  return (
    <>
      <p className="entry__alarm">
        <Untrusted text={called(eye, "eye")} /> collects nothing there: the firewall guard on its host doesn't know <Untrusted text={change.interface} />.
      </p>
      <GuardSteps change={change} />
    </>
  );
}

/** What to run on the host. It takes root there: the server can't, or whoever takes it over could send a worker anywhere. */
function GuardSteps({ change: { kind, interface: name, network, canAllow, addresses } }: { change: GuardChange }) {
  const eyes = kind === "eye_vlan" || kind === "eye_management";
  if (eyes && !isInterface(name)) return null;
  return (
    <div className="ranges__guard">
      <p>Run this on that host:</p>
      <CopyText label="The command that lets it in" text={allowCommand(eyes ? { interface: name, canAllow } : { networks: [network], addresses, canAllow })} />
    </div>
  );
}
