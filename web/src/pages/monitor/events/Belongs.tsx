import { useState } from "react";
import { explainFailure } from "../../../parts/useSubmit";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { belongs, useServerChange } from "../../settings/dhcp/allow";
import type { EventDetail } from "../data/types";

/** Says of a DHCP server that nobody knew that it belongs where it was heard, right from the event about it. */
export function Belongs({ detail: { server, eye, interface: iface } }: { detail: Extract<EventDetail, { kind: "rogue_dhcp" }> }) {
  const allow = useServerChange((api, name: string) => api.allowDhcpServer({ eye, interface: iface }, name));
  const [state, setState] = useState<"" | "busy" | "done">("");
  const [error, setError] = useState("");
  async function press() {
    setError("");
    setState("busy");
    try {
      await allow(server);
      setState("done");
    } catch (err) {
      setError(explainFailure(err).message);
      setState("");
    }
  }
  return (
    <>
      <span role="status">{state === "done" && "It belongs here now"}</span>
      {state !== "done" && (
        <button className="word" type="button" disabled={state === "busy"} onClick={() => void press()}>
          {belongs} <span className="visually-hidden">: {visible(server)}</span>
        </button>
      )}
      {error && (
        <span role="alert">
          <Untrusted text={error} />
        </span>
      )}
    </>
  );
}
