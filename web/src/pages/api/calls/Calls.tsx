import { useEffect, useId, useRef, useState } from "react";
import { Part } from "../../../parts/Section";
import { useChoices } from "../../../parts/useChoices";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { Loaded } from "../../settings/parts";
import { callsQuery, useProgramsApi } from "../data/source";
import type { KeyKind, ProgramCall } from "../data/types";
import { CallForm } from "./CallForm";
import "./calls.css";

/** In the address once somebody has closed all of them. */
const none = "none";

/** Every call that a program can make. One of them is open at a time, the first one to begin with, and the address says which. */
export function Calls({ keys }: { /** Those that were just made here. */ keys: Record<KeyKind, string | undefined> }) {
  const api = useProgramsApi();
  const [{ call: chosen }, choose] = useChoices("call");
  return (
    <Part title="Calls" intro={<a href={api.file}>OpenAPI file</a>}>
      <Loaded query={callsQuery(api)} what="the calls">
        {(calls) => {
          const open = chosen || calls[0]?.id;
          return (
            <ul className="apicalls">
              {calls.map((call) => (
                <Call key={call.id} call={call} open={call.id === open} linked={call.id === chosen} toggle={() => choose("call", call.id === open ? none : call.id)} secret={keys[call.key]} />
              ))}
            </ul>
          );
        }}
      </Loaded>
    </Part>
  );
}

function Call({ call, open, linked, toggle, secret }: { call: ProgramCall; open: boolean; linked: boolean; toggle(): void; secret?: string }) {
  const id = useId();
  const self = useRef<HTMLLIElement>(null);
  // What's open from the start can be filled in right away. Otherwise, the focus stays where somebody has pressed.
  const [ready, setReady] = useState(open);
  const linkedTo = useRef(linked);
  useEffect(() => {
    if (linkedTo.current) self.current?.scrollIntoView?.({ block: "start" }); // whoever has a link to it wants to see it
  }, []);
  return (
    <li ref={self}>
      <h3>
        <button
          className="apicall"
          type="button"
          aria-expanded={open}
          aria-controls={open ? id : undefined}
          onClick={() => {
            setReady(false);
            toggle();
          }}
        >
          <span className="apicall__method">{visible(call.method)}</span>{" "}
          <span className="apicall__path">
            <Untrusted text={call.path} />
          </span>{" "}
          <span className="apicall__about">
            <Untrusted text={call.about} />
          </span>
          <span className="apicall__sign" aria-hidden="true">
            {open ? "−" : "+"}
          </span>
        </button>
      </h3>
      {open && (
        <div className="panel" id={id} role="group" aria-label={visible(call.about)}>
          <CallForm call={call} secret={secret} ready={ready} />
        </div>
      )}
    </li>
  );
}
