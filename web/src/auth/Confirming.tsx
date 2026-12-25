import { Code, ConnectError } from "@connectrpc/connect";
import { useEffect, useRef, useState } from "react";
import type { Question } from "../api/confirming";
import { Dialog } from "../parts/Dialog";
import { TextField } from "../parts/fields";
import { Form } from "../parts/Form";
import { useServices } from "../services";
import { Untrusted } from "../text/Untrusted";
import { placeOf } from "./auth";
import { useSession } from "./SessionGate";
import { Away } from "./Away";
import { backFrom } from "./trips";
import "./confirming.css";

interface Asked extends Question {
  answer(confirmed: boolean): void;
}

/**
 * Asks whether it's still the same person, over whatever page they're on. It's a dialog, and not a panel
 * like other forms, because the question comes from the server in the middle of something else.
 */
export function Confirming() {
  const { onQuestion } = useServices();
  const [asked, setAsked] = useState<Asked>();
  // Several calls at once are one question.
  const pending = useRef<{ answer(confirmed: boolean): void; whether: Promise<boolean> }>(undefined);
  useEffect(() => {
    let later: ReturnType<typeof setTimeout> | undefined;
    const stop = onQuestion((question) => {
      if (!pending.current) {
        const { promise: whether, resolve } = Promise.withResolvers<boolean>();
        const opener = document.activeElement;
        const answer = (confirmed: boolean) => {
          resolve(confirmed);
          pending.current = undefined;
          setAsked(undefined);
          // The button that was pressed couldn't take the focus back while its form was busy.
          later = setTimeout(() => document.activeElement === document.body && opener instanceof HTMLElement && opener.focus(), 50);
        };
        pending.current = { answer, whether };
        setAsked({ ...question, answer });
      }
      return pending.current.whether;
    });
    return () => {
      stop();
      pending.current?.answer(false); // they're signed out
      clearTimeout(later);
    };
  }, [onQuestion]);
  return asked && <Ask asked={asked} />;
}

function Ask({ asked: { why, with: how, act, then, answer } }: { asked: Asked }) {
  const what = useRef<HTMLDivElement>(null);
  // An open dialog gives the focus to its first button, which is the one that closes it.
  useEffect(() => what.current?.querySelector<HTMLElement>("input:not([hidden]), button")?.focus(), []);
  return (
    <Dialog title="Is it still you?" cancel="Cancel" onClose={() => answer(false)}>
      <p className="confirming">
        <Untrusted text={why} />
      </p>
      <div ref={what} className="confirming__how">
        {how !== "provider" ? <WithPassword act={act} directory={how === "directory"} onDone={() => answer(true)} /> : <AtProvider then={then} onEnd={answer} />}
      </div>
    </Dialog>
  );
}

function WithPassword({ act, directory, onDone }: { act: string; directory: boolean; onDone(): void }) {
  const { auth } = useServices();
  const { session: { username, link }, directories } = useSession();
  const place = directory && link ? placeOf(link.issuer, directories) : undefined;
  return (
    <Form
      action={act}
      busyAction="Checking…"
      submit={async (field) => {
        await auth.confirm(field("password"));
        onDone();
      }}
      explain={(err) => {
        const { code } = ConnectError.from(err);
        if (code === Code.PermissionDenied) return { message: place ? `That isn't your password in ${place}, or it can't sign you in right now.` : "That isn't your password.", field: "password", empty: true };
        if (code === Code.ResourceExhausted) return { message: "There were too many tries. Wait a minute, and try again.", field: "password" };
        return undefined;
      }}
    >
      {/* Password managers want to know whose it is. */}
      <input type="text" name="username" autoComplete="username" value={username} readOnly hidden />
      <TextField label={place ? `Your password in ${place}` : "Your password"} name="password" type="password" autoComplete="current-password" hint="You won't be asked again for 10 minutes." required />
    </Form>
  );
}

/** For somebody without a password here. They sign in at the provider once more, in a window of its own. */
function AtProvider({ then, onEnd }: { then: string; onEnd(confirmed: boolean): void }) {
  const { auth } = useServices();
  const { provider = "your provider", refresh } = useSession();
  return (
    <Away
      provider={provider}
      then={then}
      begin={(id) => auth.startConfirm(backFrom(id))}
      onTrip={(trip, ours) => {
        // Whoever has confirmed it in one window has done so in all of them.
        if (trip.result === "confirmed") {
          onEnd(true);
          return true;
        }
        if (ours && (trip.result === "signed_out" || trip.result === "fewer_rights" || trip.result === "no_group")) void refresh();
        return false;
      }}
      stuck={{
        not_fresh: (
          <>
            <p>There are two ways out:</p>
            <ul>
              <li>
                Whoever looks after <Untrusted text={provider} /> changes its settings. It has to ask again when it's told to, and to put <span className="mono">auth_time</span> into its ID tokens. The server's log says which of the two is missing.
              </li>
              <li>
                The owner of this installation gives you a password, under Settings, People.
              </li>
            </ul>
          </>
        ),
      }}
    />
  );
}
