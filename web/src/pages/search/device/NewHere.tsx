import { useEffect, useRef, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { describeError } from "../../../api/errors";
import { mayEdit } from "../../../auth/auth";
import { useSession } from "../../../auth/SessionGate";
import { whenWords } from "../../../parts/dates";
import { visible } from "../../../text/untrusted";
import type { Device } from "../data/types";
import { useSaving } from "./Edits";

/**
 * A device that nobody expected, until somebody says that it belongs here. It's red wherever somebody can come
 * from, so its own page can't be silent about it.
 */
export function NewHere({ device }: { device: Device }) {
  const edits = mayEdit(useSession().session);
  const known = useMutation(useSaving(device));
  const [said, setSaid] = useState(false);
  const status = useRef<HTMLParagraphElement>(null);
  const done = said && device.edits.known;
  // The button that had the focus is gone then.
  useEffect(() => {
    if (done) status.current?.focus();
  }, [done]);
  if (done) {
    return (
      <p ref={status} className="device__belongs" role="status" tabIndex={-1}>
        It belongs here now. You can take that back in the notes on it.
      </p>
    );
  }
  if (!device.isNew || device.edits.known || device.notOurs) return null;
  return (
    <div className="device__new bleed" role="group" aria-label="It's new">
      <p>
        <strong>New in 24 hours.</strong> It was first seen {whenWords(device.firstSeen)}, and nobody has said that it belongs here.
      </p>
      {edits && (
        <button className="button" type="button" disabled={known.isPending} onClick={() => known.mutate({ known: true }, { onSuccess: () => setSaid(true) })}>
          It belongs here
        </button>
      )}
      {known.error && (
        <p role="alert">
          That wasn't saved. {describeError(known.error).title}. {visible(describeError(known.error).detail)}
        </p>
      )}
    </div>
  );
}
