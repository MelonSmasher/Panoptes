import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { describeError } from "../../../api/errors";
import { useSession } from "../../../auth/SessionGate";
import { dayWords } from "../../../parts/dates";
import { list } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import { visible } from "../../../text/untrusted";
import { useSearchApi } from "../data/context";
import type { Vnc as State, VncLook } from "../data/types";
import { Ago } from "../parts/Ago";

/** The biggest part of a screen that's looked at. */
const widest = 2560;
const highest = 1600;

/**
 * Pictures of the device's VNC screens. Somebody has to allow them, and has to know before that what that can do: a server
 * may end when a viewer leaves. So the warning is next to the button, and not behind it.
 */
export function Vnc({ id, vnc, pictured }: { id: string; vnc?: State; pictured?: ReadonlySet<number> }) {
  const api = useSearchApi();
  const queries = useQueryClient();
  const admin = useSession().session.role === "admin";
  const [done, setDone] = useState("");
  const status = useRef<HTMLParagraphElement>(null);
  const say = useMutation({
    mutationFn: (allowed: boolean) => api.allowVnc(id, allowed),
    onMutate: () => setDone(""),
    onSuccess: (_, allowed) =>
      setDone(
        allowed
          ? "Allowed."
          : "Stopped. The pictures are deleted.",
      ),
    onSettled: () => Promise.all(["scans", "device", "document"].map((key) => queries.invalidateQueries({ queryKey: [key] }))),
  });
  // The button that had the focus is another one then.
  useEffect(() => {
    if (done) status.current?.focus();
  }, [done]);
  if (!vnc || (vnc.unavailable && !vnc.allowed)) return null;

  const { allowed, by, at, ports, looks } = vnc;
  const gone = allowed && looks.some((l) => l.gone);
  return (
    <div className="inplace">
      {ports.length > 0 && !allowed && (
        <p>
          <strong>It shares its screen over VNC, on {ports.length === 1 ? "port" : "ports"} {list(ports.map(String))}.</strong> Panoptes can take one picture a day, and never tries a password.
        </p>
      )}
      {allowed && looks.length === 0 && (
        <p>
          <strong>The next scan takes a picture of its screen,</strong> and never tries a password.
        </p>
      )}
      {allowed && looks.map((l) => <Look key={`${l.space.id} ${l.port}`} look={l} hasPicture={pictured?.has(l.port) ?? false} />)}
      {admin && (!allowed || gone) && ports.length + looks.length > 0 && (
        <div>
          <p className="scans__aside" id="vnc-warning">
            Some VNC servers end when a viewer leaves, or disconnect whoever is watching.
          </p>
          <button className="button button--quiet" type="button" aria-describedby="vnc-warning" disabled={say.isPending} onClick={() => say.mutate(true)}>
            {gone ? "Allow pictures again" : "Allow pictures of its screen"}
          </button>
        </div>
      )}
      {allowed && (
        <div>
          <p className="scans__aside">
            {by && <Untrusted text={by.name || "Somebody"} />} allowed this{at && ` on ${dayWords(at)}`}.
          </p>
          {admin && (
            <button className="button button--quiet" type="button" disabled={say.isPending} onClick={() => say.mutate(false)}>
              Stop, and delete the pictures
            </button>
          )}
        </div>
      )}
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

function Look({ look: { port, outcome, reason, width, height, at, gone }, hasPicture }: { look: VncLook; hasPicture: boolean }) {
  if (gone) {
    return (
      <p>
        <strong>VNC on port {port} stopped answering after the last {outcome === "seen" ? "picture" : "look at it"}.</strong> That was <Ago date={at} />.
      </p>
    );
  }
  switch (outcome) {
    case "seen":
      return (
        <p>
          <strong>Anyone on this network can see the screen on port {port},</strong> because VNC asks for no password. The picture from <Ago date={at} /> is under Services.
          {(width > widest || height > highest) && " It only shows the upper left part of the screen."}
        </p>
      );
    case "password":
      return (
        <p>
          <strong>VNC on port {port} asks for a password,</strong> so there's no picture. It was asked <Ago date={at} />.
        </p>
      );
    case "turned_away":
      return (
        <p>
          <strong>VNC on port {port} let nobody in <Ago date={at} />.</strong>{" "}
          {reason && (
            <>
              It said: "<Untrusted text={reason} />".{" "}
            </>
          )}
          The next try is a day later.
        </p>
      );
    case "failed":
      return (
        <p>
          <strong>{hasPicture ? "No new picture" : "There's no picture"} of the screen on port {port}.</strong> The last try <Ago date={at} /> didn't work. The next one is a day later.
        </p>
      );
  }
}
