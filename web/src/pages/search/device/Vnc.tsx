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
          ? "Allowed. The next scan takes a picture, if there's no password."
          : "Stopped. The pictures are deleted. A scan that's underway may still look, and that picture is thrown away.",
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
          <strong>It shares its screen over VNC, on {ports.length === 1 ? "port" : "ports"} {list(ports.map(String))}.</strong> If that takes no password, Panoptes can take a picture of it once a day. It never tries a password.
        </p>
      )}
      {allowed && looks.length === 0 && (
        <p>
          <strong>Nobody has looked at its VNC screen yet.</strong> The next scan does that, if there's no password.
        </p>
      )}
      {allowed && looks.map((l) => <Look key={`${l.space.id} ${l.port}`} look={l} hasPicture={pictured?.has(l.port) ?? false} />)}
      {admin && (!allowed || gone) && ports.length + looks.length > 0 && (
        <div>
          <p className="scans__aside" id="vnc-warning">
            A picture shows what's on the screen at that moment, and its text can be found in the search. Some VNC servers end when a viewer leaves, such as x11vnc without <code>-forever</code>, or disconnect whoever is watching. RealVNC and macOS haven't been tested, and may ask the person at the screen.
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
        <strong>VNC on port {port} stopped answering after the last {outcome === "seen" ? "picture" : "look at it"}.</strong> That was <Ago date={at} />. Its server may have ended because a viewer left. Nobody looks again until somebody allows it once more.
      </p>
    );
  }
  switch (outcome) {
    case "seen":
      return (
        <p>
          <strong>Anyone on this network can see the screen on port {port}.</strong> VNC asks for no password there. The picture was taken <Ago date={at} />, and is with the port under Services.
          {(width > widest || height > highest) && ` The screen has ${width} by ${height} pixels, and the picture only shows its upper left part.`}
        </p>
      );
    case "password":
      return (
        <p>
          <strong>VNC on port {port} asks for a password,</strong> so there's no picture. None was tried. Looked at <Ago date={at} />.
        </p>
      );
    case "turned_away":
      return (
        <p>
          <strong>VNC on port {port} let nobody in <Ago date={at} />.</strong>{" "}
          {reason ? (
            <>
              It said: "<Untrusted text={reason} />".
            </>
          ) : (
            "Most likely, somebody was watching and doesn't share."
          )}{" "}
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
