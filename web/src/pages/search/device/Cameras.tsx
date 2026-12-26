import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { Link } from "react-router";
import { describeError } from "../../../api/errors";
import { useSession } from "../../../auth/SessionGate";
import { dayWords } from "../../../parts/dates";
import { list } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import { visible } from "../../../text/untrusted";
import { useSearchApi } from "../data/context";
import type { CameraLook, Cameras as State } from "../data/types";
import { Ago } from "../parts/Ago";

/** Pictures of the device's cameras. A person allows them, here for this one or in the settings for all of them. */
export function Cameras({ id, cameras, pictured }: { id: string; cameras?: State; pictured?: ReadonlySet<number> }) {
  const api = useSearchApi();
  const queries = useQueryClient();
  const admin = useSession().session.role === "admin";
  const [done, setDone] = useState("");
  const status = useRef<HTMLParagraphElement>(null);
  const say = useMutation({
    mutationFn: (action: boolean | "retry") => action === "retry" ? api.allowCamera(id, true, true) : api.allowCamera(id, action),
    onMutate: () => setDone(""),
    onSuccess: (_, allowed) =>
      setDone(
        allowed === "retry" ? "The next scan asks again." : allowed
          ? "Allowed."
          : "Stopped. The pictures are deleted.",
      ),
    onSettled: () => Promise.all(["scans", "device", "document"].map((key) => queries.invalidateQueries({ queryKey: [key] }))),
  });
  // The button that had the focus is another one then.
  useEffect(() => {
    if (done) status.current?.focus();
  }, [done]);
  if (!cameras || (cameras.unavailable && !cameras.allowed)) return null;

  const { allowed, by, at, ports, looks } = cameras;
  const locked = allowed && looks.some((l) => l.outcome === "login");
  const known = ports.length + looks.length > 0;
  return (
    <div className="inplace">
      {ports.length > 0 && !allowed && (
        <p>
          <strong>It may be a camera: it speaks RTSP, on {ports.length === 1 ? "port" : "ports"} {list(ports.map(String))}.</strong> Panoptes can take one picture a day, and never logs in.
        </p>
      )}
      {allowed && known && looks.length === 0 && (
        <p>
          <strong>The next scan asks its camera for a picture,</strong> and never logs in.
        </p>
      )}
      {allowed && looks.map((l) => <Look key={`${l.space.id} ${l.port}`} look={l} hasPicture={pictured?.has(l.port) ?? false} />)}
      {admin && ((ports.length > 0 && !allowed) || locked) && (
        <button className="button button--quiet" type="button" disabled={say.isPending} onClick={() => say.mutate(locked ? "retry" : true)}>
          {locked ? "Ask the camera again" : "Allow pictures of its camera"}
        </button>
      )}
      {allowed && (
        <div>
          <p className="scans__aside">
            {by ? (
              <>
                <Untrusted text={by.name || "Somebody"} /> allowed this{at && ` on ${dayWords(at)}`}.
              </>
            ) : (
              <>This is allowed for all cameras{admin && <>, in <Link to="/settings/workers">the settings</Link></>}.</>
            )}
          </p>
          {admin && (
            <button className="button button--quiet" type="button" disabled={say.isPending} onClick={() => say.mutate(false)}>
              Stop for this device, and delete the pictures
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

function Look({ look: { port, outcome, codec, at }, hasPicture }: { look: CameraLook; hasPicture: boolean }) {
  const missing = hasPicture ? "No new picture" : "There's no picture";
  switch (outcome) {
    case "seen":
      return (
        <p>
          <strong>Anyone on this network can watch the camera on port {port},</strong> because it asks for no login. The picture from <Ago date={at} /> is under Services.
        </p>
      );
    case "login":
      return (
        <p>
          <strong>The camera on port {port} asks for a login,</strong> so there's no picture. It was asked <Ago date={at} />.
        </p>
      );
    case "no_stream":
      return (
        <p>
          <strong>{missing} of the camera on port {port}.</strong> It sent no video when it was asked <Ago date={at} />.
        </p>
      );
    case "no_decoder":
      return (
        <p>
          <strong>Anyone on this network can watch the camera on port {port},</strong> because it asks for no login. For a picture, Panoptes needs the decoder for{" "}
          <Untrusted text={codec || "H.264"} /> from step 9 of the installation guide.
        </p>
      );
    case "unknown_format":
      return (
        <p>
          <strong>{missing} of the camera on port {port}.</strong> It sent something that Panoptes can't read when it was asked <Ago date={at} />.
        </p>
      );
    case "failed":
      return (
        <p>
          <strong>{missing} of the camera on port {port}.</strong> The last try <Ago date={at} /> didn't work. The next one is a day later.
        </p>
      );
  }
}
