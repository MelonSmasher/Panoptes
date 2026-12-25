import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { describeError } from "../../../api/errors";
import { dayWords } from "../../../parts/dates";
import { Part } from "../../../parts/Section";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { camerasQuery, useChange, useSettingsApi } from "../data/source";

/** Whether workers take pictures of cameras. It's off at first, and what somebody has to know before a yes is right here. */
export function Cameras() {
  const { data } = useQuery(camerasQuery(useSettingsApi()));
  const allow = useChange((api, allowed: boolean) => api.allowCameraPictures(allowed));
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState("");
  const [failed, setFailed] = useState<unknown>();
  const status = useRef<HTMLParagraphElement>(null);
  // The button that had the focus is another one then.
  useEffect(() => {
    if (done) status.current?.focus();
  }, [done]);
  if (!data || (data.unavailable && !data.allowed)) return null;
  const { allowed, by, at } = data;
  const say = async () => {
    setBusy(true);
    setDone("");
    setFailed(undefined);
    try {
      await allow(!allowed);
      setDone(
        allowed
          ? "Stopped. The pictures are deleted, except on devices with a setting of their own. A scan that's underway may still look, and that picture is thrown away."
          : "Allowed. The next scan of each camera takes the first one.",
      );
    } catch (error) {
      setFailed(error);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Part title="Pictures of cameras" intro="Some cameras show their video to anyone on the network. A picture on the device's page makes that plain at a glance.">
      <p id="cameras-warning">
        If you allow it, a worker takes one picture a day of each camera that asks for no login. Panoptes never logs in. <strong>A picture can show a room with people in it,</strong> so ask yourself whether they have to know. A device's page has a switch of its own, and devices with one keep their setting.
      </p>
      <p>
        {allowed ? "Allowed" : by ? "Stopped" : "Off, as it is at first"}
        {by && at && (
          <>
            {" by "}
            <Untrusted text={by.name || "somebody"} /> on {dayWords(at)}
          </>
        )}
        .
      </p>
      <div className="form__buttons">
        <button className="button button--quiet" type="button" aria-describedby="cameras-warning" disabled={busy} onClick={() => void say()}>
          {allowed ? "Stop, and delete the pictures" : "Allow pictures of cameras"}
        </button>
      </div>
      {done && (
        <p ref={status} role="status" tabIndex={-1}>
          {done}
        </p>
      )}
      {failed !== undefined && (
        <p role="alert">
          That wasn't saved. {describeError(failed).title}. {visible(describeError(failed).detail)}
        </p>
      )}
    </Part>
  );
}
