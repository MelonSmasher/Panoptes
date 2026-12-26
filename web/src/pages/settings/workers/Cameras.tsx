import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { describeError } from "../../../api/errors";
import { dayWords } from "../../../parts/dates";
import { Part } from "../../../parts/Section";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { camerasQuery, useChange, useSettingsApi } from "../data/source";

/** Whether workers take pictures of cameras. It's off at first. */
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
          ? "Stopped. The pictures are deleted, except on devices with a setting of their own."
          : "Allowed. The next scan of each camera takes the first one.",
      );
    } catch (error) {
      setFailed(error);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Part title="Pictures of cameras" intro="One picture a day of each camera that shows its video without a login.">
      <p>
        {allowed ? "Allowed" : by ? "Stopped" : "Off"}
        {by && at && (
          <>
            {" by "}
            <Untrusted text={by.name || "somebody"} /> on {dayWords(at)}
          </>
        )}
        .
      </p>
      <div className="form__buttons">
        <button className="button button--quiet" type="button" disabled={busy} onClick={() => void say()}>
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
