import { useState } from "react";
import { explainFailure } from "../../../parts/useSubmit";
import { counted } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import { leftWords } from "../../search/results/useChoosing";
import { useSettingsApi } from "../data/source";
import type { ChangeEntry } from "../data/types";

/** The server doesn't take back what's older. */
const undoFor = 30 * 24 * 60 * 60_000;

/** Takes back a change to several devices, or says that it isn't possible any more. Why is only certain if it's too long ago. */
export function Undo({ entry: { at, objectId, canUndo }, onUndone }: { entry: ChangeEntry; onUndone(): void }) {
  const api = useSettingsApi();
  const [busy, setBusy] = useState(false);
  const [said, setSaid] = useState("");
  const [error, setError] = useState("");
  async function undo() {
    setBusy(true);
    setError("");
    try {
      const { changed, left } = await api.undoMany(objectId);
      setSaid([`${counted(changed, "device")} ${changed === 1 ? "is" : "are"} as before.`, ...leftWords(left)].join(" "));
      onUndone();
    } catch (err) {
      setError(explainFailure(err).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <div role="status">{said}</div>
      {!canUndo && !said && <p className="quiet">{Date.now() - at.getTime() > undoFor ? "Too long ago to undo" : "Can't be undone any more"}</p>}
      {canUndo && !said && (
        <button className="button button--quiet changes__undo" type="button" disabled={busy} onClick={() => void undo()}>
          Undo<span className="visually-hidden">: this change to several devices</span>
        </button>
      )}
      {error && (
        <p role="alert">
          <Untrusted text={error} />
        </p>
      )}
    </>
  );
}
