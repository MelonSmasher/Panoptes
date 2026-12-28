import { useEffect } from "react";
import { useLocation } from "react-router";
import { useSession } from "../auth/SessionGate";
import { fromTop } from "../base";
import { whenWords } from "../parts/dates";
import "./version.css";

/** Which version of Panoptes runs, for the end of a menu. Administrators get its commit too. */
export function Version() {
  const { session, outdated, refresh } = useSession();
  const { pathname, search } = useLocation();
  // Somebody who looks here wants to know what runs now, and not what did when they came.
  useEffect(() => void refresh(), []); // eslint-disable-line react-hooks/exhaustive-deps
  const { version } = session;
  if (!version) return null;
  return (
    <div className="version">
      <p>
        Version <strong>{version.name}</strong>
      </p>
      <p>Started {whenWords(version.since)}</p>
      {version.revision && (
        <p>
          Commit <span title={version.revision}>{version.revision.slice(0, 12)}</span>
        </p>
      )}
      <p>
        <a href={import.meta.env.VITE_SOURCE_URL || "https://github.com/MelonSmasher/Panoptes"} target="_blank" rel="noreferrer">
          Source code (AGPLv3)
        </a>
      </p>
      {outdated && (
        <p>
          {/* Not a <Link>: the browser has to get them again. */}
          <a href={fromTop(pathname + search)}>Load the new pages</a>
        </p>
      )}
    </div>
  );
}
