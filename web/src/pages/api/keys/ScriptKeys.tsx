import { useState } from "react";
import { Checks, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import type { Action } from "../../../parts/Panels";
import { Entry, useDone } from "../../../parts/Section";
import type { Fields } from "../../../parts/useSubmit";
import { Untrusted } from "../../../text/Untrusted";
import { Ago, At, forHowLong } from "../../search/parts/Ago";
import { useChange } from "../../settings/data/source";
import type { NewScriptKey, ScriptKey } from "../../settings/data/types";
import { Revoke } from "./parts";

const day = 86_400_000;
/** From when on to say that a key is about to fall asleep. */
const soon = 30 * day;

/** Revoked, or past its end. */
export const isOver = ({ revoked, expires }: ScriptKey) => revoked !== undefined || (expires !== undefined && expires <= new Date());

function sees({ vulnerabilities, notes }: ScriptKey): string {
  if (vulnerabilities && notes) return "Sees vulnerabilities and notes.";
  if (vulnerabilities) return "Sees vulnerabilities, but no notes.";
  return notes ? "Sees notes, but no vulnerabilities." : "Sees no vulnerabilities and no notes.";
}

/** A key that searches and exports. */
export function ScriptKeyEntry({ of: key }: { of: ScriptKey }) {
  const over = isOver(key);
  const asleep = key.sleeps <= new Date();
  const left = key.sleeps.getTime() - Date.now();
  const drowsy = !asleep && left < soon && !(key.expires && key.expires <= key.sleeps);
  const actions: Action[] = [{ name: "Revoke", panel: (close) => <RevokeKey of={key} close={close} /> }];
  if (asleep || drowsy) actions.unshift({ name: asleep ? "Wake it up" : "Keep it awake", panel: (close) => <Wake of={key} asleep={asleep} close={close} /> });
  return (
    <Entry name={key.name} past={over} actions={over ? [] : actions}>
      <p>Search and export</p>
      {!over && asleep && (
        <p>
          <strong>It's asleep,</strong> because nobody has used it for half a year.
        </p>
      )}
      {!over && drowsy && (
        <p>
          <strong>It falls asleep in {forHowLong(new Date(Date.now() - left))}</strong> if nothing uses it until then.
        </p>
      )}
      <p>{sees(key)}</p>
      {key.paused && !key.revoked && <p className="entry__alarm">It pauses until whoever made it is an administrator again.</p>}
      <p className="entry__aside">
        Created <Ago date={key.created} />,{" "}
        {key.lastUsed ? (
          <>
            last used <Ago date={key.lastUsed} />
            {key.lastFrom && (
              <>
                {" "}
                from <Untrusted text={key.lastFrom} />
              </>
            )}
          </>
        ) : (
          "never used"
        )}
        {key.revoked ? (
          <>
            , revoked <Ago date={key.revoked} />
          </>
        ) : (
          key.expires && (
            <>
              , {over ? "worked until" : "works until"} <At date={key.expires} />
            </>
          )
        )}
      </p>
    </Entry>
  );
}

const extras = [
  { value: "vulnerabilities", label: "Known vulnerabilities" },
  { value: "notes", label: "Notes about devices" },
];

/** The end of a day that somebody has picked, where they are. */
export function endOf(day: string): Date | undefined {
  const [year, month, date] = day.split("-").map(Number);
  return year && month && date ? new Date(year, month - 1, date + 1, 0, 0, -1) : undefined;
}

const today = () => {
  const now = new Date();
  return [now.getFullYear(), now.getMonth() + 1, now.getDate()].map((n) => String(n).padStart(2, "0")).join("-");
};

/** What there is to choose for a new one, and what makes it. */
export function useNewScriptKey() {
  const create = useChange((api, key: NewScriptKey) => api.createScriptKey(key));
  const [seen, setSeen] = useState<string[]>([]);
  return {
    seen,
    setSeen,
    ready: true,
    create: (name: string, field: Fields) => create({ name, vulnerabilities: seen.includes("vulnerabilities"), notes: seen.includes("notes"), expires: endOf(field("until")) }),
  };
}

export function ScriptKeyFields({ seen, setSeen }: ReturnType<typeof useNewScriptKey>) {
  return (
    <>
      <Checks label="What else it gets to see" name="extras" value={seen} onChange={setSeen} options={extras} hint="It never gets screenshots or the text in them." />
      <TextField label="Works until the end of" name="until" type="date" min={today()} hint="Empty means until somebody revokes it." />
      <p>Whoever has it can find every device in every address space.</p>
    </>
  );
}

function RevokeKey({ of: key, close }: { of: ScriptKey; close: () => void }) {
  const revoke = useChange((api, id: string) => api.revokeScriptKey(id));
  return <Revoke name={key.name} revoke={() => revoke(key.id)} close={close} what="Scripts that use it get no more answers." />;
}

function Wake({ of: key, asleep, close }: { of: ScriptKey; asleep: boolean; close: () => void }) {
  const wake = useChange((api, id: string) => api.wakeScriptKey(id));
  const done = useDone();
  return (
    <Form
      action={asleep ? "Wake the key" : "Keep the key awake"}
      busyAction="Just a moment…"
      onCancel={close}
      submit={async () => {
        await wake(key.id);
        done(asleep ? `The key for ${key.name} works again.` : `The key for ${key.name} stays awake for another half a year.`);
        close();
      }}
    >
      <p>
        {asleep
          ? "Whoever has it can use it again."
          : "It then stays awake for another half a year."}
      </p>
    </Form>
  );
}
